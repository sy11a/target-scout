using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;

namespace TsDossier;

/// <summary>
/// The single dossier writer (D8). One SQLite file per engagement, WAL, one
/// transaction per ingest; blobs live content-addressed in `&lt;db&gt;.blobs/` and
/// are custody-sealed at ingest (seal = sha256(sha_hex ‖ byte_count)).
/// </summary>
public static class DossierStore
{
    public const int SchemaVersion = 1;
    private const string DefaultMediaType = "application/octet-stream";
    private const int CmdTimeoutSeconds = 3;

    public static string BlobDirFor(string dbPath) => dbPath + ".blobs";

    public static string SealFor(string sha, long bytes)
    {
        var payload = Encoding.UTF8.GetBytes(
            sha + bytes.ToString(CultureInfo.InvariantCulture));
        return Convert.ToHexStringLower(SHA256.HashData(payload));
    }

    public static bool IsBusy(SqliteException ex) => ex.SqliteErrorCode is 5 or 6; // BUSY / LOCKED

    /// <summary>
    /// Ingests a fully validated bundle in ONE transaction. Idempotent: a bundle
    /// sha already present yields `skip: already ingested`, exit 0, no writes.
    /// </summary>
    public static int Ingest(BundleReport bundle, string dbPath, string targetName, TextWriter @out)
    {
        var manifest = bundle.Manifest!;
        var blobsDir = BlobDirFor(dbPath);
        var parent = Path.GetDirectoryName(Path.GetFullPath(dbPath));
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }

        using var conn = Open(dbPath);
        try
        {
            using var tx = conn.BeginTransaction();

            // Idempotency: check before any write (sqlite_master is always readable).
            if (TableExists(conn, tx, "visits") &&
                Scalar(conn, tx, "SELECT id FROM visits WHERE bundle_sha = @sha",
                    ("@sha", manifest.BundleSha)) is not null)
            {
                tx.Rollback();
                @out.WriteLine("skip: already ingested");
                return 0;
            }

            EnsureSchema(conn, tx);
            var schemaVersion = Scalar(conn, tx, "SELECT value FROM meta WHERE key = 'schema_version'") as string;
            if (schemaVersion is not null && schemaVersion != SchemaVersion.ToString(CultureInfo.InvariantCulture))
            {
                @out.WriteLine($"error: store_schema {schemaVersion}");
                return 2;
            }

            var now = BundleReader.NowUtc();

            // target
            var targetObj = Scalar(conn, tx, "SELECT id FROM targets WHERE name = @name", ("@name", targetName));
            long targetId;
            if (targetObj is long id)
            {
                targetId = id;
            }
            else
            {
                targetId = Insert(conn, tx,
                    "INSERT INTO targets(name, created_utc) VALUES (@name, @utc)",
                    ("@name", targetName), ("@utc", now));
            }

            var visitId = Insert(conn, tx,
                "INSERT INTO visits(target_id, bundle_sha, manifest_json, ingested_utc) VALUES (@t, @sha, @m, @utc)",
                ("@t", targetId), ("@sha", manifest.BundleSha), ("@m", manifest.RawJson), ("@utc", now));

            // media_type per blob sha: first referencing record wins.
            var mediaBySha = new Dictionary<string, string>();
            foreach (var rec in bundle.Records)
            {
                mediaBySha.TryAdd(rec.Evidence.BlobSha, rec.Evidence.MediaType);
            }

            foreach (var rec in bundle.Records)
            {
                var findingId = Insert(conn, tx,
                    "INSERT INTO findings(visit_id, type, subject, value, locator, confidence, " +
                    "observed_at, source_tool, source_version) " +
                    "VALUES (@visit, @type, @subject, @value, @locator, @confidence, " +
                    "@observed, @tool, @version)",
                    ("@visit", visitId), ("@type", rec.Type), ("@subject", rec.NormalizedSubject),
                    ("@value", rec.Value), ("@locator", rec.Locator), ("@confidence", rec.Confidence),
                    ("@observed", rec.ObservedAt), ("@tool", rec.SourceTool), ("@version", rec.SourceVersion));

                Insert(conn, tx,
                    "INSERT INTO evidence_links(finding_id, blob_sha, media_type, bytes, sealed_at) " +
                    "VALUES (@fid, @sha, @mt, @bytes, @utc)",
                    ("@fid", findingId), ("@sha", rec.Evidence.BlobSha), ("@mt", rec.Evidence.MediaType),
                    ("@bytes", rec.Evidence.Bytes), ("@utc", now));
            }

            Directory.CreateDirectory(blobsDir);
            foreach (var artifact in bundle.Artifacts)
            {
                var dest = Path.Combine(blobsDir, artifact.Sha256);
                if (!File.Exists(dest))
                {
                    File.Copy(artifact.Path, dest);
                }

                Insert(conn, tx,
                    "INSERT OR IGNORE INTO blobs(sha256, media_type, bytes, first_visit, custody_seal) " +
                    "VALUES (@sha, @mt, @bytes, @visit, @seal)",
                    ("@sha", artifact.Sha256),
                    ("@mt", mediaBySha.GetValueOrDefault(artifact.Sha256, DefaultMediaType)),
                    ("@bytes", artifact.Bytes), ("@visit", visitId),
                    ("@seal", SealFor(artifact.Sha256, artifact.Bytes)));
            }

            tx.Commit();
            @out.WriteLine($"ingest: ok visit={visitId} target={targetName} " +
                           $"findings={bundle.Records.Count} artifacts={bundle.Artifacts.Count}");
            return 0;
        }
        catch (SqliteException ex)
        {
            @out.WriteLine(IsBusy(ex) ? "error: store_locked" : $"error: store_open {ex.SqliteErrorCode}");
            return 2;
        }
    }

    /// <summary>Custody re-check of every sealed blob: existence, size, content sha, seal.</summary>
    public static int VerifyStore(string dbPath, TextWriter @out)
    {
        if (!File.Exists(dbPath))
        {
            @out.WriteLine("error: store_missing");
            return 2;
        }

        var blobsDir = BlobDirFor(dbPath);
        try
        {
            using var conn = Open(dbPath);
            using var cmd = Cmd(conn, "SELECT sha256, bytes, custody_seal FROM blobs ORDER BY sha256");
            using var reader = cmd.ExecuteReader();

            int bad = 0, total = 0;
            while (reader.Read())
            {
                total++;
                var sha = reader.GetString(0);
                var bytes = reader.GetInt64(1);
                var seal = reader.GetString(2);
                var path = Path.Combine(blobsDir, sha);
                string? problem = null;
                if (!File.Exists(path))
                {
                    problem = "missing";
                }
                else
                {
                    byte[] data;
                    try
                    {
                        data = File.ReadAllBytes(path);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        // A blob that exists but cannot be read is a custody
                        // failure, not a crash: report and keep auditing.
                        data = [];
                        problem = "unreadable";
                    }

                    if (problem is null && data.Length != bytes)
                    {
                        problem = "bytes";
                    }
                    else if (BundleReader.Sha256Hex(data) != sha)
                    {
                        problem = "content";
                    }
                    else if (SealFor(sha, bytes) != seal)
                    {
                        problem = "seal";
                    }
                }

                if (problem is not null)
                {
                    @out.WriteLine($"custody: MISMATCH {sha}");
                    bad++;
                }
            }

            if (bad > 0)
            {
                return 1;
            }

            @out.WriteLine($"custody: OK blobs={total}");
            return 0;
        }
        catch (SqliteException ex)
        {
            @out.WriteLine(IsBusy(ex) ? "error: store_locked" : $"error: store_open {ex.SqliteErrorCode}");
            return 2;
        }
    }

    // ---- plumbing ----

    private static SqliteConnection Open(string dbPath)
    {
        var b = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        };
        var conn = new SqliteConnection(b.ToString())
        {
            // Bounds every wait on a locked store (BEGIN included); spec: locked → exit 2.
            DefaultTimeout = CmdTimeoutSeconds,
        };
        conn.Open();

        // WAL is persistent on the db file (spec §Dossier store: "WAL on"); re-setting
        // it on every open is a no-op once applied. Must run outside any transaction,
        // which holds here — Open() is only ever called before BeginTransaction.
        using (var wal = Cmd(conn, "PRAGMA journal_mode=WAL"))
        {
            wal.ExecuteScalar();
        }

        // foreign_keys is per-connection, so it must be set on every open.
        using (var fk = Cmd(conn, "PRAGMA foreign_keys=ON"))
        {
            fk.ExecuteNonQuery();
        }

        return conn;
    }

    private static SqliteCommand Cmd(SqliteConnection conn, string sql, params (string Name, object Value)[] ps)
    {
        var cmd = conn.CreateCommand();
        cmd.CommandTimeout = CmdTimeoutSeconds;
        cmd.CommandText = sql;
        foreach (var (name, value) in ps)
        {
            cmd.Parameters.AddWithValue(name, value);
        }

        return cmd;
    }

    private static void Exec(SqliteConnection conn, SqliteTransaction tx, string sql,
        params (string Name, object Value)[] ps)
    {
        using var cmd = Cmd(conn, sql, ps);
        cmd.Transaction = tx;
        cmd.ExecuteNonQuery();
    }

    private static object? Scalar(SqliteConnection conn, SqliteTransaction tx, string sql,
        params (string Name, object Value)[] ps)
    {
        using var cmd = Cmd(conn, sql, ps);
        cmd.Transaction = tx;
        return cmd.ExecuteScalar();
    }

    private static long Insert(SqliteConnection conn, SqliteTransaction tx, string sql,
        params (string Name, object Value)[] ps)
    {
        Exec(conn, tx, sql, ps);
        return (long)(Scalar(conn, tx, "SELECT last_insert_rowid()") ?? 0L);
    }

    private static bool TableExists(SqliteConnection conn, SqliteTransaction tx, string name)
    {
        return Scalar(conn, tx, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = @n",
            ("@n", name)) is not null;
    }

    private static void EnsureSchema(SqliteConnection conn, SqliteTransaction tx)
    {
        Exec(conn, tx, "CREATE TABLE IF NOT EXISTS targets(" +
                       "id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, created_utc TEXT NOT NULL)");
        Exec(conn, tx, "CREATE TABLE IF NOT EXISTS visits(" +
                       "id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id), " +
                       "bundle_sha TEXT UNIQUE NOT NULL, manifest_json TEXT NOT NULL, ingested_utc TEXT NOT NULL)");
        Exec(conn, tx, "CREATE TABLE IF NOT EXISTS findings(" +
                       "id INTEGER PRIMARY KEY, visit_id INTEGER NOT NULL REFERENCES visits(id), " +
                       "type TEXT NOT NULL, subject TEXT NOT NULL, value TEXT NOT NULL, locator TEXT NOT NULL, " +
                       "confidence REAL NOT NULL, observed_at TEXT NOT NULL, " +
                       "source_tool TEXT NOT NULL, source_version TEXT NOT NULL)");
        Exec(conn, tx, "CREATE TABLE IF NOT EXISTS evidence_links(" +
                       "id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL REFERENCES findings(id), " +
                       "blob_sha TEXT NOT NULL, media_type TEXT NOT NULL, bytes INTEGER NOT NULL, " +
                       "sealed_at TEXT NOT NULL)");
        Exec(conn, tx, "CREATE TABLE IF NOT EXISTS blobs(" +
                       "sha256 TEXT PRIMARY KEY, media_type TEXT NOT NULL, bytes INTEGER NOT NULL, " +
                       "first_visit INTEGER, custody_seal TEXT NOT NULL)");
        Exec(conn, tx, "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)");
        Exec(conn, tx, "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', @v)",
            ("@v", SchemaVersion.ToString(CultureInfo.InvariantCulture)));
    }
}
