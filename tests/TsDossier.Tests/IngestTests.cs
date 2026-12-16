using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using TsDossier;
using Xunit;

namespace TsDossier.Tests;

public sealed class IngestTests : IDisposable
{
    private readonly string dir;

    public IngestTests()
    {
        dir = Path.Combine(Path.GetTempPath(), "tsdossier-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch (IOException)
        {
            // best-effort cleanup
        }
    }

    private string Bundle(BundleFactory f, string name)
    {
        var path = Path.Combine(dir, name);
        f.Write(path);
        return path;
    }

    private string Db(string name) => Path.Combine(dir, name);

    private static (int Code, string Out, string Err) Run(params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        var code = Cli.Run(args, o, e);
        return (code, o.ToString(), e.ToString());
    }

    private static List<(string Subject, string Type, double Confidence)> ReadFindings(string dbPath)
    {
        using var conn = new SqliteConnection($"Data Source={dbPath};Mode=ReadWrite;Pooling=False");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT subject, type, confidence FROM findings ORDER BY id";
        using var r = cmd.ExecuteReader();
        var rows = new List<(string, string, double)>();
        while (r.Read())
        {
            rows.Add((r.GetString(0), r.GetString(1), r.GetDouble(2)));
        }

        return rows;
    }

    private static long Scalar(string dbPath, string sql)
    {
        using var conn = new SqliteConnection($"Data Source={dbPath};Mode=ReadWrite;Pooling=False");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return (long)cmd.ExecuteScalar()!;
    }

    // ---- good bundle + idempotency ----

    [Fact]
    public void GoodBundle_Ingests_Seals_AndPersistsRows()
    {
        var db = Db("good.db");
        var r = Run("ingest", Bundle(BundleFactory.Good(), "good"), "--dossier", db, "--target", "acme-example");
        Assert.Equal(0, r.Code);
        Assert.Contains("ingest: ok ", r.Out);

        Assert.Equal(1, Scalar(db, "SELECT COUNT(*) FROM targets"));
        Assert.Equal(1, Scalar(db, "SELECT COUNT(*) FROM visits"));
        Assert.Equal(2, Scalar(db, "SELECT COUNT(*) FROM findings"));
        Assert.Equal(2, Scalar(db, "SELECT COUNT(*) FROM evidence_links"));
        Assert.Equal(2, Scalar(db, "SELECT COUNT(*) FROM blobs"));
        Assert.Equal(1, Scalar(db, "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'schema_version'"));

        using var conn = new SqliteConnection($"Data Source={db};Mode=ReadWrite;Pooling=False");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT sha256, bytes, custody_seal FROM blobs ORDER BY sha256";
        using var reader = cmd.ExecuteReader();
        var seen = 0;
        while (reader.Read())
        {
            var sha = reader.GetString(0);
            var bytes = reader.GetInt64(1);
            Assert.Equal(DossierStore.SealFor(sha, bytes), reader.GetString(2));
            Assert.True(File.Exists(Path.Combine(DossierStore.BlobDirFor(db), sha)));
            seen++;
        }

        Assert.Equal(2, seen);
    }

    [Fact]
    public void ReIngest_Is_Idempotent_And_ByteIdentical()
    {
        var db = Db("idem.db");
        var bundle = Bundle(BundleFactory.Good(), "idem");
        Assert.Equal(0, Run("ingest", bundle, "--dossier", db).Code);

        var before = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(db)));
        var r2 = Run("ingest", bundle, "--dossier", db);
        var after = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(db)));

        Assert.Equal(0, r2.Code);
        Assert.Contains("skip: already ingested", r2.Out);
        Assert.Equal(before, after);
    }

    // ---- reject classes: each → exit 1, exact reject line, store untouched ----

    public static TheoryData<string, string, Action<BundleFactory>> RejectCases()
    {
        var d = new TheoryData<string, string, Action<BundleFactory>>
        {
            { "unknown_type", "reject: unknown_type @ findings.jsonl[1].type", f => f.Findings[0].Type = "totally_new_type" },
            { "unknown_manifest_key", "reject: unknown_key @ $.extra_key", f => f.ExtraManifestKey = "extra_key" },
            { "count_mismatch", "reject: count_mismatch @ $.counts.records", f => f.ForceRecordCount = 5 },
            { "control_char", "reject: control_char @ findings.jsonl[1].value",
                f => f.Findings[0].Value = "200\u0001OK" },
            { "oversize_value", "reject: oversize_value @ findings.jsonl[1].value",
                f => f.Findings[0].Value = new string('x', 5000) },
            { "bad_utc", "reject: bad_utc @ findings.jsonl[1].observed_at",
                f => f.Findings[0].ObservedAt = "2026-12-01 10:00:00" },
            { "blob_sha_mismatch", "reject: sha_mismatch @ findings.jsonl[1].evidence.blob_sha",
                f => f.Findings[0].BlobShaOverride = BundleFactory.Sha256Hex(Encoding.UTF8.GetBytes("tampered")) },
            { "bytes_mismatch", "reject: bytes_mismatch @ findings.jsonl[1].evidence.bytes",
                f => f.Findings[0].BytesOverride = 99999 },
            { "bad_subject", "reject: bad_subject @ findings.jsonl[1].subject",
                f => f.Findings[0].Subject = "not a host/path" },
        };
        return d;
    }

    [Theory]
    [MemberData(nameof(RejectCases))]
    public void RejectClass_ExitsOne_WithExactLine_AndLeavesStoreUntouched(
        string label, string expectedLine, Action<BundleFactory> mutate)
    {
        var f = BundleFactory.Good();
        mutate(f);
        var db = Db($"reject-{label}.db");
        var r = Run("ingest", Bundle(f, "reject-" + label), "--dossier", db);

        Assert.Equal(1, r.Code);
        Assert.Contains(expectedLine, r.Out);
        Assert.False(File.Exists(db), "rejected bundle must not create the store");
    }

    [Fact]
    public void CorruptManifest_IsUsageError()
    {
        var f = BundleFactory.Good();
        f.RawManifestOverride = "{ not json at all";
        var r = Run("ingest", Bundle(f, "corrupt"), "--dossier", Db("corrupt.db"));
        Assert.Equal(2, r.Code);
        Assert.Contains("error: manifest_invalid_json", r.Out);
    }

    [Fact]
    public void LockedStore_IsUsageError()
    {
        var db = Db("locked.db");
        var bundle = Bundle(BundleFactory.Good(), "locked");
        Assert.Equal(0, Run("ingest", bundle, "--dossier", db).Code);

        using var locker = new SqliteConnection($"Data Source={db};Pooling=False");
        locker.Open();
        {
            using var begin = locker.CreateCommand();
            begin.CommandText = "BEGIN EXCLUSIVE";
            begin.ExecuteNonQuery();
        }

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var r = Run("ingest", bundle, "--dossier", db);
        sw.Stop();

        Assert.Equal(2, r.Code);
        Assert.Contains("error: store_locked", r.Out);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), "must fail fast, not wait out a long timeout");

        using var commit = locker.CreateCommand();
        commit.CommandText = "COMMIT";
        commit.ExecuteNonQuery();
    }

    // ---- normalization ----

    [Fact]
    public void Normalization_IDNA_TrackingParams_DefaultPort()
    {
        var f = BundleFactory.Good();
        f.Findings[0] = new BundleFactory.FindingDef
        {
            Type = "http_response",
            Subject = "HTTPS://Example.COM:443/Path?b=2&a=1&utm_source=news&fbclid=z&gclid=q&ysclid=w&keep=1#frag",
            Value = "200 OK",
            Locator = "response[0]",
            Confidence = 0.9,
            ArtifactName = "resp-001.txt",
        };
        f.Findings[1] = new BundleFactory.FindingDef
        {
            Type = "dns_record",
            Subject = "пример.испытание",
            Value = "203.0.113.10",
            Locator = "answer[0]",
            Confidence = 0.8,
            ArtifactName = "dns-001.txt",
        };

        var db = Db("norm.db");
        Assert.Equal(0, Run("ingest", Bundle(f, "norm"), "--dossier", db).Code);

        var rows = ReadFindings(db);
        Assert.Equal(2, rows.Count);
        Assert.Equal("https://example.com/Path?a=1&b=2&keep=1", rows[0].Subject);
        Assert.Equal("http_response", rows[0].Type);
        Assert.StartsWith("xn--", rows[1].Subject);
        Assert.All(rows[1].Subject, static c => Assert.True(c < 128, "IDNA host must be ASCII"));
    }

    [Fact]
    public void Normalization_Hostname_TrailingDot_Stripped_And_PageSnapshot_Exempt()
    {
        var f = BundleFactory.Good();
        f.Findings[0].Subject = "EXAMPLE.com."; // hostname path: trailing dot stripped
        // page_snapshot: subject is a page ref, exempt from URL/hostname checks, stored verbatim
        f.Findings[1] = new BundleFactory.FindingDef
        {
            Type = "page_snapshot",
            Subject = "PageRef: section-2",
            Value = "snapshot",
            Locator = "/html/body/div[2]",
            Confidence = 0.7,
            ArtifactName = "dns-001.txt",
        };

        var db = Db("snap.db");
        Assert.Equal(0, Run("ingest", Bundle(f, "snap"), "--dossier", db).Code);
        var rows = ReadFindings(db);
        Assert.Equal("example.com", rows[0].Subject); // trailing dot stripped, lowercased
        Assert.Equal("PageRef: section-2", rows[1].Subject); // exemption: verbatim
    }

    // ---- verify / verify-store ----

    [Fact]
    public void Verify_Verb_Validates_WithoutCreatingStore()
    {
        var bundle = Bundle(BundleFactory.Good(), "verify-good");
        var r = Run("verify", bundle);
        Assert.Equal(0, r.Code);
        Assert.Contains("verify: ok records=2 artifacts=2", r.Out);
        Assert.False(File.Exists(Db("should-not-exist.db")));

        var bad = BundleFactory.Good();
        bad.Findings[0].Type = "no_such_type";
        var r2 = Run("verify", Bundle(bad, "verify-bad"));
        Assert.Equal(1, r2.Code);
        Assert.Contains("reject: unknown_type @ findings.jsonl[1].type", r2.Out);
    }

    [Fact]
    public void VerifyStore_DetectsTamper()
    {
        var db = Db("tamper.db");
        Assert.Equal(0, Run("ingest", Bundle(BundleFactory.Good(), "tamper"), "--dossier", db).Code);

        var ok = Run("verify-store", db);
        Assert.Equal(0, ok.Code);
        Assert.Contains("custody: OK blobs=2", ok.Out);

        var blobsDir = DossierStore.BlobDirFor(db);
        var blob = Directory.GetFiles(blobsDir).OrderBy(static p => p, StringComparer.Ordinal).First();
        var data = File.ReadAllBytes(blob);
        data[0] ^= 0xFF;
        File.WriteAllBytes(blob, data);

        var r = Run("verify-store", db);
        Assert.Equal(1, r.Code);
        Assert.Contains($"custody: MISMATCH {Path.GetFileName(blob)}", r.Out);
    }

    [Fact]
    public void VerifyStore_OnMissingStore_IsUsageError()
    {
        var r = Run("verify-store", Db("nope.db"));
        Assert.Equal(2, r.Code);
        Assert.Contains("error: store_missing", r.Out);
    }

    // ---- committed fixture (synthetic data only) ----

    [Fact]
    public void CommittedGoodFixture_Ingests_Cleanly()
    {
        var fixture = Path.Combine(AppContext.BaseDirectory, "fixtures", "bundles", "good");
        Assert.True(Directory.Exists(fixture), "committed fixture missing");
        var db = Db("fixture.db");
        var r = Run("ingest", fixture, "--dossier", db);
        Assert.Equal(0, r.Code);
        Assert.Equal(2, Scalar(db, "SELECT COUNT(*) FROM findings"));

        var rows = ReadFindings(db);
        Assert.Equal("https://example.com/Path?a=1&b=2&keep=1", rows[0].Subject);
        Assert.StartsWith("xn--", rows[1].Subject);
    }

    // ---- usage errors ----

    [Fact]
    public void UsageErrors_ExitTwo()
    {
        Assert.Equal(2, Run().Code);
        Assert.Equal(2, Run("ingest", "bundle-only").Code); // missing --dossier
        Assert.Equal(2, Run("frobnicate").Code);
        Assert.Equal(2, Run("ingest", Path.Combine(dir, "no-such-bundle"), "--dossier", Db("x.db")).Code);
    }
}
