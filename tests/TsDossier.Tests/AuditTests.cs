using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using TsDossier;
using Xunit;

namespace TsDossier.Tests;

/// <summary>
/// Audit additions (tests owner). Every spec sentence in dossier-ingest.md
/// that the first suite did not pin exactly. Synthetic data only.
/// </summary>
public sealed class AuditTests : IDisposable
{
    private readonly string dir;

    public AuditTests()
    {
        dir = Path.Combine(Path.GetTempPath(), "tsdossier-audit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
    }

    private string Bundle(BundleFactory f, string name)
    {
        var p = Path.Combine(dir, name);
        f.Write(p);
        return p;
    }

    private string Db(string name) => Path.Combine(dir, name);

    private static (int Code, string Out, string Err) Run(params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        var code = Cli.Run(args, o, e);
        return (code, o.ToString(), e.ToString());
    }

    private static string[] Lines(string s) =>
        s.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static long Scalar(string db, string sql)
    {
        using var c = new SqliteConnection("Data Source=" + db + ";Mode=ReadWrite;Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(cmd.ExecuteScalar()!);
    }

    private static string Text(string db, string sql)
    {
        using var c = new SqliteConnection("Data Source=" + db + ";Mode=ReadWrite;Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return (string)cmd.ExecuteScalar()!;
    }

    /// <summary>Hash of every file belonging to the store (db, -wal/-shm, blob area).</summary>
    private static string StoreHash(string db)
    {
        var parent = Path.GetDirectoryName(db)!;
        var name = Path.GetFileName(db);
        var blobDir = DossierStore.BlobDirFor(db);
        var files = Directory.GetFiles(parent, "*", SearchOption.AllDirectories)
            .Where(p => Path.GetRelativePath(parent, p).StartsWith(name, StringComparison.Ordinal)
                        || p.StartsWith(blobDir, StringComparison.Ordinal))
            .OrderBy(p => p, StringComparer.Ordinal);
        var sb = new StringBuilder();
        foreach (var f in files)
        {
            sb.Append(Path.GetRelativePath(parent, f)).Append(':')
              .Append(BundleFactory.Sha256Hex(File.ReadAllBytes(f))).Append('\n');
        }

        return sb.ToString();
    }

    private static void RewriteFindings(string bundle, string[] rawLines)
    {
        File.WriteAllText(Path.Combine(bundle, "findings.jsonl"),
            rawLines.Length == 0 ? "" : string.Join("\n", rawLines) + "\n");
        MutateManifest(bundle, m =>
        {
            m["sha256"]!["findings.jsonl"] = BundleFactory.Sha256File(Path.Combine(bundle, "findings.jsonl"));
            m["counts"]!["records"] = rawLines.Length;
        });
    }

    private static void MutateManifest(string bundle, Action<JsonObject> mutate)
    {
        var mp = Path.Combine(bundle, "manifest.json");
        var m = JsonNode.Parse(File.ReadAllText(mp))!.AsObject();
        mutate(m);
        File.WriteAllText(mp, m.ToJsonString());
    }

    // ---- exact line shape for every reject class (strengthens Contains) ----

    [Theory]
    [MemberData(nameof(IngestTests.RejectCases), MemberType = typeof(IngestTests))]
    public void RejectLine_IsExactAndWellFormed(string label, string expected, Action<BundleFactory> mutate)
    {
        var f = BundleFactory.Good();
        mutate(f);
        var r = Run("ingest", Bundle(f, "x-" + label), "--dossier", Db(label + ".db"));
        Assert.Equal(1, r.Code);
        var lines = Lines(r.Out);
        Assert.Contains(expected, lines);
        Assert.All(lines, l => Assert.Matches(@"^reject: [a-z_]+ @ \S+$", l));
        Assert.Empty(r.Err);
    }

    [Fact]
    public void Reject_OnExistingStore_LeavesStoreByteIdentical()
    {
        var db = Db("existing.db");
        Assert.Equal(0, Run("ingest", Bundle(BundleFactory.Good(), "g"), "--dossier", db).Code);
        var before = StoreHash(db);

        var bad = BundleFactory.Good();
        bad.RunId = "run-0002";
        bad.Findings[1].Type = "bogus";
        Assert.Equal(1, Run("ingest", Bundle(bad, "b"), "--dossier", db).Code);
        Assert.Equal(before, StoreHash(db));
    }

    // ---- remaining reject classes ----

    [Fact]
    public void ArtifactTampered_RejectsShaMismatchOnArtifact()
    {
        var b = Bundle(BundleFactory.Good(), "art-tamper");
        File.AppendAllText(Path.Combine(b, "artifacts", "dns-001.txt"), "x");
        var r = Run("ingest", b, "--dossier", Db("a.db"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: sha_mismatch @ artifacts/dns-001.txt", Lines(r.Out));
        Assert.False(File.Exists(Db("a.db")));
    }

    [Fact]
    public void FindingsFileTampered_RejectsShaMismatch()
    {
        var b = Bundle(BundleFactory.Good(), "find-tamper");
        File.AppendAllText(Path.Combine(b, "findings.jsonl"), " \n");
        var r = Run("verify", b);
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: sha_mismatch @ findings.jsonl", Lines(r.Out));
    }

    [Fact]
    public void ArtifactCountMismatch_Rejected()
    {
        var f = BundleFactory.Good();
        f.ForceArtifactCount = 7;
        var r = Run("verify", Bundle(f, "ac"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: count_mismatch @ $.counts.artifacts", Lines(r.Out));
    }

    [Fact]
    public void ManifestBadUtc_Rejected()
    {
        var f = BundleFactory.Good();
        f.StartedUtc = "2026-12-01T10:00:00+00:00";
        var r = Run("verify", Bundle(f, "mu"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: bad_utc @ $.started_utc", Lines(r.Out));
    }

    [Theory]
    [InlineData("2026-12-01T10:00:00")]
    [InlineData("2026-12-01T10:00:00.123Z")]
    [InlineData("2026-12-01t10:00:00z")]
    [InlineData("2026-13-01T10:00:00Z")]
    [InlineData("2026-12-01T25:00:00Z")]
    [InlineData("")]
    public void RecordObservedAt_StrictUtc_RejectsVariants(string ts)
    {
        var f = BundleFactory.Good();
        f.Findings[0].ObservedAt = ts;
        var r = Run("verify", Bundle(f, "ts"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: bad_utc @ findings.jsonl[1].observed_at", Lines(r.Out));
    }

    [Fact]
    public void ManifestMissingRequiredKey_Rejected()
    {
        var b = Bundle(BundleFactory.Good(), "mk");
        MutateManifest(b, m => m.Remove("lane_fingerprint"));
        var r = Run("verify", b);
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: missing_key @ $.lane_fingerprint", Lines(r.Out));
    }

    [Fact]
    public void RecordAndEvidenceUnknownKeys_Rejected()
    {
        var b = Bundle(BundleFactory.Good(), "rk");
        var lines = File.ReadAllLines(Path.Combine(b, "findings.jsonl"));
        var o = JsonNode.Parse(lines[0])!.AsObject();
        o["sneaky"] = "x";
        o["evidence"]!["extra"] = 1;
        lines[0] = o.ToJsonString();
        RewriteFindings(b, lines);
        var r = Run("verify", b);
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: unknown_key @ findings.jsonl[1].sneaky", Lines(r.Out));
        Assert.Contains("reject: unknown_key @ findings.jsonl[1].evidence.extra", Lines(r.Out));
    }

    [Fact]
    public void RecordMissingKey_Rejected()
    {
        var b = Bundle(BundleFactory.Good(), "rm");
        var lines = File.ReadAllLines(Path.Combine(b, "findings.jsonl"));
        var o = JsonNode.Parse(lines[1])!.AsObject();
        o.Remove("source_tool");
        lines[1] = o.ToJsonString();
        RewriteFindings(b, lines);
        var r = Run("verify", b);
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: missing_key @ findings.jsonl[2].source_tool", Lines(r.Out));
    }

    [Theory]
    [InlineData(-0.01)]
    [InlineData(1.01)]
    public void ConfidenceOutOfRange_Rejected(double c)
    {
        var f = BundleFactory.Good();
        f.Findings[0].Confidence = c;
        var r = Run("verify", Bundle(f, "cf"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: confidence_range @ findings.jsonl[1].confidence", Lines(r.Out));
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(1.0)]
    public void ConfidenceBounds_Inclusive(double c)
    {
        var f = BundleFactory.Good();
        f.Findings[0].Confidence = c;
        Assert.Equal(0, Run("verify", Bundle(f, "cfb")).Code);
    }

    // ---- length caps: boundary exact (subject 512, value 4096, locator 1024) ----

    [Fact]
    public void ValueCap_4096_Accepted_4097_Rejected()
    {
        var ok = BundleFactory.Good();
        ok.Findings[0].Value = new string('v', 4096);
        Assert.Equal(0, Run("verify", Bundle(ok, "v4096")).Code);

        var bad = BundleFactory.Good();
        bad.Findings[0].Value = new string('v', 4097);
        var r = Run("verify", Bundle(bad, "v4097"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: oversize_value @ findings.jsonl[1].value", Lines(r.Out));
    }

    [Fact]
    public void LocatorCap_1024_Accepted_1025_Rejected()
    {
        var ok = BundleFactory.Good();
        ok.Findings[0].Locator = new string('l', 1024);
        Assert.Equal(0, Run("verify", Bundle(ok, "l1024")).Code);

        var bad = BundleFactory.Good();
        bad.Findings[0].Locator = new string('l', 1025);
        var r = Run("verify", Bundle(bad, "l1025"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: oversize_locator @ findings.jsonl[1].locator", Lines(r.Out));
    }

    [Fact]
    public void SubjectCap_513_Rejected()
    {
        var bad = BundleFactory.Good();
        bad.Findings[1].Subject = new string('a', 501) + ".example.com"; // 513 chars
        var r = Run("verify", Bundle(bad, "s513"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: oversize_subject @ findings.jsonl[2].subject", Lines(r.Out));
    }

    // ---- control characters anywhere ----

    [Theory]
    [InlineData("subject")]
    [InlineData("locator")]
    [InlineData("value")]
    public void ControlChar_InEachTextField_Rejected(string field)
    {
        var f = BundleFactory.Good();
        var d = f.Findings[1];
        switch (field)
        {
            case "subject": d.Subject = "exam\u0007ple.com"; break;
            case "locator": d.Locator = "answer\n[0]"; break;
            default: d.Value = "203.0.113.10\t"; break;
        }

        var r = Run("verify", Bundle(f, "cc-" + field));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: control_char @ findings.jsonl[2]." + field, Lines(r.Out));
    }

    [Fact]
    public void ControlChar_InPageSnapshotSubject_StillRejected()
    {
        var f = BundleFactory.Good();
        f.Findings[1] = new BundleFactory.FindingDef
        {
            Type = "page_snapshot", Subject = "ref\u0001", Value = "s", Locator = "/html",
            Confidence = 0.5, ArtifactName = "dns-001.txt",
        };
        var r = Run("verify", Bundle(f, "ccps"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: control_char @ findings.jsonl[2].subject", Lines(r.Out));
    }

    // ---- bundle-level (writer deviation c): exit 2, not 1 ----

    [Fact]
    public void MissingManifest_Is2()
    {
        var b = Bundle(BundleFactory.Good(), "nom");
        File.Delete(Path.Combine(b, "manifest.json"));
        var r = Run("ingest", b, "--dossier", Db("nom.db"));
        Assert.Equal(2, r.Code);
        Assert.Contains("error: manifest_missing", Lines(r.Out));
        Assert.False(File.Exists(Db("nom.db")));
    }

    [Fact]
    public void MissingFindings_Is2()
    {
        var b = Bundle(BundleFactory.Good(), "nof");
        File.Delete(Path.Combine(b, "findings.jsonl"));
        var r = Run("ingest", b, "--dossier", Db("nof.db"));
        Assert.Equal(2, r.Code);
        Assert.Contains("error: bundle_missing_findings", Lines(r.Out));
        Assert.False(File.Exists(Db("nof.db")));
        Assert.Equal(2, Run("verify", b).Code);
    }

    [Fact]
    public void MissingArtifactsDir_Is2()
    {
        var b = Bundle(BundleFactory.Good(), "noa");
        Directory.Delete(Path.Combine(b, "artifacts"), recursive: true);
        var r = Run("ingest", b, "--dossier", Db("noa.db"));
        Assert.Equal(2, r.Code);
        Assert.Contains("error: bundle_missing_artifacts", Lines(r.Out));
        Assert.False(File.Exists(Db("noa.db")));
        Assert.Equal(2, Run("verify", b).Code);
    }

    [Theory]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("\"str\"")]
    [InlineData("{\"module\":")]
    public void CorruptOrNonObjectManifest_Is2(string raw)
    {
        var f = BundleFactory.Good();
        f.RawManifestOverride = raw;
        var r = Run("ingest", Bundle(f, "cm"), "--dossier", Db("cm.db"));
        Assert.Equal(2, r.Code);
        Assert.Contains("error: manifest_invalid_json", Lines(r.Out));
        Assert.False(File.Exists(Db("cm.db")));
    }

    // ---- edges ----

    [Fact]
    public void EmptyFindings_ZeroRecords_IsValid_SpecSilenceAllows()
    {
        var b = Bundle(new BundleFactory(), "empty");
        Assert.Equal(0, new FileInfo(Path.Combine(b, "findings.jsonl")).Length);
        var v = Run("verify", b);
        Assert.Equal(0, v.Code);
        Assert.Contains("verify: ok records=0 artifacts=0", v.Out);

        var db = Db("empty.db");
        Assert.Equal(0, Run("ingest", b, "--dossier", db).Code);
        Assert.Equal(1, Scalar(db, "SELECT COUNT(*) FROM visits"));
        Assert.Equal(0, Scalar(db, "SELECT COUNT(*) FROM findings"));
    }

    [Theory]
    [InlineData("[1,2,3]")]
    [InlineData("\"just a string\"")]
    [InlineData("42")]
    [InlineData("null")]
    [InlineData("not json")]
    public void NonObjectJsonlLine_Rejected(string line)
    {
        var b = Bundle(BundleFactory.Good(), "nonobj");
        var lines = File.ReadAllLines(Path.Combine(b, "findings.jsonl"));
        lines[0] = line;
        RewriteFindings(b, lines);
        var r = Run("ingest", b, "--dossier", Db("nonobj.db"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: invalid_json @ findings.jsonl[1]", Lines(r.Out));
        Assert.False(File.Exists(Db("nonobj.db")));
    }

    [Fact]
    public void Evidence_MustPointToExistingArtifact()
    {
        var f = BundleFactory.Good();
        f.Findings[0].BlobShaOverride = new string('a', 64);
        var r = Run("verify", Bundle(f, "noart"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: sha_mismatch @ findings.jsonl[1].evidence.blob_sha", Lines(r.Out));
    }

    // ---- idempotency: proof, not claim ----

    private const string RowSum =
        "SELECT (SELECT COUNT(*) FROM findings)+(SELECT COUNT(*) FROM visits)+(SELECT COUNT(*) FROM evidence_links)+(SELECT COUNT(*) FROM blobs)";

    [Fact]
    public void ReIngest_OneSkipLine_NoRowGrowth_StoreAndBlobsByteIdentical()
    {
        var db = Db("idem.db");
        var b = Bundle(BundleFactory.Good(), "idem");
        Assert.Equal(0, Run("ingest", b, "--dossier", db).Code);
        var before = StoreHash(db);
        var rows = Scalar(db, RowSum);

        var r = Run("ingest", b, "--dossier", db);
        Assert.Equal(0, r.Code);
        Assert.Single(Lines(r.Out));
        Assert.StartsWith("skip: already ingested", Lines(r.Out)[0]);
        Assert.Equal(before, StoreHash(db));
        Assert.Equal(rows, Scalar(db, RowSum));
    }

    [Fact]
    public void ReIngest_DifferentTargetName_StillSkips()
    {
        var db = Db("idem2.db");
        var b = Bundle(BundleFactory.Good(), "idem2");
        Assert.Equal(0, Run("ingest", b, "--dossier", db, "--target", "t-one").Code);
        var before = StoreHash(db);
        var r = Run("ingest", b, "--dossier", db, "--target", "t-two");
        Assert.Equal(0, r.Code);
        Assert.Contains("skip: already ingested", r.Out);
        Assert.Equal(before, StoreHash(db));
    }

    [Fact]
    public void SecondDistinctBundle_SameTarget_AddsVisit_DedupesSharedBlobs()
    {
        var db = Db("two.db");
        Assert.Equal(0, Run("ingest", Bundle(BundleFactory.Good(), "b1"), "--dossier", db, "--target", "t").Code);
        var second = BundleFactory.Good();
        second.RunId = "run-0002";
        Assert.Equal(0, Run("ingest", Bundle(second, "b2"), "--dossier", db, "--target", "t").Code);
        Assert.Equal(1, Scalar(db, "SELECT COUNT(*) FROM targets"));
        Assert.Equal(2, Scalar(db, "SELECT COUNT(*) FROM visits"));
        Assert.Equal(4, Scalar(db, "SELECT COUNT(*) FROM findings"));
        Assert.Equal(2, Scalar(db, "SELECT COUNT(*) FROM blobs"));
        Assert.Equal(2, Directory.GetFiles(DossierStore.BlobDirFor(db)).Length);
    }

    [Fact]
    public void Store_IsWal_SchemaVersion1_AndHasSpecTables()
    {
        var db = Db("wal.db");
        Assert.Equal(0, Run("ingest", Bundle(BundleFactory.Good(), "w"), "--dossier", db).Code);
        Assert.Equal("wal", Text(db, "PRAGMA journal_mode").ToLowerInvariant());
        foreach (var t in new[] { "targets", "visits", "findings", "evidence_links", "blobs", "meta" })
        {
            Assert.Equal(1, Scalar(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='" + t + "'"));
        }

        Assert.Equal("1", Text(db, "SELECT value FROM meta WHERE key='schema_version'"));
    }

    [Fact]
    public void BlobArea_IsContentAddressed_NameIsSha256OfBytes()
    {
        var db = Db("ca.db");
        Assert.Equal(0, Run("ingest", Bundle(BundleFactory.Good(), "ca"), "--dossier", db).Code);
        var files = Directory.GetFiles(DossierStore.BlobDirFor(db));
        Assert.Equal(2, files.Length);
        foreach (var p in files)
        {
            Assert.Equal(Path.GetFileName(p), BundleFactory.Sha256File(p));
        }
    }

    // ---- normalization: one case each ----

    private int seq;

    private string Stored(string type, string subject)
    {
        var name = "n" + (++seq);
        var f = BundleFactory.Good();
        f.Findings.RemoveAt(1);
        f.Artifacts.RemoveAt(1);
        f.Findings[0].Type = type;
        f.Findings[0].Subject = subject;
        var db = Db(name + ".db");
        var r = Run("ingest", Bundle(f, name), "--dossier", db);
        Assert.True(r.Code == 0, r.Out);
        return Text(db, "SELECT subject FROM findings LIMIT 1");
    }

    [Theory]
    [InlineData("https://example.com/p?utm_source=a&keep=1", "https://example.com/p?keep=1")]
    [InlineData("https://example.com/p?utm_medium=a&utm_campaign=b&utm_x=c", "https://example.com/p")]
    [InlineData("https://example.com/p?fbclid=abc&keep=1", "https://example.com/p?keep=1")]
    [InlineData("https://example.com/p?gclid=abc&keep=1", "https://example.com/p?keep=1")]
    [InlineData("https://example.com/p?ysclid=abc&keep=1", "https://example.com/p?keep=1")]
    public void Normalize_TrackingParam_Dropped(string input, string expected) =>
        Assert.Equal(expected, Stored("http_response", input));

    [Theory]
    [InlineData("https://example.com:443/p", "https://example.com/p")]
    [InlineData("http://example.com:80/p", "http://example.com/p")]
    [InlineData("https://example.com:8443/p", "https://example.com:8443/p")]
    [InlineData("http://example.com:443/p", "http://example.com:443/p")]
    public void Normalize_Port_DefaultDropped_NonDefaultKept(string input, string expected) =>
        Assert.Equal(expected, Stored("http_response", input));

    [Fact]
    public void Normalize_Fragment_Dropped() =>
        Assert.Equal("https://example.com/p?a=1", Stored("http_response", "https://example.com/p?a=1#section-2"));

    [Fact]
    public void Normalize_QuerySorted() =>
        Assert.Equal("https://example.com/p?a=1&b=2&c=3", Stored("http_response", "https://example.com/p?c=3&a=1&b=2"));

    [Fact]
    public void Normalize_SchemeHostLowercased_PathCasePreserved() =>
        Assert.Equal("https://example.com/CasePath", Stored("http_response", "HTTPS://EXAMPLE.com/CasePath"));

    [Fact]
    public void Normalize_IdnaHostInUrl_BecomesAscii()
    {
        var s = Stored("http_response", "https://пример.испытание/p");
        Assert.StartsWith("https://xn--", s);
        Assert.All(s, c => Assert.True(c < 128));
        Assert.EndsWith("/p", s);
    }

    [Fact]
    public void Normalize_IdnaHostname_ExactPunycode() =>
        Assert.Equal("xn--e1afmkfd.xn--80akhbyknj4f", Stored("dns_record", "пример.испытание"));

    [Fact]
    public void Normalize_Hostname_UpperAndTrailingDot() =>
        Assert.Equal("example.com", Stored("dns_record", "EXAMPLE.Com."));

    [Fact]
    public void PageSnapshot_SubjectExempt_ButSameSubjectRejectedForOtherTypes()
    {
        Assert.Equal("PageRef: section-2", Stored("page_snapshot", "PageRef: section-2"));

        var f = BundleFactory.Good();
        f.Findings[0].Type = "dns_record";
        f.Findings[0].Subject = "PageRef: section-2";
        var r = Run("verify", Bundle(f, "psx2"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: bad_subject @ findings.jsonl[1].subject", Lines(r.Out));
    }

    // ---- custody ----

    [Fact]
    public void VerifyStore_Tamper_ExactLine_OnlyTamperedBlob()
    {
        var db = Db("cust.db");
        Assert.Equal(0, Run("ingest", Bundle(BundleFactory.Good(), "cust"), "--dossier", db).Code);
        var blobs = Directory.GetFiles(DossierStore.BlobDirFor(db)).OrderBy(p => p, StringComparer.Ordinal).ToArray();
        var data = File.ReadAllBytes(blobs[0]);
        data[^1] ^= 0x01;
        File.WriteAllBytes(blobs[0], data);

        var r = Run("verify-store", db);
        Assert.Equal(1, r.Code);
        var mism = Lines(r.Out).Where(l => l.StartsWith("custody: MISMATCH", StringComparison.Ordinal)).ToArray();
        Assert.Equal(new[] { "custody: MISMATCH " + Path.GetFileName(blobs[0]) }, mism);
    }

    [Fact]
    public void VerifyStore_MissingBlobFile_IsMismatch()
    {
        var db = Db("custm.db");
        Assert.Equal(0, Run("ingest", Bundle(BundleFactory.Good(), "custm"), "--dossier", db).Code);
        var blob = Directory.GetFiles(DossierStore.BlobDirFor(db)).First();
        File.Delete(blob);
        var r = Run("verify-store", db);
        Assert.Equal(1, r.Code);
        Assert.Contains("custody: MISMATCH " + Path.GetFileName(blob), Lines(r.Out));
    }

    [Fact]
    public void VerifyStore_TamperedSealInDb_IsMismatch()
    {
        var db = Db("custs.db");
        Assert.Equal(0, Run("ingest", Bundle(BundleFactory.Good(), "custs"), "--dossier", db).Code);
        string sha;
        using (var c = new SqliteConnection("Data Source=" + db + ";Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT sha256 FROM blobs ORDER BY sha256 LIMIT 1";
            sha = (string)cmd.ExecuteScalar()!;
            cmd.CommandText = "UPDATE blobs SET custody_seal='" + new string('0', 64) + "' WHERE sha256='" + sha + "'";
            cmd.ExecuteNonQuery();
        }

        var r = Run("verify-store", db);
        Assert.Equal(1, r.Code);
        Assert.Contains("custody: MISMATCH " + sha, Lines(r.Out));
    }

    [Fact]
    public void VerifyStore_Clean_Exit0_NoMismatchLines()
    {
        var db = Db("custok.db");
        Assert.Equal(0, Run("ingest", Bundle(BundleFactory.Good(), "custok"), "--dossier", db).Code);
        var r = Run("verify-store", db);
        Assert.Equal(0, r.Code);
        Assert.DoesNotContain("MISMATCH", r.Out);
    }

    // ---- locked store ----

    [Fact]
    public void LockedStore_ExactErrorLine_NewBundleNotIngested()
    {
        var db = Db("lock2.db");
        Assert.Equal(0, Run("ingest", Bundle(BundleFactory.Good(), "l1"), "--dossier", db).Code);
        var next = BundleFactory.Good();
        next.RunId = "run-0009";
        var nb = Bundle(next, "l2");

        using (var locker = new SqliteConnection("Data Source=" + db + ";Pooling=False"))
        {
            locker.Open();
            using var begin = locker.CreateCommand();
            begin.CommandText = "BEGIN EXCLUSIVE";
            begin.ExecuteNonQuery();
            var r = Run("ingest", nb, "--dossier", db);
            Assert.Equal(2, r.Code);
            Assert.Contains("error: store_locked", Lines(r.Out).Concat(Lines(r.Err)).ToArray());
            using var rb = locker.CreateCommand();
            rb.CommandText = "ROLLBACK";
            rb.ExecuteNonQuery();
        }

        Assert.Equal(1, Scalar(db, "SELECT COUNT(*) FROM visits"));
    }

    // ---- determinism ----

    [Fact]
    public void Rejections_AreDeterministic_NoWallClockBytes()
    {
        var f = BundleFactory.Good();
        f.Findings[0].Type = "nope";
        f.Findings[1].Value = new string('x', 5000);
        f.ForceRecordCount = 9;
        var b = Bundle(f, "det");
        var r1 = Run("ingest", b, "--dossier", Db("d1.db"));
        Thread.Sleep(1100);
        var r2 = Run("ingest", b, "--dossier", Db("d2.db"));
        Assert.Equal(1, r1.Code);
        Assert.Equal(r1.Out, r2.Out);
        Assert.DoesNotMatch(@"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", r1.Out);
        Assert.DoesNotContain(DateTime.UtcNow.Year + "-", r1.Out);
        Assert.DoesNotContain(dir, r1.Out);
    }

    [Fact]
    public void Rejections_OrderedByRecord()
    {
        var f = BundleFactory.Good();
        f.Findings[0].Type = "nope";
        f.Findings[1].Type = "nope2";
        var l = Lines(Run("verify", Bundle(f, "ord")).Out);
        Assert.True(Array.IndexOf(l, "reject: unknown_type @ findings.jsonl[1].type")
                    < Array.IndexOf(l, "reject: unknown_type @ findings.jsonl[2].type"));
    }

    // ---- CLI surface ----

    [Fact]
    public void Verify_CreatesNoFiles()
    {
        var b = Bundle(BundleFactory.Good(), "vro");
        var before = Directory.GetFiles(dir, "*", SearchOption.AllDirectories).Length;
        Assert.Equal(0, Run("verify", b).Code);
        Assert.Equal(before, Directory.GetFiles(dir, "*", SearchOption.AllDirectories).Length);
    }

    [Fact]
    public void BadTargetName_IsUsageError()
    {
        var r = Run("ingest", Bundle(BundleFactory.Good(), "tn"), "--dossier", Db("tn.db"), "--target", "a\u0001b");
        Assert.Equal(2, r.Code);
        Assert.False(File.Exists(Db("tn.db")));
    }
}
