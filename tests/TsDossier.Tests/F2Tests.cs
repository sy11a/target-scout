using System.Text.Json.Nodes;
using TsDossier;
using Xunit;

namespace TsDossier.Tests;

/// <summary>Pins review fixes FIX-a/b/c. Synthetic data only.</summary>
public sealed class F2Tests : IDisposable
{
    private readonly string dir;

    public F2Tests()
    {
        dir = Path.Combine(Path.GetTempPath(), "tsdossier-f2-" + Guid.NewGuid().ToString("N"));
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

    private static (int Code, string Out, string Err) Run(params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        var code = Cli.Run(args, o, e);
        return (code, o.ToString(), e.ToString());
    }

    private static string[] Lines(string s) => s.Split('\n', StringSplitOptions.RemoveEmptyEntries);

    private string Outside(string name)
    {
        var p = Path.Combine(dir, name);
        File.WriteAllText(p, "synthetic outside file\n");
        return p;
    }

    [Fact]
    public void symlink_artifact_rejected()
    {
        var b = Bundle(BundleFactory.Good(), "sym-art");
        var target = Outside("outside.txt");
        var art = Path.Combine(b, "artifacts", "dns-001.txt");
        File.Delete(art);
        File.CreateSymbolicLink(art, target);
        var db = Path.Combine(dir, "sym-art.db");
        var r = Run("ingest", b, "--dossier", db);
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: not_regular_file @ artifacts/dns-001.txt", Lines(r.Out));
        Assert.False(File.Exists(db));
    }

    [Fact]
    public void symlink_manifest_rejected()
    {
        var b = Bundle(BundleFactory.Good(), "sym-man");
        var real = Path.Combine(dir, "real-manifest.json");
        var man = Path.Combine(b, "manifest.json");
        File.Move(man, real);
        File.CreateSymbolicLink(man, real);
        var r = Run("ingest", b, "--dossier", Path.Combine(dir, "sym-man.db"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: not_regular_file @ manifest.json", Lines(r.Out));
    }

    [Fact]
    public async Task fifo_findings_rejected()
    {
        var b = Bundle(BundleFactory.Good(), "fifo-find");
        var fp = Path.Combine(b, "findings.jsonl");
        File.Delete(fp);
        using (var mk = System.Diagnostics.Process.Start("mkfifo", fp))
        {
            mk.WaitForExit();
            Assert.Equal(0, mk.ExitCode);
        }
        try
        {
            var task = Task.Run(() => Run("ingest", b, "--dossier", Path.Combine(dir, "fifo-find.db")));
            (int Code, string Out, string Err) r;
            try { r = await task.WaitAsync(TimeSpan.FromSeconds(30)); }
            catch (TimeoutException)
            {
                // unblock a hung reader so the test process can finish, then fail
                try { using var w = new FileStream(fp, FileMode.Open, FileAccess.Write); } catch { }
                Assert.Fail("ingest hung on FIFO findings.jsonl");
                return;
            }
            Assert.Equal(1, r.Code);
            Assert.Contains("reject: not_regular_file @ findings.jsonl", Lines(r.Out));
        }
        finally { try { File.Delete(fp); } catch (IOException) { } }
    }

    [Fact]
    public async Task symlink_findings_rejected()
    {
        var b = Bundle(BundleFactory.Good(), "sym-find");
        var fp = Path.Combine(b, "findings.jsonl");
        File.Delete(fp);
        File.CreateSymbolicLink(fp, "/dev/null");
        var task = Task.Run(() => Run("ingest", b, "--dossier", Path.Combine(dir, "sym-find.db")));
        var r = await task.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: not_regular_file @ findings.jsonl", Lines(r.Out));
    }

    [Fact]
    public void control_char_in_key_sanitized()
    {
        var b = Bundle(BundleFactory.Good(), "ctl");
        var fp = Path.Combine(b, "findings.jsonl");
        var lines = File.ReadAllLines(fp);
        var o = JsonNode.Parse(lines[0])!.AsObject();
        o["bad\nkey"] = "x"; // serialized as an escape; decodes to a raw newline in the key
        lines[0] = o.ToJsonString();
        File.WriteAllLines(fp, lines);
        var mp = Path.Combine(b, "manifest.json");
        var m = JsonNode.Parse(File.ReadAllText(mp))!.AsObject();
        m["sha256"]!["findings.jsonl"] = BundleFactory.Sha256File(fp);
        File.WriteAllText(mp, m.ToJsonString());

        var r = Run("ingest", b, "--dossier", Path.Combine(dir, "ctl.db"));
        Assert.Equal(1, r.Code);
        var all = Lines(r.Out);
        Assert.Single(all);
        Assert.Equal("reject: unknown_key @ findings.jsonl[1].bad\\u000akey", all[0]);
        Assert.DoesNotContain("ingest:", r.Out);
    }

    [Fact]
    public void rejections_not_suppressed_after_earlier()
    {
        var f = BundleFactory.Good();
        f.Artifacts.Add(new BundleFactory.ArtifactDef { Name = "x-003.txt", Content = [1, 2, 3] });
        f.Findings.Add(new BundleFactory.FindingDef
        {
            Type = "dns_record",
            Subject = "example.com",
            Value = "203.0.113.11",
            Locator = "answer[1]",
            ArtifactName = "x-003.txt",
            BlobShaOverride = new string('a', 64),
        });
        f.ForceRecordCount = 2; // actual 3 -> count_mismatch
        var b = Bundle(f, "multi");
        var r = Run("verify", b);
        Assert.Equal(1, r.Code);
        var l = Lines(r.Out);
        Assert.Contains("reject: count_mismatch @ $.counts.records", l);
        Assert.Contains("reject: sha_mismatch @ findings.jsonl[3].evidence.blob_sha", l);
    }
}
