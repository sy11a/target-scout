using System.Diagnostics;
using System.Text;
using Microsoft.Data.Sqlite;
using TsDossier;
using Xunit;

namespace TsDossier.Tests;

/// <summary>Pins the L1 sweep fixes (dedupe, unreadable artifacts, top-level guard). Synthetic data only.</summary>
[System.Runtime.Versioning.SupportedOSPlatform("linux")]
public sealed class SweepTests : IDisposable
{
    private readonly string dir;
    private readonly List<string> restore = new();

    public SweepTests()
    {
        dir = Path.Combine(Path.GetTempPath(), "tsdossier-sweep-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
    }

    public void Dispose()
    {
        foreach (var p in restore)
        {
            try
            {
                File.SetUnixFileMode(p, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            catch (Exception) { }
        }

        try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
    }

    private static (int Code, string Out, string Err) Run(params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        var code = Cli.Run(args, o, e);
        return (code, o.ToString(), e.ToString());
    }

    private static long Scalar(string db, string sql)
    {
        using var conn = new SqliteConnection($"Data Source={db};Mode=ReadWrite;Pooling=False");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return (long)cmd.ExecuteScalar()!;
    }

    private static string[] Lines(string s) => s.Split('\n', StringSplitOptions.RemoveEmptyEntries);

    [Fact]
    public void duplicate_content_artifacts_dedupe()
    {
        var f = BundleFactory.Good();
        var same = Encoding.UTF8.GetBytes("identical synthetic bytes for example.com\n");
        f.Artifacts.Clear();
        f.Artifacts.Add(new BundleFactory.ArtifactDef { Name = "a-001.txt", Content = same });
        f.Artifacts.Add(new BundleFactory.ArtifactDef { Name = "a-002.txt", Content = same });
        f.Findings[0].ArtifactName = "a-001.txt";
        f.Findings[1].ArtifactName = "a-002.txt";
        var b = Path.Combine(dir, "dup");
        f.Write(b);
        var db = Path.Combine(dir, "dup.db");

        var r = Run("ingest", b, "--dossier", db);
        Assert.Equal(0, r.Code);
        Assert.Equal(1, Scalar(db, "SELECT COUNT(*) FROM blobs"));
        Assert.Equal(2, Scalar(db, "SELECT COUNT(*) FROM evidence_links"));
        Assert.Equal(1, Scalar(db, "SELECT COUNT(DISTINCT blob_sha) FROM evidence_links"));
        var v = Run("verify-store", db);
        Assert.Equal(0, v.Code);
        Assert.Contains("custody: OK blobs=1", v.Out);
    }

    [Fact]
    public void unreadable_artifact_rejected()
    {
        var b = Path.Combine(dir, "unread");
        BundleFactory.Good().Write(b);
        var art = Path.Combine(b, "artifacts", "dns-001.txt");
        restore.Add(art);
        File.SetUnixFileMode(art, UnixFileMode.None);
        var r = Run("ingest", b, "--dossier", Path.Combine(dir, "unread.db"));
        Assert.Equal(1, r.Code);
        Assert.Contains("reject: unreadable_artifact @ artifacts/dns-001.txt", Lines(r.Out));
        Assert.False(File.Exists(Path.Combine(dir, "unread.db")));
    }

    [Fact]
    public async Task top_level_guard_no_traceback()
    {
        // Run the real entry point (Program.cs holds the guard) out of process.
        var b = Path.Combine(dir, "guard");
        BundleFactory.Good().Write(b);
        var storeAsDir = Path.Combine(dir, "store-is-a-dir.db");
        Directory.CreateDirectory(storeAsDir);

        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = dir,
        };
        psi.ArgumentList.Add(typeof(Cli).Assembly.Location);
        psi.ArgumentList.Add("ingest");
        psi.ArgumentList.Add(b);
        psi.ArgumentList.Add("--dossier");
        psi.ArgumentList.Add(storeAsDir);
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await p.WaitForExitAsync(cts.Token);
        var so = await stdout;
        var se = await stderr;

        Assert.Equal(2, p.ExitCode);
        Assert.Equal("", so);
        var l = Lines(se);
        Assert.Single(l);
        Assert.Matches(@"^error: unexpected \w+$", l[0]);
        Assert.DoesNotContain("   at ", se);
        Assert.DoesNotContain(dir, se);
        Assert.DoesNotContain("/", se);
    }

    [Fact]
    public void chmod_dir_artifacts_fatal()
    {
        var b = Path.Combine(dir, "nodir");
        BundleFactory.Good().Write(b);
        var ad = Path.Combine(b, "artifacts");
        restore.Add(ad);
        File.SetUnixFileMode(ad, UnixFileMode.None);
        var r = Run("ingest", b, "--dossier", Path.Combine(dir, "nodir.db"));
        Assert.Equal(2, r.Code);
        Assert.Contains("error: artifacts_unreadable", r.Out + r.Err);
    }
}
