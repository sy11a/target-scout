using System.Text.Json;
using Xunit;
using Xunit.Abstractions;

namespace TsBoxBroker.Tests;

/// <summary>
/// Shared test plumbing. SYNTHETIC ONLY: every address here is a desk-local
/// container/bridge address or an RFC 5737 documentation address; no real
/// target ever appears in a fixture or an assertion (absolute rule). The
/// egress verifier is a fixture CONTAINER on the desk's egress bridge — the
/// rootless netns cannot reach a host-bound listener (empirical finding).
/// </summary>
public static class Support
{
    /// <summary>Copy of tools/ts_budget_addon.py, dropped next to the tests.</summary>
    public static string AddonPath =>
        Path.Combine(AppContext.BaseDirectory, "ts_budget_addon.py");

    /// <summary>
    /// The repo's real tools/ dir (walking up from the test bin). The broker
    /// mounts THIS read-only into the lane container: dirs under the desk
    /// /tmp are not visible to containers here, repo paths are.
    /// </summary>
    public static string RepoToolsDir()
    {
        var d = AppContext.BaseDirectory;
        for (var i = 0; i < 8; i++)
        {
            d = Path.GetFullPath(Path.Combine(d, ".."));
            if (File.Exists(Path.Combine(d, "tools", "ts_budget_addon.py")))
            {
                return Path.Combine(d, "tools");
            }
        }

        return AppContext.BaseDirectory;
    }

    /// <summary>Which python runs the addon self-test; null = none on desk.</summary>
    public static string? Python =>
        Proc.Try("python3", new[] { "-I", "--version" }) is not null ? "python3" : null;

    /// <summary>Run the CLI exactly as the desk would.</summary>
    public static (int Code, string Out, string Err) Run(params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        var code = Cli.Run(args, o, e);
        return (code, o.ToString(), e.ToString());
    }

    /// <summary>Write a policy file allowing only the listed module ids.</summary>
    public static string WritePolicy(string dir, string socketPath, params string[] allow)
    {
        var path = Path.Combine(dir, "policy.yaml");
        File.WriteAllText(path,
            "slotctl_socket: " + socketPath + "\n"
            + "allow:\n" + string.Join("", allow.Select(a => "  - " + a + "\n")));
        Environment.SetEnvironmentVariable("TSB_POLICY", path);
        return path;
    }
}

/// <summary>
/// Desk-local egress verifier FIXTURE: a container on the egress bridge
/// answering plain 200s (python http.server). Named tsb-test-verifier so
/// nothing ever looks like a stray lane; cleaned up by the test.
/// </summary>
public sealed class VerifierFixture : IDisposable
{
    public const string Name = "tsb-test-verifier";
    public const int Port = 8099;

    private readonly string image;

    public VerifierFixture(string egressNet, string image, ITestOutputHelper? log = null)
    {
        this.image = image;
        EgressNet = egressNet;
        Proc.Try("podman", new[] { "rm", "-f", "--ignore", Name });
        var r = Proc.Try("podman", new[] { "run", "-d", "--name", Name,
            "--network", egressNet, image, "python3", "-m", "http.server",
            Port.ToString() });
        if (r is null)
        {
            Ip = "";
            return;
        }

        // wait for the address, then for the listener
        Ip = WaitForIp();
        log?.WriteLine($"verifier fixture {Name} ip={Ip}");
    }

    public string EgressNet { get; }
    public string Ip { get; }
    public bool Up => Ip.Length > 0;
    public string Url => "http://" + Ip + ":" + Port;

    private string WaitForIp()
    {
        for (var i = 0; i < 20; i++)
        {
            var ins = Proc.Try("podman", new[] { "inspect", Name });
            if (ins is not null)
            {
                try
                {
                    using var doc = JsonDocument.Parse(ins.StdOut);
                    foreach (var c in doc.RootElement.EnumerateArray())
                    {
                        if (c.TryGetProperty("NetworkSettings", out var ns)
                            && ns.TryGetProperty("Networks", out var nets)
                            && nets.TryGetProperty(EgressNet, out var net)
                            && net.TryGetProperty("IPAddress", out var ip)
                            && ip.GetString() is { Length: > 0 } s)
                        {
                            return s;
                        }
                    }
                }
                catch (JsonException)
                {
                    // container still starting — poll again
                }
            }

            Thread.Sleep(500);
        }

        return "";
    }

    public void Dispose()
    {
        Proc.Try("podman", new[] { "rm", "-f", "--ignore", Name });
    }
}

/// <summary>
/// The desk is a SINGLETON: one podman daemon whose rootless netns exists
/// only while ≥1 container is attached (tearing the netns down kills every
/// attached container's process — observed: a concurrent class's probe
/// cleanup killed the lifecycle lane's live mitmdump), and the in-process
/// Cli.Run reads process env (TSB_VERIFIER / TSB_POLICY) that other classes
/// overwrite. Every class that touches podman or those env vars therefore
/// runs SERIALIZED in this collection; pure unit classes stay parallel.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class PodmanDeskCollection
{
    public const string Name = "tsb-desk";
}

/// <summary>
/// podman presence probe for the integration tier (spec §Testing: skippable
/// when no podman; IT IS present on this desk, so these run).
/// </summary>
public sealed class PodmanSupport
{
    private static readonly Lazy<bool> AvailableLazy = new(() =>
        Proc.Try("podman", new[] { "info", "--format", "{{.Host.Arch}}" }) is not null);

    public static bool Available => AvailableLazy.Value;
}

/// <summary>Integration facts discovered from the live desk (podman 6.x).</summary>
public static class Desk
{
    /// <summary>Egress bridge network the lane attaches to ("podman" default).</summary>
    public static string EgressNet()
    {
        var v = Environment.GetEnvironmentVariable("TSB_EGRESS_NET");
        if (!string.IsNullOrWhiteSpace(v))
        {
            return v.Trim();
        }

        if (Proc.Try("podman", new[] { "network", "exists", "podman" }) is not null)
        {
            return "podman";
        }

        var first = Proc.Try("podman", new[]
        {
            "network", "ls", "--format", "{{.Name}}",
        });
        return first?.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0) ?? "podman";
    }

    /// <summary>
    /// Image usable for the lane mitmdump + canary (python3 needed). Prefers
    /// an env override; otherwise the mitmproxy image (pulled once by the
    /// desk setup — image pulls are desk setup, never lane traffic).
    /// </summary>
    public static string LaneImage(ITestOutputHelper? log = null)
    {
        var v = Environment.GetEnvironmentVariable("TSB_MITM_IMAGE");
        var image = string.IsNullOrWhiteSpace(v) ? "ghcr.io/mitmproxy/mitmproxy:11" : v.Trim();
        if (Proc.Try("podman", new[] { "image", "exists", image }) is null)
        {
            log?.WriteLine($"pulling lane image {image} (desk setup, one-time)");
            Proc.Run("test-setup", "podman", new[] { "pull", image }, new StringWriter());
        }

        return image;
    }
}
