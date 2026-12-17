using System.Text.Json;
using Xunit;
using Xunit.Abstractions;

namespace TsBoxBroker.Tests;

/// <summary>
/// Tier 2 — the REAL podman (spec §Testing). Synthetic only: the egress
/// verifier is a fixture container on the desk's egress bridge; the "direct
/// egress" probe points at the RFC 5737 documentation address, never a real
/// target. Excludable on desks without podman (`--filter
/// Category!=Integration`); they RUN here (podman present).
/// </summary>
[Trait("Category", "Integration")]
[Collection(PodmanDeskCollection.Name)]
public sealed class NetnsDiscoveryTests
{
    private readonly ITestOutputHelper log;

    public NetnsDiscoveryTests(ITestOutputHelper log) => this.log = log;

    /// <summary>
    /// Spec-time check §9 resolved EMPIRICALLY (pinned here, mirrored in
    /// Nft.cs): rootless podman's bridge networks live in ONE pasta-kept
    /// rootless netns at $XDG_RUNTIME_DIR/containers/networks/rootless-netns/
    /// rootless-netns (present only while a container is attached); plain
    /// nsenter and plain nft are permission-denied; the only entry is
    /// `podman unshare nsenter --net=<path>`; netavark ships no nft rules
    /// of its own. The detector must pick that wrapper, and scripted rules
    /// must flow through stdin (`nft -f -`, since the wrapper cannot see
    /// desk files).
    /// </summary>
    [PodmanFact]
    public void Rootless_netns_lands_where_the_detector_looks()
    {
        // hermetic: leftover lanes keep the rootless netns alive, which is
        // exactly what the first assertion pins — clear them first
        Support.Run("panic", "--disarm");
        Support.Run("gc", "--prune", "--older-than", "0m");
        Proc.Try("podman", new[] { "network", "rm", "--force", "tsb-netns-probe-net" });
        Proc.Try("podman", new[] { "rm", "-f", "--ignore", "tsb-netns-probe-ctr" });

        Assert.NotNull(Proc.Try("podman", new[] { "network", "create", "--internal",
            "--subnet", "10.66.254.0/24", "tsb-netns-probe-net" }));

        // with NO container attached the netns SHOULD be gone (pasta keeps it
        // only while containers use it) — observed empirically on an idle
        // desk, but other desk processes may hold it up, so this is logged,
        // not asserted
        log.WriteLine("rootless netns up before attach: "
            + (Nft.RootlessNetnsPath() is not null));

        // image ensured BEFORE the probe run: a cold image pull inside this
        // `podman run` once blew a silent Proc.Try 60s cap (leg 056, SIGTERM
        // mid-pull) — resolve it explicitly with a pull-budgeted call first
        var image = Desk.LaneImage(log);
        var (probeRun, probeFail) = Proc.TryRun("podman", new[]
        {
            "run", "-d", "--name", "tsb-netns-probe-ctr",
            "--network", "tsb-netns-probe-net", image, "sleep", "30",
        }, 240);
        Assert.True(probeRun is { Code: 0 },
            $"probe container failed to start: {probeFail} {probeRun?.StdErr}");
        try
        {
            var path = Nft.RootlessNetnsPath();
            Assert.True(path is not null,
                "rootless netns path must exist once a container is attached");
            log.WriteLine($"rootless netns: {path}");

            // plain nsenter cannot reassociate from the host user ns
            var plainNs = Proc.Try("nsenter", new[] { "--net=" + path, "nft", "list", "ruleset" });
            log.WriteLine("plain nsenter works: " + (plainNs is not null));

            // unshare+nsenter is the only entry, and it can run nft
            var entered = Proc.Try("podman", new[]
            {
                "unshare", "nsenter", "--net=" + path, "nft", "list", "ruleset",
            });
            Assert.NotNull(entered); // THE pinned finding

            // stdin scripts are the only way to place rules (no desk files,
            // no CLI argv scripting) — put a probe table through and see it
            var scripted = Proc.Try("podman", new[]
            {
                "unshare", "nsenter", "--net=" + path, "nft", "-f", "-",
            }, stdin: "add table inet tsb-netns-probe-table\n");
            Assert.NotNull(scripted);

            var listed = Proc.Try("podman", new[]
            {
                "unshare", "nsenter", "--net=" + path, "nft", "list", "ruleset",
            });
            Assert.NotNull(listed);
            Assert.Contains("tsb-netns-probe-table", listed!.StdOut);
            Proc.Try("podman", new[]
            {
                "unshare", "nsenter", "--net=" + path, "nft", "-f", "-",
            }, stdin: "delete table inet tsb-netns-probe-table\n");

            // the detector, asked live, picks this same wrapper
            var detector = Nft.Detect(new StringWriter(), retrySeconds: 2);
            Assert.NotNull(detector);
            log.WriteLine($"Nft.Detect chose: {detector!.Describe}");
            Assert.Contains(path, detector.Describe);
        }
        finally
        {
            Proc.Try("podman", new[] { "rm", "-f", "--ignore", "tsb-netns-probe-ctr" });
            Proc.Try("podman", new[] { "network", "rm", "--force", "tsb-netns-probe-net" });
        }
    }
}

[Trait("Category", "Integration")]
[Collection(PodmanDeskCollection.Name)]
public sealed class ProvisionLifecycleTests : IDisposable
{
    private readonly ITestOutputHelper log;
    private readonly string dir;
    private readonly string egressNet;
    private readonly string image;
    private readonly VerifierFixture? verifier;

    public ProvisionLifecycleTests(ITestOutputHelper log)
    {
        this.log = log;
        dir = Path.Combine(Path.GetTempPath(), "tsb-lifecycle-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        // a BRIDGE egress (the pasta-mode default network has no container-
        // to-container path, so the lane could never reach a fixture there)
        egressNet = "tsb-egress-bridge";
        if (PodmanSupport.Available)
        {
            Proc.Try("podman", new[] { "network", "create", egressNet }); // exists-tolerant
            image = Desk.LaneImage(log);
            verifier = new VerifierFixture(egressNet, image, log);
        }
        else
        {
            image = "ghcr.io/mitmproxy/mitmproxy:11";
        }
    }

    public void Dispose()
    {
        verifier?.Dispose();
        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch (IOException)
        {
            // best-effort cleanup
        }
    }

    private string NewRunId() => "lifecycle-" + Guid.NewGuid().ToString("N")[..8];

    /// <summary>Desk env the broker needs for a live provision.</summary>
    private void SetDeskEnv()
    {
        Assert.True(verifier is { Up: true }, "verifier fixture must be up");

        // hermetic desk: a previous run's ARMED kill-switch or orphan lanes
        // would poison this run — clear both before provisioning
        Support.Run("panic", "--disarm");
        Support.Run("gc", "--prune", "--older-than", "0m");

        var socket = Path.Combine(dir, "slotctl.sock");
        if (!File.Exists(socket))
        {
            File.WriteAllText(socket, "");
            if (OperatingSystem.IsLinux())
            {
                File.SetUnixFileMode(socket, (UnixFileMode)384); // 0o600
            }
        }

        Support.WritePolicy(dir, socket, "httpx-probe");
        Environment.SetEnvironmentVariable("TSB_VERIFIER", verifier!.Url);
        Environment.SetEnvironmentVariable("TSB_EGRESS_NET", egressNet);
        Environment.SetEnvironmentVariable("TSB_MITM_IMAGE", image);
        // the broker mounts this DIRECTORY read-only into the lane container
        // (single-file binds AND /tmp dirs are invisible to containers here)
        Environment.SetEnvironmentVariable("TSB_TOOLS_DIR", Support.RepoToolsDir());
    }

    private static string ContractPath =>
        Path.Combine(AppContext.BaseDirectory, "fixtures", "contract-httpx.yaml");

    [Fact]
    public void No_env_no_provision()
    {
        Environment.SetEnvironmentVariable("TSB_VERIFIER", null);
        var (code, _, err) = Support.Run("provision",
            "--contract", ContractPath, "--run-id", NewRunId(), "--jobdir", dir);
        Assert.Equal(2, code);
        Assert.Contains("TSB_VERIFIER", err);
    }

    [PodmanFact]
    public void Full_lifecycle_provision_canary_teardown_gc()
    {
        var runId = NewRunId();
        SetDeskEnv();
        var jobdir = Path.Combine(dir, "job");
        try
        {
            FullLifecycle(runId, jobdir);
        }
        finally
        {
            // never leave the desk lane-ridden: teardown + disarm no matter
            // what failed mid-test
            Support.Run("teardown", runId);
            Support.Run("panic", "--disarm");
        }
    }

    /// <summary>
    /// Canary fail-closed (spec item 5, the negative direction): a verifier
    /// the lane cannot reach makes the canary's lane-via probe fail, which
    /// must ARM the kill-switch and FAIL provision (exit 1) with everything
    /// rolled back. The dead endpoint is synthetic desk-local lab space
    /// (an unrouted RFC 1918-style address with no listener) — never a
    /// real target.
    /// </summary>
    [PodmanFact]
    public void Canary_failure_fails_provision_closed_and_arms_the_kill_switch()
    {
        var runId = NewRunId();
        SetDeskEnv();
        Environment.SetEnvironmentVariable("TSB_VERIFIER", "http://10.66.253.9:8099");
        var jobdir = Path.Combine(dir, "job-canary");
        try
        {
            var (code, @out, err) = Support.Run("provision",
                "--contract", ContractPath, "--run-id", runId, "--jobdir", jobdir);
            log.WriteLine("canary-fail provision err: " + err);
            Assert.Equal(1, code);
            Assert.DoesNotContain("# ts-boxbroker lane fragment", @out);
            Assert.Contains("canary FAILED", err);
            Assert.Contains("ARMED", err + @out);

            // the kill-switch is REALLY armed (drop rule in the panic chain)
            var detector = Nft.Detect(new StringWriter(), retrySeconds: 2);
            Assert.NotNull(detector);
            Assert.True(detector!.PanicIsArmed(), "panic chain must hold a drop");

            // and no NEW lane may be provisioned while armed (fail closed)
            var (code2, _, err2) = Support.Run("provision",
                "--contract", ContractPath, "--run-id", NewRunId(), "--jobdir", jobdir);
            Assert.Equal(1, code2);
            Assert.Contains("panic armed", err2);
        }
        finally
        {
            // restore the desk no matter what failed above
            Support.Run("panic", "--disarm");
            Support.Run("teardown", runId);
        }

        // rollback: the failed provision left NO lane behind
        var (scode, sout, _) = Support.Run("status", runId);
        Assert.Equal(0, scode);
        Assert.Contains("status: absent", sout);
    }

    private void FullLifecycle(string runId, string jobdir)
    {
        // -- provision
        var (code, @out, err) = Support.Run("provision",
            "--contract", ContractPath, "--run-id", runId, "--jobdir", jobdir);
        log.WriteLine("provision err: " + err);
        Assert.True(code == 0, $"provision failed: {err}");
        Assert.Matches(@"^# ts-boxbroker lane fragment", @out);

        // fragment carries the prepared lane (spec item 6)
        Assert.Contains($"network: tsb-{runId}-net", @out);
        Assert.Contains($"TS_RUN_ID: {runId}", @out);
        Assert.Contains("TS_BUDGET: 5000,200Mi", @out);
        Assert.Matches("TS_LANE: http://10\\.66\\.\\d+\\.2:8080", @out);
        Assert.Contains("/job/in:ro", @out);
        Assert.Contains("/job/out/artifacts:rw", @out); // contract output mount
        // broker-owned verdict dir exists host-side, module never mounted
        Assert.True(Directory.Exists(Path.Combine(jobdir, "verdict")));
        Assert.DoesNotContain("verdict", @out);
        var laneIp = ExtractLaneIp(@out);

        var (scode, sout, _) = Support.Run("status", runId);
        log.WriteLine("status right after provision:\n" + sout);
        Assert.Equal(0, scode);
        Assert.Contains("status: provisioned", sout);

        // -- idempotency: second provision of the same id is a no-op
        var (code2, out2, _) = Support.Run("provision",
            "--contract", ContractPath, "--run-id", runId, "--jobdir", jobdir);
        Assert.Equal(0, code2);
        Assert.Equal("skip: already provisioned\n", out2);

        // -- leak is REALLY blocked (independent check on the live lane):
        //    direct egress from the run net must fail BOTH to the outside
        //    (RFC 5737) and to the verifier without the proxy.
        string PyProbe(string extra) =>
            "import socket,sys,time,urllib.request\n" + extra;
        var directCheck = Proc.Run("test-direct", "podman", new[]
        {
            "run", "--rm", $"--network=tsb-{runId}-net", image, "python3", "-c",
            PyProbe(
                "try:\n" +
                "    socket.create_connection((\"192.0.2.1\", 80), timeout=4)\n" +
                "    print(\"LEAK-OUTSIDE\"); sys.exit(3)\n" +
                "except Exception:\n" +
                "    print(\"OUTSIDE-BLOCKED\")\n" +
                "try:\n" +
                $"    urllib.request.urlopen(\"{verifier!.Url}/\", timeout=6)\n" +
                "    print(\"LEAK-VERIFIER\"); sys.exit(6)\n" +
                "except Exception:\n" +
                "    print(\"VERIFIER-DIRECT-BLOCKED\")\n"),
        }, new StringWriter());
        Assert.NotNull(directCheck);
        Assert.Contains("OUTSIDE-BLOCKED", directCheck!.StdOut);
        Assert.Contains("VERIFIER-DIRECT-BLOCKED", directCheck.StdOut);

        // -- lane flow green: verifier via the mitmproxy lane
        (StepResult? Code, string Out) laneVia()
        {
            var (r, fail) = Proc.TryRun("podman", new[]
            {
                "run", "--rm", $"--network=tsb-{runId}-net", image, "python3", "-c",
                PyProbe(
                    "op = urllib.request.build_opener(urllib.request.ProxyHandler(\n" +
                    $"    {{\"http\": \"http://{laneIp}:8080\"}}))\n" +
                    "last = None\n" +
                    "for _ in range(5):\n" +
                    "    try:\n" +
                    $"        r = op.open(\"{verifier!.Url}/\", timeout=60)\n" +
                    "        sys.exit(0 if 200 <= r.status < 300 else 4)\n" +
                    "    except Exception as e:\n" +
                    "        last = e\n" +
                    "        time.sleep(2)\n" +
                    "print(\"LANE_BROKEN\", last); sys.exit(4)\n"),
            }, 240);
            return (r, fail ?? "");
        }

        var (before, beforeFail) = laneVia();
        Assert.True(before is { Code: 0 },
            $"lane flow broken before arm: {before?.StdOut} {before?.StdErr} {beforeFail}");

        // -- kill-switch arm cuts the ESTABLISHED lane flow...
        var (acode, aout, aerr) = Support.Run("panic", "--arm");
        log.WriteLine($"panic arm: code={acode} out={aout} err={aerr}");
        Assert.Equal(0, acode);
        Assert.True(Proc.Try("podman", new[]
        {
            "unshare", "nsenter", "--net=" + Nft.RootlessNetnsPath()!,
            "nft", "list", "chain", "inet", "tsb-panic", "panic",
        })!.StdOut.Contains("drop"), "panic chain must hold the drop rule");
        Assert.Equal("exited", new Podman(Console.Out, Console.Error)
            .ContainerState(Names.Mitm(runId))); // the lane cut: mitm stopped
        var (during, duringFail) = laneVia();
        Assert.True(during is { Code: > 0 },
            $"lane flow was NOT cut while armed: {during?.Code} {during?.StdOut} {duringFail}");
        log.WriteLine("lane flow cut while armed");

        // ...and disarm restores it
        Assert.Equal(0, Support.Run("panic", "--disarm").Code);
        var (after, afterFail) = laneVia();
        Assert.True(after is { Code: 0 },
            $"lane flow broken after disarm: {after?.StdOut} {after?.StdErr} {afterFail}");

        // -- teardown verifies no tsb-<id> remnants anywhere
        var (tcode, tout, terr) = Support.Run("teardown", runId);
        log.WriteLine("teardown err: " + terr);
        Assert.Equal(0, tcode);
        Assert.Contains($"teardown: ok run={runId}", tout);

        var psCheck = Proc.Try("podman", new[]
        {
            "ps", "-a", "--filter", $"name=tsb-{runId}", "--format", "{{.Names}}",
        });
        Assert.NotNull(psCheck);
        Assert.Equal("", psCheck!.StdOut.Trim()); // `podman ps -a` clean

        // -- gc sees nothing left for this desk
        var (gcode, gout, _) = Support.Run("gc");
        Assert.Equal(0, gcode);
        Assert.Contains("gc:", gout);
        Assert.DoesNotContain(runId, gout);
    }

    private static string ExtractLaneIp(string fragment)
    {
        var line = fragment.Split('\n')
            .First(l => l.TrimStart().StartsWith("TS_LANE:", StringComparison.Ordinal));
        return line.Split('/')[2].Split(':')[0];
    }
}
