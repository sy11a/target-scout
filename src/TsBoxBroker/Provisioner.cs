namespace TsBoxBroker;

using System.Globalization;

/// <summary>
/// The provision / teardown / gc / status / panic verbs (spec
/// box-broker-l3.md). Fail closed everywhere: any step that cannot be proven
/// done fails the verb, and a mid-provision failure tears down everything
/// already created. No credentials ever enter a box (D8); no target facts
/// ever enter broker state — state IS the naming convention tsb-&lt;id&gt;-*.
/// </summary>
public sealed class Provisioner
{
    private readonly TextWriter @out;
    private readonly TextWriter err;

    public Provisioner(TextWriter @out, TextWriter err)
    {
        this.@out = @out;
        this.err = err;
    }

    private static string Env(string name)
    {
        var v = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrWhiteSpace(v) ? "" : v.Trim();
    }

    // ------------------------------------------------------------------ provision

    public int Provision(string contractPath, string runId, string jobDir)
    {
        if (!Names.ValidRunId(runId))
        {
            err.WriteLine("broker: config bad run-id (kebab, 1..64, no edge/double separators)");
            return 2;
        }

        var (contract, cerr) = Contracts.Load(contractPath);
        if (contract is null)
        {
            err.WriteLine($"broker: config {cerr}");
            return 2;
        }

        // desk-local egress verifier — REQUIRED, no default (nothing in this
        // tool may ever point at the internet; the verifier is desk-local).
        var verifier = Env("TSB_VERIFIER");
        if (!Uri.TryCreate(verifier, UriKind.Absolute, out var vUri)
            || (vUri.Scheme != "http" && vUri.Scheme != "https"))
        {
            err.WriteLine("broker: config TSB_VERIFIER missing (desk-local http endpoint)");
            return 2;
        }

        var slot = Slotctl.Check(contract.Id, err);
        if (slot != 0)
        {
            return slot == 1 ? 1 : 2;
        }

        if (!Directory.Exists(jobDir))
        {
            try
            {
                Directory.CreateDirectory(jobDir);
            }
            catch (IOException)
            {
                err.WriteLine("broker: config jobdir not creatable");
                return 2;
            }
        }

        var podman = new Podman(@out, err);

        // idempotency: second provision of the same run-id is a no-op
        if (podman.NetworkExists(Names.Net(runId)))
        {
            @out.WriteLine("skip: already provisioned");
            return 0;
        }

        // kill-switch armed: no NEW lanes, fail closed (existing run ids may
        // still idempotently skip / teardown / status above)
        var armed = Nft.Detect(err, retrySeconds: 2);
        if (armed is not null && armed.PanicIsArmed())
        {
            err.WriteLine("broker: panic armed — provision refused (panic --disarm first)");
            return 1;
        }

        var toolsDir = Env("TSB_TOOLS_DIR");
        if (toolsDir.Length == 0)
        {
            toolsDir = AppContext.BaseDirectory;
        }

        var addonPath = Path.Combine(toolsDir, "ts_budget_addon.py");
        if (!File.Exists(addonPath))
        {
            err.WriteLine("broker: config budget addon missing (tools/ts_budget_addon.py)");
            return 2;
        }

        var mitmImage = Env("TSB_MITM_IMAGE") is { Length: > 0 } img
            ? img
            : "ghcr.io/mitmproxy/mitmproxy:11";
        var egressNet = Env("TSB_EGRESS_NET") is { Length: > 0 } enet ? enet : "podman";
        if (!podman.NetworkExists(egressNet))
        {
            // the lane needs a BRIDGE egress (the pasta-mode default network
            // has no container-to-container path — empirical); create the
            // desk egress bridge on first use, it is shared infrastructure
            // (name must NOT match the tsb-*-net gc pattern).
            if (podman.Run("egress-create", "network", "create", egressNet) is null)
            {
                err.WriteLine($"broker: config egress bridge missing: podman network {egressNet}");
                return 2;
            }
        }

        var lanePort = Env("TSB_LANE_PORT") is { Length: > 0 } lp && int.TryParse(lp, out var lpp)
            ? lpp
            : 8080;

        // created-so-far tracking for the fail-closed rollback
        var rolled = false;
        var shift = 0;
        var subnet = Names.Subnet(runId);
        var net = Names.Net(runId);
        string mitmC = "", canaryC = "";
        try
        {
            // -- subnet pick: deterministic scan order; first free wins.
            for (; shift < 16; shift++)
            {
                subnet = Names.Subnet(runId, shift);
                if (!podman.SubnetTaken(subnet))
                {
                    break;
                }
            }

            if (shift >= 16)
            {
                err.WriteLine("broker: subnet-pick failed: no free 10.66.x.0/24 in scan window");
                return 1;
            }

            var laneIp = Names.MitmIp(runId, shift);

            net = Names.Net(runId);
            if (podman.Run("network-create", "network", "create", "--internal",
                    "--subnet", subnet, net) is null)
            {
                rolled = true;
                return 1;
            }

            mitmC = Names.Mitm(runId);
            if (podman.Run("mitm-run", "run", "-d", "--name", mitmC,
                    "--network", net, "--ip", laneIp,
                    // DIRECTORY mount: single-file binds fail on this desk's
                    // rootless podman (empirical, mount diag); toolsDir holds
                    // the budget addon, mounted ro + SELinux-relabelled (:Z)
                    // — without it the lane container cannot read desk files.
                    "-v", $"{toolsDir}:/tsb-addon:ro,Z",
                    "-e", $"TS_RUN_ID={runId}",
                    "-e", $"TS_BUDGET={contract.EgressBudget}",
                    mitmImage,
                    "mitmdump", "--listen-host", "0.0.0.0",
                    "--listen-port", lanePort.ToString(),
                    "-s", "/tsb-addon/ts_budget_addon.py",
                    "--set", "block_global=false") is null)
            {
                rolled = true;
                return 1;
            }

            // the lane is the ONLY egress: attach the mitm container to the
            // desk's egress bridge as its second interface.
            if (podman.Run("mitm-egress", "network", "connect", egressNet, mitmC) is null)
            {
                rolled = true;
                return 1;
            }

            // nft rules live in the pasta-kept rootless netns, which comes up
            // with the first attached container — hence AFTER the mitm run
            // (empirical netns finding, see Nft.cs). br_netfilter is enabled
            // best-effort so the forward hook sees same-bridge lane flows.
            var nft = Nft.Detect(err);
            if (nft is null)
            {
                rolled = true;
                return 1;
            }

            nft.EnableBridgeNetfilter();

            if (!nft.EnsureRunChain(runId, subnet, laneIp, Names.Gateway(runId, shift)))
            {
                rolled = true;
                return 1;
            }

            // -- leak canary (spec item 5): a container on the run net only.
            //    (1) direct (non-proxy) egress MUST fail — probed against the
            //    RFC 5737 documentation address (synthetic, never routed) and
            //    against the desk-local verifier; (2) egress VIA the lane to
            //    the desk-local verifier MUST succeed (3 attempts: mitmdump
            //    boot). Any canary failure = kill-switch arm + provision
            //    FAILS + full teardown.
            canaryC = Names.Canary(runId);
            var canaryScript =
                "import socket,sys,time,urllib.request\n" +
                "try:\n" +
                "    socket.create_connection((\"192.0.2.1\", 80), timeout=4)\n" +
                "    print(\"DIRECT_ROUTE_LEAK\"); sys.exit(3)\n" +
                "except Exception:\n" +
                "    pass\n" +
                "try:\n" +
                $"    urllib.request.urlopen(\"{verifier}/\", timeout=8)\n" +
                "    print(\"HOST_DIRECT_LEAK\"); sys.exit(6)\n" +
                "except Exception:\n" +
                "    pass\n" +
                "op = urllib.request.build_opener(urllib.request.ProxyHandler(\n" +
                $"    {{\"http\": \"http://{laneIp}:{lanePort}\"}}))\n" +
                "last = None\n" +
                "for _ in range(3):\n" +
                "    try:\n" +
                $"        r = op.open(\"{verifier}/\", timeout=60)\n" +
                "        sys.exit(0 if 200 <= r.status < 300 else 4)\n" +
                "    except Exception as e:\n" +
                "        last = e\n" +
                "        time.sleep(2)\n" +
                "print(\"LANE_BROKEN\", last); sys.exit(4)\n";
            var canaryImage = Env("TSB_CANARY_IMAGE") is { Length: > 0 } ci ? ci : mitmImage;
            var cr = podman.RunRaw("canary", "run", "--rm", "--name", canaryC,
                "--network", net, canaryImage, "python3", "-c", canaryScript);
            if (cr is null || cr!.StdOut.Contains("LEAK", StringComparison.Ordinal)
                           || cr.Code != 0)
            {
                // fail-closed: canary failure (either direction) = kill-switch
                // arm + provision FAILS + full teardown. (Messages on stderr:
                // stdout on a failed provision carries NO fragment.)
                nft.Arm();
                err.WriteLine("broker: leak canary FAILED — panic kill-switch ARMED, provision aborted");
                // diagnostics: what the canary saw, what the lane said
                var detail = cr is not null
                    ? (cr.StdOut.Trim() + "\n" + cr.StdErr.Trim()).Trim()
                    : "";
                err.WriteLine("broker: canary detail: " +
                    (detail.Length > 0 ? detail : "no output"));
                var logs = Proc.Try("podman", new[] { "logs", mitmC });
                if (logs is not null)
                {
                    var tail = (logs.StdOut + "\n" + logs.StdErr).Trim();
                    if (tail.Length > 1500)
                    {
                        tail = tail[^1500..];
                    }

                    err.WriteLine("broker: lane logs: " + tail);
                }

                rolled = true;
                return 1;
            }

            // -- jobdir layout: in (ro content), out (box-writable), verdict
            //    (broker-owned; the module NEVER gets it mounted — D8).
            // modes: 0o755 / 0o777 / 0o700
            foreach (var (sub, mode) in new[] { ("in", 493), ("out", 511), ("verdict", 448) })
            {
                var d = Path.Combine(jobDir, sub);
                Directory.CreateDirectory(d);
                try
                {
                    if (OperatingSystem.IsLinux())
                    {
                        File.SetUnixFileMode(d, (UnixFileMode)mode);
                    }
                }
                catch (IOException)
                {
                    // mode discipline is best-effort; the dirs exist either way
                }
            }

            var laneUrl = $"http://{laneIp}:{lanePort}";
            var profile = Env("TSB_LANE_PROFILE") is { Length: > 0 } lp2 ? lp2 : "full-audit";
            if (profile is not ("full-audit" or "metadata-only"))
            {
                err.WriteLine("broker: config bad TSB_LANE_PROFILE (full-audit|metadata-only)");
                rolled = true;
                return 2;
            }

            @out.Write(Fragment.Emit(contract, runId, Path.GetFullPath(jobDir), laneUrl, profile));
            return 0;
        }
        finally
        {
            if (rolled)
            {
                TeardownImpl(runId);
            }
        }
    }

    // ------------------------------------------------------------------ teardown

    public int Teardown(string runId) => TeardownImpl(runId);

    private int TeardownImpl(string runId)
    {
        if (!Names.ValidRunId(runId))
        {
            err.WriteLine("broker: config bad run-id");
            return 2;
        }

        var podman = new Podman(@out, err);
        var leftovers = new List<string>();
        podman.TryRmContainer(Names.Canary(runId), leftovers);
        podman.TryRmContainer(Names.Mitm(runId), leftovers);
        podman.TryRmNetwork(Names.Net(runId), leftovers);

        var nft = Nft.Detect(err);
        if (nft is null)
        {
            // podman side may be fully clean; still report
            @out.WriteLine("broker: teardown incomplete: nft wrapper unavailable");
            return 1;
        }

        if (!nft.DeleteRunChain(runId))
        {
            leftovers.Add("nft table " + Names.Table(runId));
        }

        if (leftovers.Count > 0)
        {
            foreach (var l in leftovers)
            {
                err.WriteLine($"broker: teardown leftover: {l}");
            }

            return 1;
        }

        // verify nothing tsb-<id> remains anywhere
        var verify = podman.Remnants(runId);
        if (verify.Count > 0 || nft.HasRemnant(runId, out var marker))
        {
            foreach (var v in verify)
            {
                err.WriteLine($"broker: teardown leftover: {v}");
            }

            if (nft.HasRemnant(runId, out marker))
            {
                err.WriteLine($"broker: teardown leftover: nft {marker}");
            }

            return 1;
        }

        @out.WriteLine($"teardown: ok run={runId}");
        return 0;
    }

    // ------------------------------------------------------------------ status

    public int Status(string runId)
    {
        if (!Names.ValidRunId(runId))
        {
            err.WriteLine("broker: config bad run-id");
            return 2;
        }

        var podman = new Podman(@out, err);
        var net = podman.NetworkExists(Names.Net(runId));
        var mitm = podman.ContainerState(Names.Mitm(runId));
        var canary = podman.ContainerState(Names.Canary(runId));

        var provisioned = net && mitm == "running";
        foreach (var (name, state) in new[]
                 {
                     ("net", net ? "present" : "absent"),
                     ("mitm", mitm.Length > 0 ? mitm : "absent"),
                     ("canary", canary.Length > 0 ? canary : "absent"),
                 })
        {
            @out.WriteLine($"component: {name} {state}");
        }

        @out.WriteLine(provisioned
            ? $"status: provisioned run={runId}"
            : $"status: absent run={runId}");
        return 0;
    }

    // ------------------------------------------------------------------ gc

    public int Gc(string? olderThan, bool prune)
    {
        // validate config BEFORE any podman probing (config errors exit 2
        // even on a desk with no lanes)
        var threshold = ParseDuration(olderThan);
        if (threshold is null)
        {
            err.WriteLine("broker: config bad --older-than duration");
            return 2;
        }

        var podman = new Podman(@out, err);
        var lanes = podman.TsbLanes();
        if (lanes is null)
        {
            err.WriteLine("broker: gc failed: podman network listing unavailable");
            return 1; // an unreadable desk is never reported as clean
        }

        if (lanes.Count == 0)
        {
            @out.WriteLine("gc: clean");
            return 0;
        }

        var any = false;
        foreach (var (runId, age) in lanes)
        {
            if (age >= threshold.Value)
            {
                any = true;
                @out.WriteLine($"gc: orphan run={runId} age={(int)age.TotalMinutes}m");
                if (prune)
                {
                    var code = Teardown(runId);
                    if (code != 0)
                    {
                        return code;
                    }
                }
            }
        }

        if (!any)
        {
            @out.WriteLine("gc: clean (orphans under threshold)");
        }

        return 0;
    }

    internal static TimeSpan? ParseDuration(string? s)
    {
        if (string.IsNullOrEmpty(s))
        {
            return TimeSpan.FromHours(24); // no flag = default threshold
        }

        if (s.Length < 2 || !char.IsDigit(s[0]))
        {
            return null;
        }

        var unit = s[^1] switch
        {
            'm' => 1.0,
            'h' => 60.0,
            'd' => 60.0 * 24,
            _ => 0.0,
        };
        if (unit == 0.0 || !s[..^1].All(char.IsDigit))
        {
            return null;
        }

        return TimeSpan.FromMinutes(double.Parse(s[..^1]) * unit);
    }

    // ------------------------------------------------------------------ panic

    public int Panic(bool arm)
    {
        var nft = Nft.Detect(err);
        if (nft is null)
        {
            return 1;
        }

        var podman = new Podman(@out, err);
        var ok = arm ? nft.Arm() : nft.Disarm();
        if (!ok)
        {
            return 1;
        }

        // the nft drop only covers ROUTED traffic (rootless cannot load
        // br_netfilter, so same-bridge lane flows bypass the forward hook) —
        // the actual lane cut is stopping (arm) / starting (disarm) every
        // lane mitmdump container. New container attaches cannot revive a
        // stopped container; this is the total, reversible cut.
        var lanes = podman.LaneMitmContainers();
        foreach (var lane in lanes)
        {
            var r = arm
                ? Proc.Try("podman", new[] { "stop", "-t", "5", lane })
                : Proc.Try("podman", new[] { "start", lane }); // running: tolerated
            if (r is null && arm)
            {
                err.WriteLine($"broker: panic-arm failed: cannot stop {lane}");
                return 1;
            }
        }

        @out.WriteLine($"panic: {(arm ? "armed" : "disarmed")} lanes={lanes.Count}");
        return 0;
    }
}

/// <summary>podman subprocess wrapper (deterministic argv, Proc discipline).</summary>
public sealed class Podman
{
    private readonly TextWriter err;

    public Podman(TextWriter @out, TextWriter err) => this.err = err;

    public bool NetworkExists(string name) =>
        Proc.Try("podman", new[] { "network", "exists", name }) is not null;

    public string ContainerState(string name)
    {
        var r = Proc.Try("podman", new[]
        {
            "ps", "-a", "--filter", "name=" + name, "--format", "{{.State}}",
        });
        var s = r?.StdOut.Trim();
        return string.IsNullOrEmpty(s) ? "" : s.Split('\n')[0].Trim();
    }

    public bool SubnetTaken(string subnet)
    {
        // any existing podman network (tsb or not) that overlaps the subnet
        var r = Proc.Try("podman", new[]
        {
            "network", "ls", "--filter", "driver=bridge", "--format",
            "{{.Name}}",
        });
        if (r is null)
        {
            return false; // probing failed; network create will fail closed
        }

        foreach (var name in r!.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var ins = Proc.Try("podman", new[] { "network", "inspect", name.Trim() });
            if (ins is not null && ins!.StdOut.Contains(subnet[..^3], StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public StepResult? Run(string step, params string[] argv) =>
        Proc.Run(step, "podman", argv, err);

    /// <summary>Run, returning full result even on non-zero exit (canary).</summary>
    public StepResult? RunRaw(string step, params string[] argv) =>
        Proc.Run(step, "podman", argv, err);

    public void TryRmContainer(string name, List<string> leftovers)
    {
        var r = Proc.Try("podman", new[] { "rm", "-f", "--ignore", name });
        if (r is null)
        {
            leftovers.Add("container " + name);
        }
    }

    public void TryRmNetwork(string name, List<string> leftovers)
    {
        if (!NetworkExists(name))
        {
            return;
        }

        var r = Proc.Try("podman", new[] { "network", "rm", "--force", name });
        if (r is null)
        {
            leftovers.Add("network " + name);
        }
    }

    /// <summary>
    /// All tsb-* run ids with lane age (from the network's created time).
    /// Null when podman probing fails — the caller must report a failure,
    /// NEVER report `gc: clean` on an unreadable desk (fail closed).
    /// </summary>
    public List<(string RunId, TimeSpan Age)>? TsbLanes()
    {
        var result = new List<(string, TimeSpan)>();
        var r = Proc.Try("podman", new[]
        {
            "network", "ls", "--filter", "name=tsb-", "--format", "{{.Name}}",
        });
        if (r is null)
        {
            return null;
        }

        foreach (var raw in r!.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var name = raw.Trim();
            if (name.Length <= 4 || !name.StartsWith("tsb-", StringComparison.Ordinal))
            {
                continue;
            }

            var runId = name["tsb-".Length..];
            if (!runId.EndsWith("-net", StringComparison.Ordinal))
            {
                continue;
            }

            runId = runId[..^4];
            var ins = Proc.Try("podman", new[] { "network", "inspect", name, "--format", "{{.Created}}" });
            if (ins is null || Created(ins!.StdOut.Trim()) is not { } created)
            {
                // an unparseable lane age is a REPORTABLE remnant, not a skip:
                // surface it as an ancient orphan so gc never overlooks a lane
                result.Add((runId, TimeSpan.FromDays(3650)));
                continue;
            }

            result.Add((runId, DateTimeOffset.UtcNow - created));
        }

        return result;
    }

    /// <summary>
    /// podman prints "2026-12-17 12:26:11.423672009 +0000 UTC"; the 9-digit
    /// fraction and the trailing UTC suffix defeat DateTimeOffset.TryParse
    /// (empirical: gc silently overlooked every lane on this desk). Read the
    /// invariant "yyyy-MM-dd HH:mm:ss" prefix as UTC instead.
    /// </summary>
    public static DateTimeOffset? Created(string raw)
    {
        if (raw.Length < 19 || raw[4] != '-' || raw[10] != ' ')
        {
            return null;
        }

        if (!DateTime.TryParseExact(raw[..19], "yyyy-MM-dd HH:mm:ss",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out var t))
        {
            return null;
        }

        return new DateTimeOffset(DateTime.SpecifyKind(t, DateTimeKind.Utc));
    }

    /// <summary>Containers of live lanes (tsb-*-mitm), any state.</summary>
    public List<string> LaneMitmContainers()
    {
        var result = new List<string>();
        var r = Proc.Try("podman", new[]
        {
            "ps", "-a", "--filter", "name=tsb-", "--format", "{{.Names}}",
        });
        if (r is null)
        {
            return result;
        }

        foreach (var raw in r.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var name = raw.Trim();
            if (name.EndsWith("-mitm", StringComparison.Ordinal)
                && name.StartsWith("tsb-", StringComparison.Ordinal))
            {
                result.Add(name);
            }
        }

        return result;
    }

    public List<string> Remnants(string runId)
    {
        var remnants = new List<string>();
        var r = Proc.Try("podman", new[]
        {
            "ps", "-a", "--filter", $"name=tsb-{runId}", "--format", "{{.Names}}",
        });
        if (r is not null)
        {
            remnants.AddRange(r!.StdOut
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(l => "container " + l.Trim()));
        }

        if (NetworkExists(Names.Net(runId)))
        {
            remnants.Add("network " + Names.Net(runId));
        }

        return remnants;
    }
}
