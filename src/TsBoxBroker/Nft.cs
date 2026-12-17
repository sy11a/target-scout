namespace TsBoxBroker;

/// <summary>
/// nftables layer (spec item 3), grounded in the desk's EMPIRICAL netns
/// finding (resolved by tests/TsBoxBroker.Tests NetnsDiscoveryTests, 2026-12-17):
///
/// - Rootless podman 6.2.1 puts every bridge network (and its gateway IP)
///   inside ONE pasta-kept rootless netns, exposed at
///   `$XDG_RUNTIME_DIR/containers/networks/rootless-netns/rootless-netns`
///   (it exists only while at least one container is attached — the broker
///   therefore places rules AFTER the lane container is up).
/// - That netns is only enterable from our user namespace:
///   `podman unshare nsenter --net=<path>` (plain `nsenter` cannot
///   reassociate; plain `nft` on the host netns is permission-denied).
/// - Netavark ships NO nftables rules of its own there (empty ruleset), so
///   our chains coexist in that namespace; the forward hook is what sees
///   lane traffic (container↔container and container→outside both traverse
///   it).
/// - nft scripted rules must go through STDIN (`nft -f -`): the wrapper's
///   mount namespace cannot see desk files, and the CLI argv form of
///   scripted rules is rejected by the parser.
///
/// The global kill-switch chain `tsb-panic` (priority -400) is created
/// if-missing; ARMING is EXPLICIT (`panic --arm`), never automatic — except
/// one case: a failed leak canary arms it before failing provision (spec
/// item 5).
/// </summary>
public sealed class Nft
{
    public const string PanicTable = "tsb-panic";

    // NOTE: deliberately NOT "fwd" — that lexes as the nft `fwd` statement
    // keyword and every `add rule` against it dies with "unexpected fwd"
    // (empirical: nft 1.1.6, this desk).
    public const string PanicChain = "panic";

    private readonly TextWriter err;
    private readonly string[] prefix; // argv before "nft"
    public string Describe { get; }

    private Nft(TextWriter err, string[] prefix, string describe)
    {
        this.err = err;
        this.prefix = prefix;
        Describe = describe;
    }

    /// <summary>Where the rootless netns is on this desk, if it is up now.</summary>
    public static string? RootlessNetnsPath()
    {
        var v = Environment.GetEnvironmentVariable("TSB_NFT_NETNS");
        if (!string.IsNullOrWhiteSpace(v))
        {
            return File.Exists(v) ? v : null;
        }

        var xdg = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR");
        if (string.IsNullOrWhiteSpace(xdg))
        {
            return null;
        }

        var p = Path.Combine(xdg, "containers", "networks", "rootless-netns",
            "rootless-netns");
        return File.Exists(p) ? p : null;
    }

    /// <summary>
    /// Detect how to reach the namespace podman networks live in. Retries
    /// briefly: the rootless netns comes up with the first attached container.
    /// Null on failure (reported; fail closed).
    /// </summary>
    public static Nft? Detect(TextWriter err, int retrySeconds = 12)
    {
        var forced = Environment.GetEnvironmentVariable("TSB_NFT_WRAPPER");
        var deadline = DateTime.UtcNow.AddSeconds(retrySeconds);
        while (true)
        {
            // 1. the rootless netns wrapper (empirical default for rootless
            //    podman; also where netavark would place its rules)
            if (forced is null || forced == "rootless")
            {
                var path = RootlessNetnsPath();
                if (path is not null)
                {
                    var argv = new[]
                    {
                        "unshare", "nsenter", "--net=" + path, "nft", "list", "ruleset",
                    };
                    var r = Proc.Try("podman", argv);
                    if (r is not null)
                    {
                        return new Nft(err,
                            new[] { "podman", "unshare", "nsenter", "--net=" + path },
                            $"podman unshare nsenter --net={path}");
                    }
                }
            }

            // 2. plain host netns (rootful desks)
            if (forced is null || forced == "plain")
            {
                var plain = Proc.Try("nft", new[] { "list", "ruleset" });
                if (plain is not null)
                {
                    return new Nft(err, Array.Empty<string>(), "plain nft");
                }
            }

            if (DateTime.UtcNow >= deadline)
            {
                break;
            }

            Thread.Sleep(1000);
        }

        err.WriteLine("broker: nft failed: no usable namespace for podman networks found");
        return null;
    }

    /// <summary>Run one nft script (stdin); fail closed on any error.</summary>
    private StepResult? Script(string step, string program) =>
        Proc.Run(step, prefix.Length > 0 ? prefix[0] : "nft",
            prefix.Skip(1).Append("nft").Append("-f").Append("-").ToArray(),
            err, stdin: program);

    private StepResult? Probe() =>
        Proc.Try(prefix.Length > 0 ? prefix[0] : "nft",
            prefix.Skip(1).Append("nft").Append("list").Append("ruleset").ToArray());

    private bool TableExists(string family, string table) =>
        Proc.Try(prefix.Length > 0 ? prefix[0] : "nft",
            prefix.Skip(1).Append("nft").Append("list").Append("table").Append(family)
                .Append(table).ToArray()) is not null;

    /// <summary>
    /// Interface devices of the rootless netns (panic fallback), except `lo`.
    /// </summary>
    public List<string> Devices()
    {
        var r = Proc.Try(prefix.Length > 0 ? prefix[0] : "ip",
            prefix.Skip(1).Append("ip").Append("-o").Append("link").Append("show").ToArray());
        var devices = new List<string>();
        if (r is null)
        {
            return devices;
        }

        foreach (var line in r.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            // "2: podman1: <BROADCAST,...>" / "5: veth0@if2: ..."
            var parts = line.Split(':');
            if (parts.Length < 2)
            {
                continue;
            }

            var dev = parts[1].Trim().Split(' ')[0].Split('@')[0];
            if (dev.Length > 0 && dev != "lo")
            {
                devices.Add(dev);
            }
        }

        return devices;
    }

    /// <summary>
    /// br_netfilter: makes BRIDGED (same-bridge) traffic traverse the inet
    /// forward hook. Best effort: rootless desks usually cannot load the
    /// module, so the forward-hook drop cuts ROUTED traffic only and the
    /// panic kill-switch ALSO stops every lane container (see Provisioner).
    /// </summary>
    public bool BridgeNetfilterEnabled { get; private set; }

    public void EnableBridgeNetfilter()
    {
        if (BridgeNetfilterEnabled)
        {
            return;
        }

        var set = Proc.Try(prefix.Length > 0 ? prefix[0] : "sysctl",
            prefix.Skip(1).Append("sysctl").Append("-w")
                .Append("net.bridge.bridge-nf-call-iptables=1").ToArray());
        if (set is null)
        {
            return; // br_netfilter not available on this desk
        }

        var read = Proc.Try(prefix.Length > 0 ? prefix[0] : "sysctl",
            prefix.Skip(1).Append("sysctl").Append("-n")
                .Append("net.bridge.bridge-nf-call-iptables").ToArray());
        BridgeNetfilterEnabled = read is not null
            && read.StdOut.Trim() == "1";
    }

    /// <summary>
    /// Global kill-switch (spec item 3): the tsb-panic table exists with no
    /// drop installed; ARMING installs an inet forward drop at priority -400
    /// (cuts routed traffic) and the caller stops every lane container —
    /// on this desk rootless containers cannot load br_netfilter, so the
    /// lane cut is completed by stopping the lane mitmdump containers (a
    /// new container attach revives bridges/links, but never a STOPPED
    /// container). DISARM restores. Both idempotent.
    /// </summary>
    public bool PanicEnsure(string step)
    {
        if (TableExists("inet", PanicTable))
        {
            return true;
        }

        return Script(step,
            $"add table inet {PanicTable}\n"
            + $"add chain inet {PanicTable} {PanicChain} {{ type filter hook forward priority -400; policy accept; }}\n")
            is not null || TableExists("inet", PanicTable);
    }

    public bool Arm()
    {
        if (!PanicEnsure("panic-arm"))
        {
            return false;
        }

        return Script("panic-arm",
            $"flush chain inet {PanicTable} {PanicChain}\n" +
            $"add rule inet {PanicTable} {PanicChain} counter drop\n") is not null;
    }

    public bool Disarm()
    {
        if (!PanicEnsure("panic-disarm"))
        {
            return false;
        }

        // flush the forward drop + remove any legacy netdev kill-switch table
        // left by an older build or an aborted arm (fail-closed leftovers)
        var script = $"flush chain inet {PanicTable} {PanicChain}\n";
        if (TableExists("netdev", PanicTable))
        {
            script += $"delete table netdev {PanicTable}\n";
        }

        return Script("panic-disarm", script) is not null;
    }

    public bool PanicIsArmed()
    {
        var r = Proc.Try(prefix.Length > 0 ? prefix[0] : "nft",
            prefix.Skip(1).Append("nft").Append("list").Append("chain").Append("inet")
                .Append(PanicTable).Append(PanicChain).ToArray());
        if (r is null)
        {
            return false; // chain missing = never armed
        }

        return r.StdOut.Split('\n')
            .Any(l => l.Contains("drop", StringComparison.Ordinal));
    }

    /// <summary>
    /// Per-run chain in the inet forward hook: run-subnet traffic may only
    /// reach the lane IP (or aardvark DNS at the gateway). Requires
    /// br_netfilter to see same-bridge flows; the run network is --internal
    /// regardless, so this chain is belt-and-braces, never the sole guard.
    /// </summary>
    public bool EnsureRunChain(string runId, string subnet, string laneIp, string gateway)
    {
        var table = Names.Table(runId);
        var chain = Names.Chain(runId);
        if (TableExists("inet", table))
        {
            // idempotent re-provision: rebuild the rules
            if (Script("nft-run-chain", $"flush chain inet {table} {chain}\n") is null)
            {
                return false;
            }
        }
        else
        {
            if (Script("nft-run-chain",
                    $"add table inet {table}\n"
                    + $"add chain inet {table} {chain} {{ type filter hook forward priority 400; policy accept; }}\n")
                is null)
            {
                return false;
            }
        }

        return Script("nft-run-chain",
            $"add rule inet {table} {chain} ct state established,related accept\n"
            + $"add rule inet {table} {chain} ip daddr {gateway} udp dport 53 accept\n"
            + $"add rule inet {table} {chain} ip daddr {gateway} tcp dport 53 accept\n"
            + $"add rule inet {table} {chain} ip saddr {subnet} ip daddr != {laneIp} counter drop\n")
            is not null;
    }

    public bool DeleteRunChain(string runId)
    {
        var table = Names.Table(runId);
        var script = "";
        if (TableExists("inet", table))
        {
            script += $"delete table inet {table}\n";
        }

        if (TableExists("netdev", table))
        {
            // legacy table family from an older build — clean it too
            script += $"delete table netdev {table}\n";
        }

        if (script.Length == 0)
        {
            return true; // missing table after an early failure is fine
        }

        return Script("nft-teardown", script) is not null;
    }

    /// <summary>True if any tsb-<runId> remnant is still in the ruleset.</summary>
    public bool HasRemnant(string runId, out string marker)
    {
        marker = Names.Table(runId);
        var r = Probe();
        return r is not null && r.StdOut.Contains(marker, StringComparison.Ordinal);
    }
}
