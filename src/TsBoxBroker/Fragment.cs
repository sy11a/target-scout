namespace TsBoxBroker;

/// <summary>
/// The runner_config FRAGMENT provision emits on stdout (spec item 6). Shape
/// is the step_runner_config block from module-contract.md §2: image,
/// network, broker-issued extra_args (caps drop, read-only rootfs,
/// pids/mem/cpu caps), env (TS_LANE / TS_RUN_ID / TS_JOBDIR / TS_BUDGET) and
/// the contract mounts. Templates are forbidden here: every value is literal
/// and known at provision time (runtime-filling law, review r8) — the host
/// side pastes the fragment into the step's step_runner_config. The broker-
/// owned verdict mount is deliberately ABSENT: the module never gets it
/// (module-contract.md §2, D8).
/// </summary>
public static class Fragment
{
    public static string Emit(
        Contracts.Contract c, string runId, string jobDir, string laneUrl,
        string profile = "full-audit")
    {
        var inHost = Path.Combine(jobDir, "in");
        var outHost = Path.Combine(jobDir, "out");
        var lines = new List<string>
        {
            $"# ts-boxbroker lane fragment: run={runId} module={c.Id} (synthetic desk, D8: no target facts)",
            $"# lane profile: {profile} (metadata-only is a config flag without a browser module yet)",
            $"image: {c.Image}",
            $"network: {Names.Net(runId)}",
            "extra_args:",
            "  - --cap-drop=ALL",
            "  - --security-opt=no-new-privileges",
            "  - --read-only",
            "  - --tmpfs=/tmp:rw,size=64m,noexec,nosuid",
            $"  - --pids-limit={c.Pids}",
            $"  - --memory={c.Mem}",
            $"  - --cpus={c.Cpu}",
            "env:",
            $"  TS_LANE: {laneUrl}",
            $"  TS_RUN_ID: {runId}",
            $"  TS_JOBDIR: {jobDir}",
            $"  TS_BUDGET: {c.EgressBudget}",
            "volumes:",
            $"  - {inHost}:{c.InMount}:ro",
            $"  - {outHost}:{c.OutMount}:rw   # the box's only writable path",
            $"workdir: {c.OutMount}",
        };
        return string.Join('\n', lines) + "\n";
    }
}
