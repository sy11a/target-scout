namespace TsBoxBroker;

/// <summary>
/// Deterministic resource naming, tsb-&lt;run-id&gt;-* (spec box-broker-l3.md
/// "Provision sequence" preamble). Stateless by naming convention: gc and
/// teardown re-derive everything from the run id — no broker state file, and
/// no target facts anywhere in a name (run-id + contract id only, D8).
/// </summary>
public static class Names
{
    public const string PanicChain = "tsb-panic";

    // run-id grammar: kebab lowercase, 1..64 — safe as podman/nft object names
    // and as a single argv element (no quoting ever needed).
    public static bool ValidRunId(string? id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 64)
        {
            return false;
        }

        // alphanumerics plus inner dashes/underscores; no leading/trailing/
        // doubled separator, so a run id can never smuggle an empty component
        // or end in a separator.
        if (!id.All(c => char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_'))
        {
            return false;
        }

        for (var i = 0; i < id.Length; i++)
        {
            if ((id[i] == '-' || id[i] == '_')
                && (i == 0 || i == id.Length - 1
                             || !char.IsAsciiLetterOrDigit(id[i - 1])
                             || !char.IsAsciiLetterOrDigit(id[i + 1])))
            {
                return false;
            }
        }

        return true;
    }

    public static string Net(string runId) => $"tsb-{runId}-net";
    public static string Mitm(string runId) => $"tsb-{runId}-mitm";
    public static string Canary(string runId) => $"tsb-{runId}-canary";
    public static string Table(string runId) => $"tsb-{runId}";
    public static string Chain(string runId) => $"tsb-{runId}-chain";

    /// <summary>
    /// Deterministic third octet of the run subnet 10.66.&lt;r&gt;.0/24 (FNV-1a
    /// over the run id, spread over 1..254). Uniqueness among ACTIVE lanes is
    /// handled at provision time by the deterministic shift scan — the first
    /// free subnet in scan order is taken, so a given set of active lanes
    /// always yields the same pick.
    /// </summary>
    public static int SubnetOctet(string runId)
    {
        uint h = 2166136261;
        foreach (var c in runId)
        {
            h ^= c;
            h *= 16777619;
        }

        return (int)(h % 254) + 1;
    }

    public static string Subnet(string runId, int shift = 0) =>
        $"10.66.{Octet(runId, shift)}.0/24";

    private static int Octet(string runId, int shift) =>
        (((SubnetOctet(runId) - 1 + shift) % 254) + 1);

    /// <summary>10.66.r.1 — the run bridge's gateway (aardvark DNS answers here).</summary>
    public static string Gateway(string runId, int shift = 0) =>
        $"10.66.{Octet(runId, shift)}.1";

    /// <summary>10.66.r.2 — the lane's static address on the run network.</summary>
    public static string MitmIp(string runId, int shift = 0) =>
        $"10.66.{Octet(runId, shift)}.2";
}
