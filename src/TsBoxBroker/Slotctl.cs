namespace TsBoxBroker;

/// <summary>
/// Provision step 1 — slotctl SEAM STUB (spec box-broker-l3.md item 1). The
/// REAL slotctl client is L4; the call site is already shaped for it: a
/// policy file (env TSB_POLICY, default ~/.config/ts-boxbroker/policy.yaml)
/// that names the 0700 unix socket the daemon side will own, and the module
/// allow-list. v1 = pure config check: policy present + readable, socket
/// path declared with 0700 perms (if the file exists yet), module id
/// allow-listed. No authority leases, no risk upgrades — those are L4.
/// </summary>
public static class Slotctl
{
    public static string PolicyPath =>
        Environment.GetEnvironmentVariable("TSB_POLICY")
        ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".config", "ts-boxbroker", "policy.yaml");

    /// <summary>
    /// 0 = ok, 1 = refused (module not allow-listed), 2 = config error
    /// (policy missing/unreadable/bad). One `broker: ...` line on err for
    /// every non-zero.
    /// </summary>
    public static int Check(string moduleId, TextWriter err)
    {
        var path = PolicyPath;
        if (!File.Exists(path))
        {
            err.WriteLine($"broker: config policy missing: {path}");
            return 2;
        }

        string text;
        try
        {
            text = File.ReadAllText(path);
        }
        catch (IOException)
        {
            err.WriteLine("broker: config policy unreadable");
            return 2;
        }

        if (Yaml.Parse(text) is not Dictionary<string, object?> root)
        {
            err.WriteLine("broker: config policy not a mapping");
            return 2;
        }

        // seam shape: the socket path the L4 client will talk to. Declared in
        // policy; if the socket file exists it MUST be 0700 (unix-socket seam
        // discipline, ADR 0011 pattern) — a 0755 socket means the daemon side
        // is misconfigured and the desk refuses to provision against it.
        if (Yaml.Str(root, "slotctl_socket") is { } sock && sock.Length > 0)
        {
            if (!sock.StartsWith('/'))
            {
                err.WriteLine("broker: config slotctl_socket not absolute");
                return 2;
            }

            if (File.Exists(sock) || Directory.Exists(sock))
            {
                try
                {
                    var mode = UnixMode(sock);
                    if (mode is not null && (mode.Value & 63) != 0) // 0o077
                    {
                        err.WriteLine("broker: config slotctl_socket not 0700");
                        return 2;
                    }
                }
                catch (IOException)
                {
                    err.WriteLine("broker: config slotctl_socket unstatable");
                    return 2;
                }
            }
        }

        if (root.TryGetValue("allow", out var allow)
            && allow is List<object?> ids)
        {
            var listed = ids.OfType<string>().Any(x => x == moduleId);
            if (!listed)
            {
                err.WriteLine($"broker: slotctl refused: {moduleId} not allow-listed");
                return 1;
            }

            return 0;
        }

        err.WriteLine("broker: config policy has no allow list");
        return 2;
    }

    private static int? UnixMode(string path)
    {
        var r = Proc.Try("stat", new[] { "-c", "%a", path });
        var raw = r?.StdOut.Trim();
        return raw is not null && raw.Length > 0 && raw.All(c => c is >= '0' and <= '7')
            ? Convert.ToInt32(raw, 8)
            : null;
    }
}
