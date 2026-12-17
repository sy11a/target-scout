namespace TsBoxBroker;

/// <summary>
/// Minimal reader for the module contract YAML (module-contract.md §1 subset
/// the broker enforces). Stdlib-only indentation parser — the contract is
/// OUR artifact with a fixed shape (gatekit checks structure per diff), so a
/// full YAML library is not needed; anything outside the subset is a config
/// error, never a guess (fail closed).
/// </summary>
public static class Contracts
{
    public sealed record Contract(
        string Id,
        string Image,
        string NetworkCapability,
        string RiskMode,
        string Cpu,
        string Mem,
        int Pids,
        long EgressReqs,
        long EgressBytes,
        string InMount,
        string OutMount,
        string EgressBudget);

    /// <summary>Parsed contract or a fail-closed reason (exit 2 path).</summary>
    public static (Contract? Contract, string? Error) Load(string path)
    {
        if (!File.Exists(path))
        {
            return (null, "contract_not_found");
        }

        string text;
        try
        {
            text = File.ReadAllText(path);
        }
        catch (IOException)
        {
            return (null, "contract_unreadable");
        }

        var root = Yaml.Parse(text);
        if (root is not Dictionary<string, object?> r)
        {
            return (null, "contract_not_a_mapping");
        }

        var id = Yaml.Str(r, "id");
        if (id is null || !Names.ValidRunId(id))
        {
            return (null, "contract_bad_id");
        }

        var image = Yaml.Str(r, "image");
        if (string.IsNullOrWhiteSpace(image))
        {
            return (null, "contract_bad_image");
        }

        var caps = r.TryGetValue("capabilities", out var c) ? c : null;
        var network = Yaml.Str(caps, "network") ?? "";
        if (network != "egress-only")
        {
            // ONE lane shape in v1; network:none boxes get no lane (module-
            // contract §2) and are a config error here, not an empty lane.
            return (null, "contract_bad_network_capability");
        }

        var risk = Yaml.Str(r.TryGetValue("risk", out var rk) ? rk : null, "mode") ?? "";
        if (risk != "passive")
        {
            // active tiers are sealed until slotctl authority (L4 seam); a
            // broker that provisions an active lane without a lease is a
            // violation of the contract gate — refuse at config time.
            return (null, "contract_risk_mode_not_passive");
        }

        var res = r.TryGetValue("resources", out var rs) ? rs : null;
        var egress = Yaml.Map(res, "egress");
        var reqs = Yaml.Long(egress, "reqs");
        var bytes = Yaml.Bytes(Yaml.Str(egress, "bytes"));
        if (reqs is null || bytes is null || reqs <= 0 || bytes <= 0)
        {
            return (null, "contract_bad_egress_budget");
        }

        var pids = Yaml.Int(res, "pids") ?? 128;
        var cpu = Yaml.Str(res, "cpu") ?? "1";
        var mem = Yaml.Str(res, "mem") ?? "512Mi";

        var contract = r.TryGetValue("contract", out var ct) ? ct : null;
        var input = Yaml.Map(contract, "input");
        var inMount = Yaml.MountPath(Yaml.Str(input, "mount"));
        if (string.IsNullOrWhiteSpace(inMount))
        {
            return (null, "contract_bad_input_mount");
        }

        // out mount: contract.output.artifacts dir, else findings path's dir,
        // else the /job/out convention.
        var output = Yaml.Map(contract, "output");
        var outMount =
            Yaml.MountPath(Yaml.Str(output, "artifacts"))
            ?? DirOf(Yaml.Str(output, "findings"))
            ?? "/job/out";

        var budget = $"{reqs},{Yaml.Str(egress, "bytes")}";
        return (new Contract(
            id, image, network, risk, cpu, mem, pids, reqs.Value, bytes.Value,
            inMount, outMount, budget), null);
    }

    private static string? DirOf(string? path) =>
        string.IsNullOrWhiteSpace(path)
            ? null
            : (path.LastIndexOf('/') is >= 0 and var i && i > 0 ? path[..i] : null);
}

/// <summary>Indentation-based subset of YAML: nested maps, scalar lists.</summary>
public static class Yaml
{
    public static object? Parse(string text)
    {
        var lines = new List<(int Indent, string Body)>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var hash = IndexOfComment(line);
            var body = (hash >= 0 ? line[..hash] : line).TrimEnd();
            var trimmed = body.TrimStart();
            if (trimmed.Length == 0 || trimmed.StartsWith("---"))
            {
                continue;
            }

            lines.Add((body.Length - body.TrimStart().Length, trimmed));
        }

        var pos = 0;
        return ParseBlock(lines, ref pos, lines.Count > 0 ? lines[0].Indent : 0);
    }

    private static int IndexOfComment(string line)
    {
        var inS = false;
        for (var i = 0; i < line.Length; i++)
        {
            if (line[i] == '\'')
            {
                inS = !inS;
            }
            else if (line[i] == '#' && !inS && (i == 0 || char.IsWhiteSpace(line[i - 1])))
            {
                return i;
            }
        }

        return -1;
    }

    private static object? ParseBlock(List<(int Indent, string Body)> lines, ref int pos, int indent)
    {
        if (pos >= lines.Count)
        {
            return null;
        }

        if (lines[pos].Body.StartsWith("- ") || lines[pos].Body == "-")
        {
            var list = new List<object?>();
            while (pos < lines.Count && lines[pos].Indent == indent
                   && (lines[pos].Body.StartsWith("- ") || lines[pos].Body == "-"))
            {
                var item = lines[pos].Body == "-"
                    ? null
                    : Scalar(lines[pos].Body[2..].Trim());
                list.Add(item);
                pos++;
                // nested continuation lines (deeper indent) are out of the
                // contract subset — skip them defensively
                while (pos < lines.Count && lines[pos].Indent > indent)
                {
                    pos++;
                }
            }

            return list;
        }

        var map = new Dictionary<string, object?>();
        while (pos < lines.Count && lines[pos].Indent == indent)
        {
            var body = lines[pos].Body;
            var colon = FindColon(body);
            if (colon < 0)
            {
                pos++; // out of subset: skip, never guess
                continue;
            }

            var key = body[..colon].Trim().Trim('"', '\'');
            var rest = body[(colon + 1)..].Trim();
            pos++;
            if (rest.Length > 0 && rest.StartsWith('{') && rest.EndsWith('}'))
            {
                map[key] = FlowMap(rest);
            }
            else if (rest.Length > 0)
            {
                map[key] = Scalar(rest);
            }
            else if (pos < lines.Count && lines[pos].Indent > indent)
            {
                map[key] = ParseBlock(lines, ref pos, lines[pos].Indent);
            }
            else
            {
                map[key] = null;
            }
        }

        return map;
    }

    private static int FindColon(string body)
    {
        var inS = false;
        for (var i = 0; i < body.Length; i++)
        {
            if (body[i] == '\'')
            {
                inS = !inS;
            }
            else if (body[i] == ':' && !inS
                     && (i == body.Length - 1 || char.IsWhiteSpace(body[i + 1])))
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>Inline flow mapping "{ reqs: 5000, bytes: 200Mi }" (one level).</summary>
    public static object? FlowMap(string s)
    {
        var inner = s.Trim()[1..^1];
        var map = new Dictionary<string, object?>();
        foreach (var part in inner.Split(','))
        {
            var kv = part.Split(':', 2);
            if (kv.Length != 2)
            {
                continue; // out of subset: skip, never guess
            }

            map[kv[0].Trim()] = Scalar(kv[1].Trim());
        }

        return map;
    }

    public static object? Scalar(string s)
    {
        if (s.Length >= 2 && s[0] == '"' && s[^1] == '"')
        {
            return s[1..^1];
        }

        if (s.Length >= 2 && s[0] == '\'' && s[^1] == '\'')
        {
            return s[1..^1];
        }

        return s;
    }

    public static string? Str(object? node, string key) =>
        node is Dictionary<string, object?> m
        && m.TryGetValue(key, out var v)
        && v is string s
            ? s
            : null;

    public static Dictionary<string, object?>? Map(object? node, string key) =>
        node is Dictionary<string, object?> m
        && m.TryGetValue(key, out var v)
        && v is Dictionary<string, object?> sub
            ? sub
            : null;

    public static int? Int(object? node, string key)
    {
        var s = Str(node, key);
        return s is not null && s.All(char.IsDigit) && s.Length > 0 ? int.Parse(s) : null;
    }

    public static long? Long(object? node, string key)
    {
        var s = Str(node, key);
        return s is not null && s.All(char.IsDigit) && s.Length > 0 ? long.Parse(s) : null;
    }

    /// <summary>Podman-style quantity ("512Mi", "2Gi") to bytes; null if not one.</summary>
    public static long? Bytes(string? s)
    {
        if (string.IsNullOrWhiteSpace(s))
        {
            return null;
        }

        long mult = 1;
        var body = s;
        foreach (var (suf, m) in new[]
                 {
                     ("KiB", 1024L), ("MiB", 1024L * 1024), ("GiB", 1024L * 1024 * 1024),
                     ("Ki", 1024L), ("Mi", 1024L * 1024), ("Gi", 1024L * 1024 * 1024),
                     ("K", 1000L), ("M", 1000L * 1000), ("G", 1000L * 1000 * 1000),
                 })
        {
            if (s.EndsWith(suf, StringComparison.Ordinal))
            {
                mult = m;
                body = s[..^suf.Length];
                break;
            }
        }

        return body.Length > 0 && body.All(char.IsDigit) ? long.Parse(body) * mult : null;
    }

    /// <summary>"/job/in:ro" -> "/job/in"; "path:/x:ro" -> last component.</summary>
    public static string? MountPath(string? mount)
    {
        if (string.IsNullOrWhiteSpace(mount))
        {
            return null;
        }

        var first = mount.Split(':')[0].TrimEnd('/');
        return first.StartsWith('/') && first.Length > 0 ? first : null;
    }
}
