namespace TsBoxBroker;

/// <summary>
/// ts-boxbroker CLI — deterministic output, stable exit codes (0 ok, 1 step
/// failure reported as `broker: &lt;step&gt; failed: ...`, 2 usage/config
/// error). Verbs per spec box-broker-l3.md: provision / teardown / status /
/// gc, plus the EXPLICIT kill-switch `panic --arm|--disarm` (never automatic
/// on the happy path).
/// </summary>
public static class Cli
{
    public const int ExitOk = 0;
    public const int ExitFail = 1;
    public const int ExitUsage = 2;

    public static int Run(IReadOnlyList<string> args, TextWriter @out, TextWriter err)
    {
        if (args.Count == 0)
        {
            return Usage(err);
        }

        return args[0] switch
        {
            "provision" => ProvisionVerb(args.Skip(1).ToArray(), @out, err),
            "teardown" => OneArgVerb(args, "teardown", (p, o, e) => new Provisioner(o, e).Teardown(p), @out, err),
            "status" => OneArgVerb(args, "status", (p, o, e) => new Provisioner(o, e).Status(p), @out, err),
            "gc" => GcVerb(args.Skip(1).ToArray(), @out, err),
            "panic" => PanicVerb(args.Skip(1).ToArray(), @out, err),
            _ => UnknownVerb(args[0], err),
        };
    }

    private static int ProvisionVerb(string[] a, TextWriter @out, TextWriter err)
    {
        string? contract = null, runId = null, jobdir = null;
        for (var i = 0; i < a.Length; i++)
        {
            switch (a[i])
            {
                case "--contract":
                    if ((contract = NextValue(a, ref i, "--contract", err)) is null)
                    {
                        return ExitUsage;
                    }

                    break;
                case "--run-id":
                    if ((runId = NextValue(a, ref i, "--run-id", err)) is null)
                    {
                        return ExitUsage;
                    }

                    break;
                case "--jobdir":
                    if ((jobdir = NextValue(a, ref i, "--jobdir", err)) is null)
                    {
                        return ExitUsage;
                    }

                    break;
                default:
                    err.WriteLine($"error: unknown_option {a[i]}");
                    return Usage(err);
            }
        }

        if (contract is null || runId is null || jobdir is null)
        {
            return Usage(err);
        }

        return new Provisioner(@out, err).Provision(contract, runId, jobdir);
    }

    private static int OneArgVerb(
        IReadOnlyList<string> args, string verb,
        Func<string, TextWriter, TextWriter, int> impl,
        TextWriter @out, TextWriter err)
    {
        if (args.Count != 2 || args[1].StartsWith('-'))
        {
            return Usage(err);
        }

        return impl(args[1], @out, err);
    }

    private static int GcVerb(string[] a, TextWriter @out, TextWriter err)
    {
        var olderThan = "";
        var prune = false;
        for (var i = 0; i < a.Length; i++)
        {
            switch (a[i])
            {
                case "--older-than":
                    var v = NextValue(a, ref i, "--older-than", err);
                    if (string.IsNullOrEmpty(v))
                    {
                        return ExitUsage;
                    }

                    olderThan = v;
                    break;
                case "--prune":
                    prune = true;
                    break;
                default:
                    err.WriteLine($"error: unknown_option {a[i]}");
                    return Usage(err);
            }
        }

        return new Provisioner(@out, err).Gc(olderThan.Length > 0 ? olderThan : null, prune);
    }

    private static int PanicVerb(string[] a, TextWriter @out, TextWriter err)
    {
        if (a.Length != 1)
        {
            return Usage(err);
        }

        var arm = a[0] switch
        {
            "--arm" => true,
            "--disarm" => false,
            _ => (bool?)null,
        };
        if (arm is null)
        {
            return Usage(err);
        }

        return new Provisioner(@out, err).Panic(arm.Value);
    }

    private static string? NextValue(string[] a, ref int i, string opt, TextWriter err)
    {
        if (i + 1 >= a.Length)
        {
            err.WriteLine($"error: missing_value {opt}");
            return null;
        }

        return a[++i];
    }

    private static int UnknownVerb(string verb, TextWriter err)
    {
        err.WriteLine($"error: unknown_verb {verb}");
        return Usage(err);
    }

    private static int Usage(TextWriter err)
    {
        err.WriteLine("usage: ts-boxbroker provision --contract <contract.yaml> --run-id <id> --jobdir <dir>");
        err.WriteLine("       ts-boxbroker teardown --run-id <id>");
        err.WriteLine("       ts-boxbroker status --run-id <id>");
        err.WriteLine("       ts-boxbroker gc [--older-than <24h|30m|7d>] [--prune]");
        err.WriteLine("       ts-boxbroker panic --arm|--disarm");
        return ExitUsage;
    }
}
