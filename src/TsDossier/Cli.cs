namespace TsDossier;

/// <summary>
/// ts-ingest CLI — deterministic output, stable exit codes (0 done, 1 rejected
/// records/bundle listed one `reject:`/`custody:` line each, 2 usage/config error).
/// </summary>
public static class Cli
{
    public const int ExitOk = 0;
    public const int ExitReject = 1;
    public const int ExitUsage = 2;

    public static int Run(IReadOnlyList<string> args, TextWriter @out, TextWriter err)
    {
        if (args.Count == 0)
        {
            return Usage(err);
        }

        return args[0] switch
        {
            "ingest" => RunIngest(args.Skip(1).ToArray(), @out, err),
            "verify" => RunVerify(args.Skip(1).ToArray(), @out, err),
            "verify-store" => RunVerifyStore(args.Skip(1).ToArray(), @out, err),
            _ => UnknownVerb(args[0], err),
        };
    }

    private static int RunIngest(string[] a, TextWriter @out, TextWriter err)
    {
        string? bundle = null, dossier = null, target = "default";
        for (var i = 0; i < a.Length; i++)
        {
            switch (a[i])
            {
                case "--dossier":
                    if ((dossier = NextValue(a, ref i, "--dossier", err)) is null)
                    {
                        return ExitUsage;
                    }

                    break;
                case "--target":
                    if ((target = NextValue(a, ref i, "--target", err)) is null)
                    {
                        return ExitUsage;
                    }

                    break;
                default:
                    if (a[i].StartsWith('-'))
                    {
                        err.WriteLine($"error: unknown_option {a[i]}");
                        return Usage(err);
                    }

                    if (bundle is not null)
                    {
                        err.WriteLine("error: multiple_bundle_dirs");
                        return Usage(err);
                    }

                    bundle = a[i];
                    break;
            }
        }

        if (bundle is null || dossier is null)
        {
            return Usage(err);
        }

        if (target.Length == 0 || target.Length > 256 || target.Any(char.IsControl))
        {
            err.WriteLine("error: bad_target_name");
            return ExitUsage;
        }

        if (!Directory.Exists(bundle))
        {
            @out.WriteLine($"error: bundle_not_found {bundle}");
            return ExitUsage;
        }

        var report = BundleReader.Read(bundle);
        if (report.Fatal is not null)
        {
            @out.WriteLine($"error: {report.Fatal}");
            return ExitUsage;
        }

        foreach (var r in report.Rejects)
        {
            @out.WriteLine(r.ToString());
        }

        if (!report.Ok || report.Manifest is null)
        {
            return ExitReject;
        }

        return DossierStore.Ingest(report, dossier, target, @out);
    }

    private static int RunVerify(string[] a, TextWriter @out, TextWriter err)
    {
        if (a.Length != 1 || a[0].StartsWith('-'))
        {
            return Usage(err);
        }

        if (!Directory.Exists(a[0]))
        {
            @out.WriteLine($"error: bundle_not_found {a[0]}");
            return ExitUsage;
        }

        var report = BundleReader.Read(a[0]);
        if (report.Fatal is not null)
        {
            @out.WriteLine($"error: {report.Fatal}");
            return ExitUsage;
        }

        foreach (var r in report.Rejects)
        {
            @out.WriteLine(r.ToString());
        }

        if (!report.Ok)
        {
            return ExitReject;
        }

        @out.WriteLine($"verify: ok records={report.Records.Count} artifacts={report.Artifacts.Count}");
        return ExitOk;
    }

    private static int RunVerifyStore(string[] a, TextWriter @out, TextWriter err)
    {
        if (a.Length != 1 || a[0].StartsWith('-'))
        {
            return Usage(err);
        }

        return DossierStore.VerifyStore(a[0], @out);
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
        err.WriteLine("usage: ts-ingest ingest <bundle-dir> --dossier <path.db> [--target <name>]");
        err.WriteLine("       ts-ingest verify <bundle-dir>");
        err.WriteLine("       ts-ingest verify-store <dossier.db>");
        return ExitUsage;
    }
}
