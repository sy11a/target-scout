namespace TsBoxBroker;

using System.Diagnostics;

/// <summary>
/// Subprocess layer: podman / nft / mitmdump are invoked as plain processes
/// with DETERMINISTIC ARGV (no shell, no string interpolation into a command
/// line). Every invocation failure is fail closed: the caller gets null and
/// one stderr line `broker: &lt;step&gt; failed: &lt;first stderr line&gt;`
/// (spec box-broker-l3.md CLI section).
/// </summary>
public sealed record StepResult(int Code, string StdOut, string StdErr)
{
    public string FirstErrLine =>
        StdErr.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0)
        ?? $"exit={Code}";
}

public static class Proc
{
    public const int TimeoutSeconds = 300;

    /// <summary>Run a step; null on any failure (already reported to err).</summary>
    public static StepResult? Run(string step, string file, IReadOnlyList<string> argv, TextWriter err, int timeoutSeconds = TimeoutSeconds, string? stdin = null)
    {
        var (r, failure) = TryRun(file, argv, timeoutSeconds, stdin);
        if (failure is not null)
        {
            err.WriteLine($"broker: {step} failed: {failure}");
            return null;
        }

        var res = r!;
        if (res.Code != 0)
        {
            err.WriteLine($"broker: {step} failed: {res.FirstErrLine}");
            return null;
        }

        return res;
    }

    /// <summary>Probe: no error output, returns null on any failure.</summary>
    public static StepResult? Try(string file, IReadOnlyList<string> argv, int timeoutSeconds = 60, string? stdin = null)
    {
        var (r, failure) = TryRun(file, argv, timeoutSeconds, stdin);
        return failure is null && r!.Code == 0 ? r : null;
    }

    public static (StepResult? Result, string? Failure) TryRun(string file, IReadOnlyList<string> argv, int timeoutSeconds, string? stdin = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = file,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdin is not null,
        };
        foreach (var a in argv)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = new Process { StartInfo = psi };
        try
        {
            if (!p.Start())
            {
                return (null, "start_refused");
            }
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception
                                   or InvalidOperationException)
        {
            return (null, "start_refused");
        }

        if (stdin is not null)
        {
            // nft scripts go through stdin (`nft -f -`): the wrapper's mount
            // namespace may not see desk files, and the CLI argv form of
            // scripted rules is not accepted (empirical: netns discovery).
            p.StandardInput.Write(stdin);
            p.StandardInput.Close();
        }
        var so = p.StandardOutput.ReadToEndAsync();
        var se = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(timeoutSeconds * 1000))
        {
            try
            {
                p.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                // already gone
            }

            return (null, "timeout");
        }

        var o = so.Result;
        var e = se.Result;
        // Guard against pathological captures (the caller only ever needs
        // lines); oversized output means something is wrong — fail closed.
        if (o.Length > 8_000_000 || e.Length > 8_000_000)
        {
            return (null, "output_overflow");
        }

        return (new StepResult(p.ExitCode, o, e), null);
    }
}
