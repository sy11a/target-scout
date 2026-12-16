using TsDossier;

// Top-level fail-closed guard (L1 review round 3 sweep): every handler maps its
// expected exceptions to the 0/1/2 contract; ANY exception that still escapes
// must not crash the process with a traceback on a real box. One line on
// stderr, exit 2, no stack trace, no exception message (messages can carry
// host-derived paths — never printed).
try
{
    return Cli.Run(args, Console.Out, Console.Error);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"error: unexpected {ex.GetType().Name}");
    return 2;
}
