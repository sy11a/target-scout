using TsBoxBroker;

// Top-level fail-closed guard (house convention, TsDossier Program.cs): every
// handler maps its expected failures to the 0/1/2 contract; ANY exception that
// still escapes must not crash the process with a traceback on the operator
// desk. One line on stderr, exit 2, no stack trace, no exception message
// (messages can carry host-derived paths — never printed).
try
{
    return Cli.Run(args, Console.Out, Console.Error);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"broker: unexpected {ex.GetType().Name}");
    return 2;
}
