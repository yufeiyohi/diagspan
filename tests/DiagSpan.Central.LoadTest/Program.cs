using DiagSpan.Central.LoadTest;

if (args.Length == 1 && string.Equals(args[0], "--self-test", StringComparison.Ordinal))
{
    using var selfTestCts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
    return await SelfTests.RunAsync(selfTestCts.Token).ConfigureAwait(false);
}

if (!CliParser.TryParse(args, out var config, out var error) || config is null)
{
    Console.Error.WriteLine(error);
    Console.Error.WriteLine("Usage: DiagSpan.Central.LoadTest <port 1..65535> <count 1..50> <sha256-server-spki-pin>");
    Console.Error.WriteLine("       DiagSpan.Central.LoadTest --self-test");
    return 2;
}

using var maxRunCts = new CancellationTokenSource(LoadTestConfig.MaxRunDuration);
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    maxRunCts.Cancel();
};

return await LoadTestDriver.RunAsync(
    config,
    readLineAsync: ct => Console.In.ReadLineAsync(ct).AsTask(),
    writeLine: line =>
    {
        Console.Out.WriteLine(line);
        Console.Out.Flush();
    },
    writeError: line =>
    {
        Console.Error.WriteLine(line);
        Console.Error.Flush();
    },
    cancellationToken: maxRunCts.Token).ConfigureAwait(false);
