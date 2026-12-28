using System.Security.Cryptography.X509Certificates;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Transport;

namespace DiagSpan.Central.LoadTest;

public static class LoadTestDriver
{
    private sealed class SimulatedDevice : IAsyncDisposable
    {
        public SimulatedDevice(
            string computerName,
            X509Certificate2 certificate,
            DiagSpanTlsClient client)
        {
            ComputerName = computerName;
            Certificate = certificate;
            Client = client;
        }

        public string ComputerName { get; }
        public X509Certificate2 Certificate { get; }
        public DiagSpanTlsClient Client { get; }

        public async ValueTask DisposeAsync()
        {
            try
            {
                await Client.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
            finally
            {
                Certificate.Dispose();
            }
        }
    }

    public static async Task<int> RunAsync(
        LoadTestConfig config,
        Func<CancellationToken, Task<string?>> readLineAsync,
        Action<string> writeLine,
        Action<string> writeError,
        CancellationToken cancellationToken)
    {
        var devices = new List<SimulatedDevice>(config.ClientCount);
        try
        {
            for (var i = 1; i <= config.ClientCount; i++)
            {
                var collector = new SyntheticSystemOverviewCollector(i);
                var cert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate(
                    commonName: collector.ComputerName);

                var pinStore = new InMemoryServerFingerprintPinStore();
                pinStore.SavePin(LoadTestConfig.TargetHost, config.Port, config.ServerSpkiPinHex);

                var clientOptions = new DiagSpanClientOptions
                {
                    TargetHost = LoadTestConfig.TargetHost,
                    Port = config.Port,
                    ClientCertificate = cert,
                    ClientVersion = LoadTestConfig.ClientVersion,
                    PinStore = pinStore,
                    ConfirmServerFingerprint = null,
                    ConnectTimeout = TimeSpan.FromSeconds(15),
                    ApprovalWaitTimeout = TimeSpan.FromSeconds(90),
                    IoTimeout = TimeSpan.FromSeconds(15),
                };

                var client = new DiagSpanTlsClient(clientOptions, collector);
                devices.Add(new SimulatedDevice(collector.ComputerName, cert, client));
            }

            if (!await ConnectAllInWavesAsync(devices, writeError, cancellationToken).ConfigureAwait(false))
            {
                return 1;
            }

            writeLine($"READY {devices.Count}");

            while (!cancellationToken.IsCancellationRequested)
            {
                var rawCommand = await readLineAsync(cancellationToken).ConfigureAwait(false);
                if (rawCommand is null)
                {
                    return 0;
                }

                var cmd = rawCommand.Trim();
                if (cmd.Length == 0)
                {
                    continue;
                }

                if (string.Equals(cmd, "stop", StringComparison.OrdinalIgnoreCase))
                {
                    return 0;
                }

                if (string.Equals(cmd, "reconnect", StringComparison.OrdinalIgnoreCase))
                {
                    await DisconnectAllGracefullyAsync(devices, cancellationToken).ConfigureAwait(false);
                    writeLine("OFFLINE");

                    while (!cancellationToken.IsCancellationRequested)
                    {
                        var nextRaw = await readLineAsync(cancellationToken).ConfigureAwait(false);
                        if (nextRaw is null)
                        {
                            return 0;
                        }

                        var nextCmd = nextRaw.Trim();
                        if (nextCmd.Length == 0)
                        {
                            continue;
                        }

                        if (string.Equals(nextCmd, "stop", StringComparison.OrdinalIgnoreCase))
                        {
                            return 0;
                        }

                        if (string.Equals(nextCmd, "connect", StringComparison.OrdinalIgnoreCase))
                        {
                            if (!await ConnectAllInWavesAsync(devices, writeError, cancellationToken).ConfigureAwait(false))
                            {
                                return 1;
                            }

                            writeLine($"READY {devices.Count}");
                            break;
                        }

                        writeError("Offline state only accepts: connect | stop");
                    }

                    continue;
                }

                writeError("Online state only accepts: reconnect | stop");
            }

            return 1;
        }
        catch (OperationCanceledException)
        {
            writeError("Run cancelled or reached 12-minute maximum runtime limit.");
            return 1;
        }
        finally
        {
            await DisposeAllAsync(devices).ConfigureAwait(false);
        }
    }

    private static async Task<bool> ConnectAllInWavesAsync(
        IReadOnlyList<SimulatedDevice> devices,
        Action<string> writeError,
        CancellationToken cancellationToken)
    {
        using var waveGate = new SemaphoreSlim(
            LoadTestConfig.MaxConcurrentHandshakes,
            LoadTestConfig.MaxConcurrentHandshakes);
        using var failureCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        var failed = 0;

        var tasks = devices.Select(async device =>
        {
            var acquired = false;
            try
            {
                await waveGate.WaitAsync(failureCts.Token).ConfigureAwait(false);
                acquired = true;

                var result = await device.Client.ConnectAsync(failureCts.Token).ConfigureAwait(false);
                if (!result.Succeeded || device.Client.State != SessionState.Connected)
                {
                    if (Interlocked.Exchange(ref failed, 1) == 0)
                    {
                        writeError(
                            $"Client {device.ComputerName} failed to connect/approve ({result.ErrorCategory}).");
                        await failureCts.CancelAsync().ConfigureAwait(false);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                if (Interlocked.Exchange(ref failed, 1) == 0 && cancellationToken.IsCancellationRequested)
                {
                    writeError("Connection wave cancelled.");
                }
            }
            catch (Exception ex)
            {
                if (Interlocked.Exchange(ref failed, 1) == 0)
                {
                    writeError($"Client {device.ComputerName} failed ({ex.GetType().Name}).");
                    await failureCts.CancelAsync().ConfigureAwait(false);
                }
            }
            finally
            {
                if (acquired)
                {
                    waveGate.Release();
                }
            }
        }).ToArray();

        await Task.WhenAll(tasks).ConfigureAwait(false);

        if (Volatile.Read(ref failed) != 0 || cancellationToken.IsCancellationRequested)
        {
            return false;
        }

        foreach (var device in devices)
        {
            if (device.Client.State != SessionState.Connected)
            {
                writeError($"Client {device.ComputerName} is not connected after wave completion ({device.Client.State}).");
                return false;
            }
        }

        return true;
    }

    private static async Task DisconnectAllGracefullyAsync(
        IReadOnlyList<SimulatedDevice> devices,
        CancellationToken cancellationToken)
    {
        using var gate = new SemaphoreSlim(8, 8);
        var tasks = devices.Select(async device =>
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await device.Client.DisconnectAsync(cancellationToken).ConfigureAwait(false);
            }
            catch
            {
            }
            finally
            {
                gate.Release();
            }
        }).ToArray();

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    private static async Task DisposeAllAsync(IReadOnlyList<SimulatedDevice> devices)
    {
        using var gate = new SemaphoreSlim(8, 8);
        var tasks = devices.Select(async device =>
        {
            await gate.WaitAsync().ConfigureAwait(false);
            try
            {
                await device.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                gate.Release();
            }
        }).ToArray();

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }
}
