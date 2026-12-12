using ClipLink;
using System.Diagnostics;

internal static class Endurance
{
    internal static async Task Run(string address, string token, CancellationToken ct)
    {
        using var process = Process.GetCurrentProcess();
        using var connection = new Connection(address,token);
        long baseline = 0;
        int handles = 0;
        for (int i = 1; i <= 120; i++)
        {
            using var cycle = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cycle.CancelAfter(5000);
            bool signaled = false;
            try
            {
                await connection.Watch(signal =>
                {
                    signaled = signal != null;
                    cycle.Cancel();
                    return Task.CompletedTask;
                },cycle.Token);
            }
            catch (Exception e) when (signaled && cycle.IsCancellationRequested &&
                e is OperationCanceledException or System.Net.WebSockets.WebSocketException) { }
            if (!signaled) throw new Exception("Reconnect failed");
            connection.ResetNetwork();
            connection.SetWarm(i % 2 == 0);
            var state = await connection.State(ct);
            if (state.Devices.Length < 2) throw new Exception("Roster after reconnect");
            if (i % 20 != 0) continue;
            await Task.Delay(200,ct);
            GC.Collect();
            GC.WaitForPendingFinalizers();
            long memory = GC.GetTotalMemory(true);
            process.Refresh();
            if (i == 20) { baseline = memory; handles = process.HandleCount; }
            Console.WriteLine($"Cycles {i}: managed heap {memory/1024} KiB, handles {process.HandleCount}");
            if (memory - baseline > 12 * 1024 * 1024 || process.HandleCount - handles > 80)
                throw new Exception("Reconnect resource growth");
        }
        Console.WriteLine("PASS 120 reconnects and lane changes");
    }
}
