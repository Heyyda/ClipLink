using System.Diagnostics;
using System.Security.Cryptography;
using ClipLink;

static class LanChecks
{
    public static async Task Run(bool big)
    {
        using var firstKey = Crypto.NewKey();
        using var secondKey = Crypto.NewKey();
        var a = new Device(Guid.NewGuid(),"A",Crypto.PublicKey(firstKey),true,true);
        var b = new Device(Guid.NewGuid(),"B",Crypto.PublicKey(secondKey),true,true);
        string path = Path.Combine(Path.GetTempPath(), "cliplink-check-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        try
        {
            using var portProbe = new System.Net.Sockets.UdpClient(0);
            int port = ((System.Net.IPEndPoint)portProbe.Client.LocalEndPoint!).Port;
            portProbe.Close();
            var content = RandomNumberGenerator.GetBytes(512*1024);
            var item = Crypto.Encrypt(firstKey,a.Id,content,[a,b]);
            using (var alone = new LanTransfer(a.Id, Path.Combine(path,"alone"), port))
            {
                alone.SetPeers(new() { [b.Id] = Crypto.LanKey(firstKey,b,a.Id) });
                var reflected = await alone.Prepare(item,a.Id,CancellationToken.None);
                if (LanTransfer.IsMarker(reflected.Data)) throw new Exception("Sender acknowledged its own broadcast.");
            }
            using var receiver = new LanTransfer(b.Id, Path.Combine(path,"receiver"), port);
            using var sender = new LanTransfer(a.Id, Path.Combine(path,"sender"), port);
            sender.SetPeers(new() { [b.Id] = Crypto.LanKey(firstKey,b,a.Id) });
            receiver.SetPeers(new() { [a.Id] = Crypto.LanKey(secondKey,a,b.Id) });
            var clock = Stopwatch.StartNew();
            var marker = await sender.Prepare(item,a.Id,CancellationToken.None);
            if (!LanTransfer.IsMarker(marker.Data)) throw new Exception("No authenticated LAN acknowledgement.");
            var delivery = new Delivery(item.Id,a.Id,receiver.Resolve(marker.Data),item.Keys[b.Id],600);
            if (!Crypto.Decrypt(secondKey,b.Id,a,delivery).SequenceEqual(content)) throw new Exception("Payload mismatch.");
            clock.Stop();
            sender.DirectEnabled = receiver.DirectEnabled = true;
            receiver.DirectReceived += d => Task.FromResult(d.Id == item.Id &&
                Crypto.Decrypt(secondKey,b.Id,a,d).SequenceEqual(content));
            if (!await sender.SendDirect(item,b.Id,CancellationToken.None)) throw new Exception("Direct LAN failed.");
            content = FileChecks.Run();
            item = Crypto.Encrypt(firstKey,a.Id,content,[a,b]);
            if (!await sender.SendDirect(item,b.Id,CancellationToken.None)) throw new Exception("Direct files failed.");
            string large = Path.Combine(path,"large.bin");
            var raw = RandomNumberGenerator.GetBytes(10 * 1024 * 1024 + 13);
            File.WriteAllBytes(large,raw);
            string output = Directory.CreateDirectory(Path.Combine(path,"download")).FullName;
            int selections = 0;
            receiver.SelectFolder = (_,_,_) => { selections++; return Task.FromResult<string?>(output); };
            int confirmed = 0;
            receiver.Saved += (_,_) => confirmed++;
            bool interrupted = false, resumed = false;
            var progress = new InlineProgress(value =>
            {
                if (value >= 25 && !interrupted) { interrupted = true; throw new IOException("Test interruption"); }
                if (value == -1) resumed = true;
            });
            await sender.SendFile(large,b.Id,progress,CancellationToken.None);
            if (!interrupted || !resumed) throw new Exception("Retry not exercised");
            if (!File.ReadAllBytes(Path.Combine(output,"large.bin")).SequenceEqual(raw) || confirmed != 1 || selections != 1)
                throw new Exception("Large LAN file mismatch");
            if (big)
            {
                string huge = Path.Combine(path,"huge.bin");
                using (var source = File.Create(huge))
                {
                    source.SetLength((1L << 30) + 17);
                    source.Position = source.Length - 17;
                    source.Write(raw,0,17);
                }
                var largeClock = Stopwatch.StartNew();
                await sender.SendFile(huge,b.Id,null,CancellationToken.None);
                using var original = File.OpenRead(huge);
                using var copy = File.OpenRead(Path.Combine(output,"huge.bin"));
                if (!SHA256.HashData(original).SequenceEqual(SHA256.HashData(copy))) throw new Exception("1 GiB mismatch");
                Console.WriteLine($"PASS 1 GiB + 17 bytes, SHA256, total {largeClock.ElapsedMilliseconds} ms");
            }
            receiver.SelectFolder = (_,_,_) => Task.FromResult<string?>(null);
            try { await sender.SendFile(large,b.Id,null,CancellationToken.None); throw new Exception("Refusal ignored"); }
            catch (InvalidOperationException) { }
            Console.WriteLine("PASS interrupted large LAN file resumed, integrity, explicit folder and refusal");
            receiver.DirectEnabled = false;
            if (await sender.SendDirect(item,b.Id,CancellationToken.None)) throw new Exception("Direct requires opt-in.");
            Console.WriteLine("PASS direct LAN without relay, opt-in");
            receiver.SetPeers(new());
            var fallback = await sender.Prepare(item,a.Id,CancellationToken.None);
            if (!ReferenceEquals(item,fallback)) throw new Exception("Unpaired LAN accepted.");
            Console.WriteLine($"PASS LAN 512 KiB: {clock.ElapsedMilliseconds} ms, relay data {marker.Data.Length} bytes; fallback OK.");
        }
        finally { Directory.Delete(path,true); }
    }
}

internal sealed class InlineProgress(Action<int> report) : IProgress<int>
{
    public void Report(int value) => report(value);
}
