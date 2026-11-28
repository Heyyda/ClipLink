using System.Diagnostics;
using System.Security.Cryptography;
using ClipLink;

static class LanChecks
{
    public static async Task Run()
    {
        using var firstKey = Crypto.NewKey();
        using var secondKey = Crypto.NewKey();
        var a = new Device(Guid.NewGuid(),"A",Crypto.PublicKey(firstKey),true,true);
        var b = new Device(Guid.NewGuid(),"B",Crypto.PublicKey(secondKey),true,true);
        string path = Path.Combine(Path.GetTempPath(), "cliplink-check-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        try
        {
            using var receiver = new LanTransfer(b.Id, Path.Combine(path,"receiver"));
            using var sender = new LanTransfer(a.Id, Path.Combine(path,"sender"));
            sender.SetPeers(new() { [b.Id] = Crypto.LanKey(firstKey,b,a.Id) });
            var content = RandomNumberGenerator.GetBytes(512*1024);
            var item = Crypto.Encrypt(firstKey,a.Id,content,[a,b]);
            receiver.SetPeers(new() { [a.Id] = Crypto.LanKey(secondKey,a,b.Id) });
            var clock = Stopwatch.StartNew();
            var marker = await sender.Prepare(item,a.Id,CancellationToken.None);
            if (!LanTransfer.IsMarker(marker.Data)) throw new Exception("No authenticated LAN acknowledgement.");
            var delivery = new Delivery(item.Id,a.Id,receiver.Resolve(marker.Data),item.Keys[b.Id],600);
            if (!Crypto.Decrypt(secondKey,b.Id,a,delivery).SequenceEqual(content)) throw new Exception("Payload mismatch.");
            clock.Stop();
            receiver.SetPeers(new());
            var fallback = await sender.Prepare(item,a.Id,CancellationToken.None);
            if (!ReferenceEquals(item,fallback)) throw new Exception("Unpaired LAN accepted.");
            Console.WriteLine($"PASS LAN 512 KiB: {clock.ElapsedMilliseconds} ms, relay data {marker.Data.Length} bytes; fallback OK.");
        }
        finally { Directory.Delete(path,true); }
    }
}
