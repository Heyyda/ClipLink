using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace ClipLink;

// Discovery carries a fresh authenticated challenge. Only the encrypted content
// crosses the TCP socket. Its decryption key still comes from the account relay.
internal sealed class LanTransfer : IDisposable
{
    private readonly int discoveryPort;
    private readonly Guid device;
    private static readonly byte[] Marker = "ClipLink/LAN/v1!"u8.ToArray();
    private static readonly byte[] Magic = "CL-LAN01"u8.ToArray();
    private readonly CancellationTokenSource stop = new();
    private readonly string directory;
    private readonly object files = new();
    private volatile Dictionary<Guid, byte[]> peers = new();
    private readonly Dictionary<Guid, byte[]> lastChallenge = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid,long> retryAfter = new();
    private readonly SemaphoreSlim incoming = new(4);
    private readonly UdpClient? discovery;
    private readonly System.Threading.Timer cleanup;

    public LanTransfer(Guid device, string? storage = null, int discoveryPort = 45372)
    {
        this.device = device;
        this.discoveryPort = discoveryPort;
        directory = storage ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ClipLink", "lan", device.ToString("N"));
        cleanup = new(_ => { try { lock (files) Prune(); } catch (Exception e) when (Recoverable(e)) { } },
            null, TimeSpan.Zero, TimeSpan.FromMinutes(1));
        try
        {
            discovery = new UdpClient(discoveryPort);
            _ = Task.Run(() => Listen(stop.Token));
        }
        catch (SocketException) { }
    }

    public void SetPeers(Dictionary<Guid, byte[]> approved) => peers = approved;

    private static IEnumerable<(IPAddress Address, IPAddress Mask)> Interfaces()
    {
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != OperationalStatus.Up || adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            foreach (var ip in adapter.GetIPProperties().UnicastAddresses)
                if (ip.Address.AddressFamily == AddressFamily.InterNetwork && ip.IPv4Mask is { } mask &&
                    mask.GetAddressBytes().Any(b => b != 0))
                    yield return (ip.Address, mask);
        }
    }

    private static IPAddress Broadcast(IPAddress address, IPAddress mask)
    {
        var bytes = address.GetAddressBytes();
        var bits = mask.GetAddressBytes();
        for (int i = 0; i < bytes.Length; i++) bytes[i] |= (byte)~bits[i];
        return new(bytes);
    }

    // Both peers know the pair secret. Bind the handshake to the transfer direction
    // so a machine hearing its own broadcast cannot acknowledge it as the recipient.
    private static byte[] DirectionKey(byte[] pairKey, Guid sender, Guid recipient) =>
        HMACSHA256.HashData(pairKey.AsSpan(), [..sender.ToByteArray(), ..recipient.ToByteArray()]);

    private static byte[] Mac(byte[] key, byte role, byte[] body) =>
        HMACSHA256.HashData(key, new byte[] { role }.Concat(body).ToArray());

    public async Task<Envelope> Prepare(Envelope item, Guid self, CancellationToken ct)
    {
        var ids = item.Keys.Keys.Where(id => id != self).ToArray();
        var trusted = peers;
        if (ids.Length == 0 || ids.Any(id => !trusted.ContainsKey(id) || retryAfter.GetValueOrDefault(id) > Environment.TickCount64)) return item;
        try
        {
            var hash = SHA256.HashData(item.Data);
            var broadcasts = Interfaces().Select(n => Broadcast(n.Address, n.Mask)).Distinct().ToArray();
            if (broadcasts.Length == 0) return item;
            var results = await Task.WhenAll(ids.Select(id => Push(item.Data, hash, DirectionKey(trusted[id], self, id), broadcasts, ct)));
            ct.ThrowIfCancellationRequested();
            for (int i = 0; i < ids.Length; i++)
                if (!results[i]) retryAfter[ids[i]] = Environment.TickCount64 + 10_000;
            if (results.All(ok => ok) && Save(hash, item.Data))
                return item with { Data = [..Marker, ..hash] };
        }
        catch (Exception e) when (Recoverable(e) && !ct.IsCancellationRequested) { }
        return item;
    }

    private async Task<bool> Push(byte[] data, byte[] hash, byte[] key, IPAddress[] destinations, CancellationToken ct)
    {
        using var listener = new TcpListener(IPAddress.Any, 0);
        using var discover = CancellationTokenSource.CreateLinkedTokenSource(ct);
        discover.CancelAfter(450);
        try
        {
            listener.Start(2);
            byte[] body = new byte[70];
            Magic.CopyTo(body, 0);
            RandomNumberGenerator.Fill(body.AsSpan(8, 16));
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(24), (ushort)((IPEndPoint)listener.LocalEndpoint).Port);
            BinaryPrimitives.WriteInt64BigEndian(body.AsSpan(26), DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            BinaryPrimitives.WriteInt32BigEndian(body.AsSpan(34), data.Length);
            hash.CopyTo(body, 38);
            byte[] packet = [..body, ..Mac(key, 0, body)];
            using var udp = new UdpClient(AddressFamily.InterNetwork) { EnableBroadcast = true };
            foreach (var address in destinations)
            {
                try { await udp.SendAsync(packet, new IPEndPoint(address, discoveryPort), discover.Token); }
                catch (SocketException) { } // A disconnected VPN adapter must not hide an active LAN.
            }
            using var client = await listener.AcceptTcpClientAsync(discover.Token);
            client.NoDelay = true;
            using var stream = client.GetStream();
            byte[] proof = new byte[32];
            await stream.ReadExactlyAsync(proof, discover.Token);
            if (!CryptographicOperations.FixedTimeEquals(proof, Mac(key, 1, body))) return false;
            using var transfer = CancellationTokenSource.CreateLinkedTokenSource(ct);
            transfer.CancelAfter(TimeSpan.FromSeconds(8));
            await stream.WriteAsync(data, transfer.Token);
            await stream.ReadExactlyAsync(proof, transfer.Token);
            return CryptographicOperations.FixedTimeEquals(proof, Mac(key, 2, body));
        }
        catch (Exception e) when (Recoverable(e) && !ct.IsCancellationRequested) { return false; }
    }

    private async Task Listen(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var packet = await discovery!.ReceiveAsync(ct);
                var bytes = packet.Buffer;
                if (bytes.Length != 102 || !bytes.AsSpan(0,8).SequenceEqual(Magic)) continue;
                byte[] body = bytes[..70];
                var time = BinaryPrimitives.ReadInt64BigEndian(body.AsSpan(26));
                var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                if (time < now-60 || time > now+60) continue;
                foreach (var (id,pairKey) in peers)
                {
                    var key = DirectionKey(pairKey, id, device);
                    if (!CryptographicOperations.FixedTimeEquals(bytes.AsSpan(70), Mac(key,0,body))) continue;
                    if (lastChallenge.TryGetValue(id, out var last) && last.AsSpan().SequenceEqual(body)) break;
                    if (!Interfaces().Any(n => Broadcast(n.Address,n.Mask).Equals(Broadcast(packet.RemoteEndPoint.Address,n.Mask)))) break;
                    if (!incoming.Wait(0)) break;
                    lastChallenge[id] = body;
                    _ = Receive(packet.RemoteEndPoint.Address, body, key, ct);
                    break;
                }
            }
        }
        catch (Exception e) when (Recoverable(e) || e is ObjectDisposedException) { }
    }

    private async Task Receive(IPAddress address, byte[] body, byte[] key, CancellationToken ct)
    {
        try
        {
            int length = BinaryPrimitives.ReadInt32BigEndian(body.AsSpan(34));
            if (length is < 29 or > Limits.Content + 29) return;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(8));
            using var client = new TcpClient { NoDelay = true };
            await client.ConnectAsync(address, BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(24)), timeout.Token);
            using var stream = client.GetStream();
            await stream.WriteAsync(Mac(key,1,body), timeout.Token);
            var data = new byte[length];
            await stream.ReadExactlyAsync(data, timeout.Token);
            var hash = SHA256.HashData(data);
            if (hash.AsSpan().SequenceEqual(body.AsSpan(38)) && Save(hash,data))
                await stream.WriteAsync(Mac(key,2,body), timeout.Token);
        }
        catch (Exception e) when (Recoverable(e) || e is ObjectDisposedException) { }
        finally { incoming.Release(); }
    }

    public static bool IsMarker(byte[] data) => data.Length == Marker.Length + 32 && data.AsSpan(0,Marker.Length).SequenceEqual(Marker);

    public byte[] Resolve(byte[] data)
    {
        if (!IsMarker(data)) return data;
        byte[] hash = data[Marker.Length..];
        lock (files)
        {
            var file = new FileInfo(Path.Combine(directory, Convert.ToHexString(hash)+".bin"));
            if (!file.Exists || file.Length > Limits.Content+29)
                throw new IOException("Локальная копия недоступна. Повторите отправку.");
            var value = File.ReadAllBytes(file.FullName);
            if (!SHA256.HashData(value).AsSpan().SequenceEqual(hash)) throw new IOException("Повреждён локальный фрагмент.");
            return value;
        }
    }

    private void Prune()
    {
        if (!Directory.Exists(directory)) return;
        foreach (var file in new DirectoryInfo(directory).EnumerateFiles())
            if ((file.Extension == ".bin" || file.Name.EndsWith(".bin.tmp", StringComparison.Ordinal)) &&
                file.LastWriteTimeUtc < DateTime.UtcNow.AddMinutes(-15)) file.Delete();
    }

    private bool Save(byte[] hash, byte[] data)
    {
        lock (files)
        {
            Directory.CreateDirectory(directory);
            Prune();
            string path = Path.Combine(directory, Convert.ToHexString(hash)+".bin");
            if (File.Exists(path)) return true;
            var entries = new DirectoryInfo(directory).GetFiles();
            if (entries.Length >= 128 || entries.Sum(f => f.Length)+data.Length > 64L*1024*1024) return false;
            string temp = path + ".tmp";
            using (var output = File.Create(temp))
            {
                output.Write(data);
                output.Flush(flushToDisk: true);
            }
            File.Move(temp, path);
            return true;
        }
    }

    private static bool Recoverable(Exception e) => e is IOException or SocketException or OperationCanceledException
        or UnauthorizedAccessException or NetworkInformationException;

    public void Dispose()
    {
        stop.Cancel();
        discovery?.Dispose();
        cleanup.Dispose();
    }
}
