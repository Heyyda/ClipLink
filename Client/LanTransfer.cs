using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace ClipLink;

// Discovery carries a fresh authenticated challenge. Only the encrypted content
// crosses the TCP socket. Its decryption key still comes from the account relay.
internal sealed partial class LanTransfer : IDisposable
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
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid,(long Until, int Failures)> retryAfter = new();
    // Last address that proved to be a peer: also gets a unicast probe where broadcasts are filtered.
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid,IPAddress> known = new();
    private volatile (IPAddress Address, IPAddress Mask)[]? networks;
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
        NetworkChange.NetworkAddressChanged += NetworkChanged;
    }

    // A new network deserves a new attempt for every peer and a fresh list of subnets.
    private void NetworkChanged(object? sender, EventArgs e)
    {
        networks = null;
        known.Clear();
        retryAfter.Clear();
    }

    public void SetPeers(Dictionary<Guid, byte[]> approved) => peers = approved;

    private (IPAddress Address, IPAddress Mask)[] Interfaces() => networks ??= ScanInterfaces().ToArray();

    private static IEnumerable<(IPAddress Address, IPAddress Mask)> ScanInterfaces()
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

    private static readonly byte[] DirectMagic = "CL-DIR01"u8.ToArray();
    internal volatile bool DirectEnabled;
    internal event Func<Delivery, Task<bool>>? DirectReceived;

    public async Task<bool> SendDirect(Envelope item, Guid recipient, CancellationToken ct, IProgress<int>? progress = null)
    {
        if (!DirectEnabled || !peers.TryGetValue(recipient, out var pair)) return false;
        byte[] data = [..item.Id.ToByteArray(), ..item.Keys[recipient], ..item.Data];
        var targets = Interfaces().Select(n => Broadcast(n.Address, n.Mask)).Distinct().ToArray();
        return await Push(recipient,data,SHA256.HashData(data),DirectionKey(pair,device,recipient),targets,ct,true,progress: progress);
    }

    public async Task Probe(Guid id)
    {
        if (!peers.TryGetValue(id, out var pair)) return;
        try
        {
            var targets = Interfaces().Select(n => Broadcast(n.Address, n.Mask)).Distinct().ToArray();
            if (await Push(id, [], SHA256.HashData(Array.Empty<byte>()), DirectionKey(pair,device,id),targets,stop.Token))
                retryAfter.TryRemove(id,out _);
            else if (!known.ContainsKey(id)) retryAfter[id] = (Environment.TickCount64 + 10000, 1);
        }
        catch (Exception e) when (Recoverable(e) || e is ObjectDisposedException) { }
    }

    public bool Eligible(Envelope item, Guid self)
    {
        var ids = item.Keys.Keys.Where(id => id != self).ToArray();
        var trusted = peers;
        return ids.Length > 0 && Interfaces().Length > 0 &&
            ids.Any(id => trusted.ContainsKey(id) && retryAfter.GetValueOrDefault(id).Until <= Environment.TickCount64);
    }

    public async Task<Envelope> Prepare(Envelope item, Guid self, CancellationToken ct, List<Guid>? local = null, IProgress<int>? progress = null)
    {
        if (!Eligible(item, self)) return item;
        var trusted = peers;
        var ids = item.Keys.Keys.Where(id => id != self && trusted.ContainsKey(id)
            && retryAfter.GetValueOrDefault(id).Until <= Environment.TickCount64).ToArray();
        if (ids.Length == 0) return item;
        try
        {
            var hash = SHA256.HashData(item.Data);
            var broadcasts = Interfaces().Select(n => Broadcast(n.Address, n.Mask)).Distinct().ToArray();
            // The local copy is written while the peers receive theirs.
            var saving = Task.Run(() =>
            {
                try { return Save(hash,item.Data); }
                catch (Exception e) when (Recoverable(e)) { return false; }
            }, CancellationToken.None);
            var results = await Task.WhenAll(ids.Select(id => Push(id, item.Data, hash, DirectionKey(trusted[id], self, id),
                known.TryGetValue(id, out var last) ? [..broadcasts, last] : broadcasts, ct, progress: ids.Length == 1 ? progress : null)));
            ct.ThrowIfCancellationRequested();
            for (int i = 0; i < ids.Length; i++)
            {
                if (results[i]) { local?.Add(ids[i]); retryAfter.TryRemove(ids[i], out _); continue; }
                // A peer on another network should not delay every send: 10 s, 20 s ... up to 5 minutes.
                int failures = retryAfter.GetValueOrDefault(ids[i]).Failures + 1;
                retryAfter[ids[i]] = (Environment.TickCount64 + Math.Min(300_000L, 10_000L << Math.Min(failures - 1, 5)), failures);
            }
            if (await saving && ids.Length == item.Keys.Count - 1 && results.All(ok => ok))
                return item with { Data = [..Marker, ..hash] };
        }
        catch (Exception e) when (Recoverable(e) && !ct.IsCancellationRequested) { }
        return item;
    }

    // At least 1 MB/s on top of a fixed allowance, so large fragments over Wi-Fi do not time out.
    private static TimeSpan TransferTime(int length) => TimeSpan.FromSeconds(8 + length / (1024 * 1024));

    private async Task<bool> Push(Guid peer, byte[] data, byte[] hash, byte[] key, IPAddress[] destinations, CancellationToken ct, bool direct = false, OutgoingFile? file = null, IProgress<int>? progress = null)
    {
        using var listener = new TcpListener(IPAddress.Any, 0);
        using var discover = CancellationTokenSource.CreateLinkedTokenSource(ct);
        discover.CancelAfter(file == null ? 450 : 1800);
        try
        {
            listener.Start(2);
            byte[] body = new byte[70];
            (direct ? DirectMagic : Magic).CopyTo(body, 0);
            RandomNumberGenerator.Fill(body.AsSpan(8, 16));
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(24), (ushort)((IPEndPoint)listener.LocalEndpoint).Port);
            BinaryPrimitives.WriteInt64BigEndian(body.AsSpan(26), DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            BinaryPrimitives.WriteInt32BigEndian(body.AsSpan(34), file == null ? data.Length : -1);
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
            client.SendBufferSize = 1 << 20;
            using var stream = client.GetStream();
            byte[] proof = new byte[32];
            await stream.ReadExactlyAsync(proof, discover.Token);
            if (!CryptographicOperations.FixedTimeEquals(proof, Mac(key, 1, body))) return false;
            using var transfer = CancellationTokenSource.CreateLinkedTokenSource(ct);
            transfer.CancelAfter(file == null ? TransferTime(data.Length) : TimeSpan.FromSeconds(30));
            if (direct)
            {
                var challenge = new byte[32];
                await stream.ReadExactlyAsync(challenge, transfer.Token);
                await stream.WriteAsync(Mac(key,3,[..body,..challenge]), transfer.Token);
                if (file != null) return await file.StreamTo(stream, Mac(key,4,[..body,..challenge]), transfer);
            }
            const int chunk = 128 * 1024;
            if (progress == null || data.Length <= chunk) await stream.WriteAsync(data, transfer.Token);
            else
            {
                for (int i = 0; i < data.Length; i += chunk)
                {
                    int size = Math.Min(chunk,data.Length - i);
                    await stream.WriteAsync(data.AsMemory(i,size),transfer.Token);
                    progress.Report((int)((i + size) * 99L / data.Length));
                }
            }
            await stream.ReadExactlyAsync(proof, transfer.Token);
            if (!CryptographicOperations.FixedTimeEquals(proof, Mac(key, 2, body))) return false;
            if (client.Client.RemoteEndPoint is IPEndPoint remote) known[peer] = remote.Address.MapToIPv4();
            return true;
        }
        catch (Exception e) when (Recoverable(e))
        {
            ct.ThrowIfCancellationRequested();
            return false;
        }
    }

    private async Task Listen(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                UdpReceiveResult packet;
                try { packet = await discovery!.ReceiveAsync(ct); }
                catch (SocketException) when (!ct.IsCancellationRequested)
                {
                    // A Wi-Fi transition can cancel an in-flight UDP receive.
                    NetworkChanged(null,EventArgs.Empty);
                    await Task.Delay(1000,ct);
                    continue;
                }
                var bytes = packet.Buffer;
                if (bytes.Length != 102) continue;
                bool direct = bytes.AsSpan(0,8).SequenceEqual(DirectMagic);
                if (direct ? !DirectEnabled : !bytes.AsSpan(0,8).SequenceEqual(Magic)) continue;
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
                    known[id] = packet.RemoteEndPoint.Address;
                    _ = Receive(packet.RemoteEndPoint.Address, body, key, ct, direct, id, pairKey);
                    break;
                }
            }
        }
        catch (Exception e) when (Recoverable(e) || e is ObjectDisposedException) { }
    }

    private async Task Receive(IPAddress address, byte[] body, byte[] key, CancellationToken ct, bool direct, Guid sender, byte[] pair)
    {
        try
        {
            int length = BinaryPrimitives.ReadInt32BigEndian(body.AsSpan(34));
            if (direct ? length != -1 && (length is < 105 or > Limits.Content + 105) : length != 0 && (length is < 29 or > Limits.Content + 29)) return;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TransferTime(length));
            using var client = new TcpClient { NoDelay = true, ReceiveBufferSize = 1 << 20 };
            await client.ConnectAsync(address, BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(24)), timeout.Token);
            using var stream = client.GetStream();
            await stream.WriteAsync(Mac(key,1,body), timeout.Token);
            if (direct)
            {
                var challenge = RandomNumberGenerator.GetBytes(32);
                await stream.WriteAsync(challenge,timeout.Token);
                var proof = new byte[32];
                await stream.ReadExactlyAsync(proof,timeout.Token);
                if (!CryptographicOperations.FixedTimeEquals(proof,Mac(key,3,[..body,..challenge]))) return;
                if (length == -1)
                {
                    await ReceiveFile(stream, Mac(key,4,[..body,..challenge]), sender, pair, timeout);
                    return;
                }
            }
            var data = new byte[length];
            await stream.ReadExactlyAsync(data, timeout.Token);
            var hash = SHA256.HashData(data);
            if (!hash.AsSpan().SequenceEqual(body.AsSpan(38)) || !peers.TryGetValue(sender,out var current)
                || !CryptographicOperations.FixedTimeEquals(current,pair)) return;
            if (direct)
            {
                if (!DirectEnabled || DirectReceived is not { } receive ||
                    !await receive(new(new Guid(data.AsSpan(0,16)),sender,data[76..],data[16..76],600)).WaitAsync(timeout.Token)) return;
            }
            else if (length != 0 && !Save(hash,data)) return;
            await stream.WriteAsync(Mac(key,2,body), timeout.Token);
        }
        catch (Exception e) when (Recoverable(e) || e is ObjectDisposedException or TimeoutException) { }
        catch (Exception e) when (e is InvalidDataException or CryptographicException or System.Text.Json.JsonException) { }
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
            // A 15-minute cache does not need a forced disk flush; a lost file only means "send again".
            using (var output = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16))
                output.Write(data);
            File.Move(temp, path);
            return true;
        }
    }

    private static bool Recoverable(Exception e) => e is IOException or SocketException or OperationCanceledException
        or UnauthorizedAccessException or NetworkInformationException;

    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= NetworkChanged;
        stop.Cancel();
        ClearPartial();
        discovery?.Dispose();
        cleanup.Dispose();
    }
}
