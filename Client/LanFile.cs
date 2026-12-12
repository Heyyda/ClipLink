using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;

namespace ClipLink;

internal sealed partial class LanTransfer
{
    internal sealed record Offer(Guid Id, string Name, long Size);
    internal Func<Guid, Offer, CancellationToken, Task<string?>>? SelectFolder;
    internal event Action<Guid,string>? Saved;
    internal event Action<Guid,int>? Receiving;
    private const int Block = 512 * 1024;
    internal const long MaxFile = 16L << 30;
    private readonly SemaphoreSlim fileGate = new(1,1);
    private Partial? partial;
    private (Guid Peer, Offer Info)? completed;
    private readonly object partialLock = new();

    // The handshake derives a fresh key on every connection. Bind the direction and
    // the exact byte offset to each GCM tag, including control frames.
    private static async Task WriteFrame(Stream stream, byte[] key, long position, byte[] value, CancellationToken ct)
    {
        var encrypted = Crypto.Seal(key, value, BitConverter.GetBytes(position));
        await stream.WriteAsync(BitConverter.GetBytes(encrypted.Length),ct);
        await stream.WriteAsync(encrypted,ct);
    }

    private static async Task<byte[]> ReadFrame(Stream stream, byte[] key, long position, int max, CancellationToken ct)
    {
        byte[] length = new byte[4];
        await stream.ReadExactlyAsync(length,ct);
        int n = BinaryPrimitives.ReadInt32LittleEndian(length);
        if (n < 29 || n > max + 28) throw new InvalidDataException();
        byte[] frame = new byte[n];
        await stream.ReadExactlyAsync(frame,ct);
        return Crypto.Open(key,frame,BitConverter.GetBytes(position));
    }

    private sealed class OutgoingFile(FileStream input, Offer info, IProgress<int>? progress)
    {
        internal async Task<bool> StreamTo(Stream stream, byte[] key, CancellationTokenSource timeout)
        {
            var ct = timeout.Token;
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            await WriteFrame(stream,key,-1,JsonSerializer.SerializeToUtf8Bytes(info),ct);
            var answer = await ReadFrame(stream,key,-2,8,ct);
            if (answer.Length != 8) throw new InvalidDataException();
            long offset = BitConverter.ToInt64(answer);
            if (offset == -1) throw new InvalidOperationException("Получатель отклонил файл или занят.");
            if (offset < 0 || offset > info.Size) throw new InvalidDataException();
            input.Position = offset;
            int last = -1;
            var buffer = new byte[Block];
            var packet = new byte[Block + 32];
            using var aes = new AesGcm(key,16);
            while (input.Position < info.Size)
            {
                timeout.CancelAfter(TimeSpan.FromSeconds(30));
                long start = input.Position;
                int count = (int)Math.Min(Block,info.Size-start);
                await input.ReadExactlyAsync(buffer.AsMemory(0,count),ct);
                BinaryPrimitives.WriteInt32LittleEndian(packet,count + 28);
                RandomNumberGenerator.Fill(packet.AsSpan(4,12));
                aes.Encrypt(packet.AsSpan(4,12),buffer.AsSpan(0,count),packet.AsSpan(32,count),
                    packet.AsSpan(16,16),BitConverter.GetBytes(start));
                await stream.WriteAsync(packet.AsMemory(0,count+32),ct);
                int percent = (int)(input.Position * 99 / info.Size);
                if (percent != last) progress?.Report(last = percent);
            }
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            var receipt = await ReadFrame(stream,key,-3,16,ct);
            return receipt.Length == 16 && new Guid(receipt) == info.Id;
        }
    }

    internal async Task<Guid> SendFile(string path, Guid peer, IProgress<int>? progress, CancellationToken ct)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") ||
            (File.GetAttributes(path) & (FileAttributes.ReparsePoint|FileAttributes.Offline|FileAttributes.Device)) != 0)
            throw new InvalidDataException("Выберите обычный локальный файл.");
        FileBundle.ValidateName(Path.GetFileName(path));
        using var input = new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,65536,true);
        if (input.Length is <= 0 or > MaxFile) throw new InvalidDataException("Для прямой передачи выберите файл до 16 ГиБ.");
        var info = new Offer(Guid.NewGuid(),Path.GetFileName(path),input.Length);
        var file = new OutgoingFile(input,info,progress);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct,stop.Token);
        for (int attempt = 0; attempt < 6; attempt++)
        {
            linked.Token.ThrowIfCancellationRequested();
            if (!DirectEnabled || !peers.TryGetValue(peer,out var pair)) break;
            if (attempt > 0)
            {
                progress?.Report(-1);
                await Task.Delay(Math.Min(8000,500 << attempt),linked.Token);
            }
            var targets = Interfaces().Select(n => Broadcast(n.Address,n.Mask)).ToList();
            if (known.TryGetValue(peer,out var address)) targets.Add(address);
            if (await Push(peer,[],RandomNumberGenerator.GetBytes(32),DirectionKey(pair,device,peer),
                targets.Distinct().ToArray(),linked.Token,true,file)) return info.Id;
        }
        throw new IOException("Нет подтверждения сохранения. Проверьте LAN, версии и локальный режим на обоих ПК.");
    }

    private sealed class Partial(Guid sender, Offer info, string folder) : IDisposable
    {
        public Guid Sender => sender;
        public Offer Info => info;
        public string Target { get; } = Path.Combine(folder,info.Name);
        private readonly string path = Path.Combine(folder,$".cliplink-{Guid.NewGuid():N}.part");
        public FileStream? Output;
        public System.Threading.Timer? Expiry;
        public long Position;
        public long Generation;
        private bool created;
        public void Start()
        {
            if (File.Exists(Target) || Directory.Exists(Target) ||
                File.GetAttributes(folder).HasFlag(FileAttributes.ReparsePoint))
                throw new IOException("Выберите другую папку. Файл уже существует или папка является ссылкой.");
            Output = new(path,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,true);
            created = true;
        }
        public void Commit()
        {
            Output!.Dispose();
            if (OperatingSystem.IsWindows()) File.WriteAllText(path+":Zone.Identifier","[ZoneTransfer]\r\nZoneId=3\r\n");
            File.Move(path,Target,false);
            created = false;
        }
        public void Dispose()
        {
            Expiry?.Dispose();
            try { Output?.Dispose(); }
            catch (IOException) { }
            if (created) try { File.Delete(path); } catch (Exception e) when (Recoverable(e)) { }
        }
    }

    internal void ClearPartial()
    {
        lock (partialLock)
        {
            partial?.Dispose();
            partial = null;
        }
    }

    private async Task ReceiveFile(Stream stream, byte[] key, Guid sender, byte[] pair, CancellationTokenSource timeout)
    {
        var ct = timeout.Token;
        bool Trusted() => DirectEnabled && peers.TryGetValue(sender,out var active) &&
            CryptographicOperations.FixedTimeEquals(pair,active);
        var info = JsonSerializer.Deserialize<Offer>(await ReadFrame(stream,key,-1,4096,ct));
        if (!Trusted() || info is not { Size: > 0 and <= MaxFile, Name: not null } || info.Id == Guid.Empty) return;
        FileBundle.ValidateName(info.Name);
        if (!fileGate.Wait(0)) { await WriteFrame(stream,key,-2,BitConverter.GetBytes(-1L),ct); return; }
        Partial? file = null;
        try
        {
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            if (completed == (sender,info))
            {
                await WriteFrame(stream,key,-2,BitConverter.GetBytes(info.Size),ct);
                await WriteFrame(stream,key,-3,info.Id.ToByteArray(),ct);
                return;
            }
            lock (partialLock)
            {
                if (partial?.Sender == sender && partial.Info == info)
                {
                    file = partial;
                    partial = null;
                    file.Expiry?.Dispose();
                }
            }
            if (file == null)
            {
                var folder = SelectFolder == null ? null : await SelectFolder(sender,info,ct).WaitAsync(ct);
                if (folder == null || !Trusted())
                {
                    await WriteFrame(stream,key,-2,BitConverter.GetBytes(-1L),ct);
                    return;
                }
                ClearPartial();
                file = new(sender,info,folder);
                try { file.Start(); }
                catch (Exception e) when (Recoverable(e))
                {
                    await WriteFrame(stream,key,-2,BitConverter.GetBytes(-1L),ct);
                    return;
                }
            }
            await WriteFrame(stream,key,-2,BitConverter.GetBytes(file.Position),ct);
            int last = -1;
            var packet = new byte[Block + 32];
            var data = new byte[Block];
            using var aes = new AesGcm(key,16);
            while (file.Position < info.Size)
            {
                timeout.CancelAfter(TimeSpan.FromSeconds(30));
                int n = (int)Math.Min(Block,info.Size-file.Position);
                try { await stream.ReadExactlyAsync(packet.AsMemory(0,n+32),ct); }
                catch (Exception e) when (Recoverable(e) && !stop.IsCancellationRequested && Trusted())
                {
                    lock (partialLock)
                    {
                        if (stop.IsCancellationRequested || !Trusted()) return;
                        var paused = partial = file;
                        var epoch = ++paused.Generation;
                        paused.Expiry = new(_ =>
                        {
                            lock (partialLock) if (partial == paused && paused.Generation == epoch) ClearPartial();
                        }, null,TimeSpan.FromMinutes(2),Timeout.InfiniteTimeSpan);
                        file = null;
                    }
                    return;
                }
                if (BinaryPrimitives.ReadInt32LittleEndian(packet) != n + 28 || !Trusted()) return;
                aes.Decrypt(packet.AsSpan(4,12),packet.AsSpan(32,n),packet.AsSpan(16,16),
                    data.AsSpan(0,n),BitConverter.GetBytes(file.Position));
                await file.Output!.WriteAsync(data.AsMemory(0,n),ct);
                file.Position += n;
                int percent = (int)(file.Position * 100 / info.Size);
                if (percent != last) Receiving?.Invoke(sender,last = percent);
            }
            ct.ThrowIfCancellationRequested();
            if (!Trusted()) return;
            file.Commit();
            completed = (sender,info);
            Saved?.Invoke(sender,file.Target);
            await WriteFrame(stream,key,-3,info.Id.ToByteArray(),ct);
        }
        finally { file?.Dispose(); fileGate.Release(); }
    }
}
