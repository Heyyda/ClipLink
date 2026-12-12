using System.Buffers.Binary;
using System.Net;
using System.Text.Json;

namespace ClipLink;

// The small routing record has an empty data field. Ciphertext follows it verbatim.
// Content-Length bounds both allocations before reading the payload.
internal static class ChannelWire
{
    public const string Capability = "ClipLink-Channel";
    public const string MediaType = "application/vnd.cliplink.channel-v2";
    private const int SendHeader = 4096;
    private const int ReceiveHeader = 32768;
    private const int Maximum = Limits.Content + 28;

    public static HttpContent Upload(ChannelSend send, IProgress<int>? progress = null) => new TransferContent(
        Prefix(send with { Item = send.Item with { Data = [] } }, SendHeader), send.Item.Data, progress)
        { Headers = { ContentType = new(MediaType) } };

    public static byte[] Prefix(ChannelSnapshot snapshot)
    {
        var message = snapshot.Incoming ?? throw new InvalidDataException();
        return Prefix(snapshot with { Incoming = message with { Item = message.Item with { Data = [] } } }, ReceiveHeader);
    }

    private static byte[] Prefix<T>(T header, int limit)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(header);
        if (json.Length > limit) throw new InvalidDataException();
        var prefix = new byte[4 + json.Length];
        BinaryPrimitives.WriteInt32LittleEndian(prefix, json.Length);
        json.CopyTo(prefix, 4);
        return prefix;
    }

    private static async Task<(T Header, int Size)> ReadHeader<T>(Stream input, long? length, int limit, CancellationToken ct)
    {
        if (length is not long total || total < 34 || total > 4 + limit + Maximum) throw new InvalidDataException();
        var count = new byte[4];
        await input.ReadExactlyAsync(count, ct);
        int n = BinaryPrimitives.ReadInt32LittleEndian(count);
        if (n < 1 || n > limit || total - n - 4 is < 29 or > Maximum) throw new InvalidDataException();
        var header = new byte[n];
        await input.ReadExactlyAsync(header, ct);
        return (JsonSerializer.Deserialize<T>(header) ?? throw new InvalidDataException(), (int)total - n - 4);
    }

    public static async Task<ChannelSend> ReadUpload(Stream input, long? length, Guid sender, CancellationToken ct)
    {
        var (send, size) = await ReadHeader<ChannelSend>(input, length, SendHeader, ct);
        if (send.Item is not { Data.Length: 0, Keys.Count: 1 } item || item.Sender != sender ||
            !item.Keys.TryGetValue(send.To, out var key) || key is not { Length: Limits.WrappedKey })
            throw new InvalidDataException();
        var data = new byte[size];
        await input.ReadExactlyAsync(data, ct);
        return send with { Item = item with { Data = data } };
    }

    public static async Task<ChannelSnapshot> ReadSnapshot(Stream input, long? length, CancellationToken ct)
    {
        var (state, size) = await ReadHeader<ChannelSnapshot>(input, length, ReceiveHeader, ct);
        if (state.Members is not { Length: <= 32 } ||
            state.Incoming is not { Item.Data.Length: 0, Item.Key.Length: Limits.WrappedKey } msg)
            throw new InvalidDataException();
        var data = new byte[size];
        await input.ReadExactlyAsync(data, ct);
        return state with { Incoming = msg with { Item = msg.Item with { Data = data } } };
    }
}

internal sealed class TransferContent(byte[] prefix, byte[] data, IProgress<int>? progress = null) : HttpContent
{
    protected override bool TryComputeLength(out long length)
    {
        length = prefix.Length + data.Length;
        return true;
    }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
        SerializeToStreamAsync(stream, context, CancellationToken.None);

    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken ct)
    {
        await stream.WriteAsync(prefix, ct);
        const int block = 128 * 1024;
        for (int offset = 0; offset < data.Length; offset += block)
        {
            int n = Math.Min(block, data.Length - offset);
            await stream.WriteAsync(data.AsMemory(offset, n), ct);
            progress?.Report((int)((offset + n) * 99L / data.Length));
        }
    }
}
