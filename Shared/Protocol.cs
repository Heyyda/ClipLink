using System.Buffers.Binary;

namespace ClipLink;

public record Credentials(string Login, string Password, string Name, string PublicKey);
public record Session(Guid Device, string Token);
// Protocol is the event protocol of a connected device (0 when offline or an older client).
public record Device(Guid Id, string Name, string PublicKey, bool Online, bool Approved, int Protocol = 0);
public record State(Device[] Devices, Guid? Latest);
public record Envelope(Guid Id, Guid Sender, byte[] Data, Dictionary<Guid, byte[]> Keys);
public record Delivery(Guid Id, Guid Sender, byte[] Data, byte[] Key, int SecondsLeft);

public static class Limits
{
    public const int Content = 8 * 1024 * 1024;
    public const int Devices = 8;
    public const int Request = 12 * 1024 * 1024;
    public const int TransferTimeoutSeconds = 180;
    public const int WrappedKey = 60;
}

// Version 2 transport: raw bytes instead of Base64 JSON and compact change signals.
public static class Wire
{
    public const int Protocol = 2;
    public const string Binary = "application/octet-stream";
    public const int DeliveryHeader = 16 + 16 + 4 + Limits.WrappedKey;
    public const int SignalSize = 26;
    public const int HeartbeatSeconds = 30;

    public static int UploadHeader(int keys) => 1 + keys * (16 + Limits.WrappedKey);

    public static byte[] Upload(Envelope item)
    {
        if (item.Keys.Count is < 1 or > Limits.Devices) throw new ArgumentException("Recipients");
        var result = new byte[UploadHeader(item.Keys.Count) + item.Data.Length];
        result[0] = (byte)item.Keys.Count;
        int offset = 1;
        foreach (var (id, key) in item.Keys)
        {
            if (key.Length != Limits.WrappedKey) throw new ArgumentException("Wrapped key");
            id.TryWriteBytes(result.AsSpan(offset));
            key.CopyTo(result, offset + 16);
            offset += 16 + Limits.WrappedKey;
        }
        item.Data.CopyTo(result, offset);
        return result;
    }

    // Returns null for a malformed header.
    public static Dictionary<Guid, byte[]>? ReadKeys(ReadOnlySpan<byte> header, int count)
    {
        if (count is < 1 or > Limits.Devices || header.Length != UploadHeader(count) - 1) return null;
        var keys = new Dictionary<Guid, byte[]>(count);
        for (int i = 0; i < count; i++)
        {
            var part = header.Slice(i * (16 + Limits.WrappedKey), 16 + Limits.WrappedKey);
            if (!keys.TryAdd(new Guid(part[..16]), part[16..].ToArray())) return null;
        }
        return keys;
    }

    public static byte[] DeliveryPrefix(Guid id, Guid sender, int seconds, byte[] key)
    {
        var result = new byte[DeliveryHeader];
        id.TryWriteBytes(result);
        sender.TryWriteBytes(result.AsSpan(16));
        BinaryPrimitives.WriteInt32BigEndian(result.AsSpan(32), seconds);
        key.CopyTo(result, 36);
        return result;
    }

    public static Delivery? ReadDelivery(byte[] body)
    {
        if (body.Length < DeliveryHeader + 29) return null;
        return new(new Guid(body.AsSpan(0, 16)), new Guid(body.AsSpan(16, 16)), body[DeliveryHeader..],
            body[36..DeliveryHeader], BinaryPrimitives.ReadInt32BigEndian(body.AsSpan(32)));
    }

    public static byte[] Encode(Signal signal)
    {
        var result = new byte[SignalSize];
        result[0] = Protocol;
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(1), signal.Roster);
        (signal.Latest ?? Guid.Empty).TryWriteBytes(result.AsSpan(5));
        result[21] = (byte)(signal.Pending ? 1 : 0);
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(22), signal.Channel);
        return result;
    }

    public static Signal? Decode(ReadOnlySpan<byte> frame)
    {
        if (frame.Length != SignalSize || frame[0] != Protocol) return null;
        var latest = new Guid(frame.Slice(5, 16));
        return new(BinaryPrimitives.ReadUInt32BigEndian(frame[1..]), latest == Guid.Empty ? null : latest,
            frame[21] == 1, BinaryPrimitives.ReadUInt32BigEndian(frame[22..]));
    }
}

// Roster changes on presence, approval or revocation. Channel counts inbox and membership changes.
public readonly record struct Signal(uint Roster, Guid? Latest, bool Pending, uint Channel);

public record ChannelMember(Guid Id, string Name, string PublicKey, string Proof);
public record ChannelJoin(string Room, ChannelMember Member);
public record ChannelPoll(string Room, string PublicKey, Guid? Ack);
public record ChannelMessage(ChannelMember From, Delivery Item);
public record ChannelSnapshot(ChannelMember[] Members, ChannelMessage? Incoming);
public record ChannelSend(string Room, string PublicKey, Guid To, string ToKey, Envelope Item);
