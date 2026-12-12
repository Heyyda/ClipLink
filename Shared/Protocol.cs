using System.Buffers.Binary;
using System.Security.Cryptography;

namespace ClipLink;

public record Credentials(string Login, string Password, string Name, string PublicKey);
public record Session(Guid Device, string Token);
// Protocol is the event protocol of a connected device (0 when offline or an older client).
public record Device(Guid Id, string Name, string PublicKey, bool Online, bool Approved, int Protocol = 0, bool Files = false);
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

    public static byte[] Upload(Envelope item) => [..UploadPrefix(item), ..item.Data];

    public static byte[] UploadPrefix(Envelope item)
    {
        if (item.Keys.Count is < 1 or > Limits.Devices) throw new ArgumentException("Recipients");
        var result = new byte[UploadHeader(item.Keys.Count)];
        result[0] = (byte)item.Keys.Count;
        int offset = 1;
        foreach (var (id, key) in item.Keys)
        {
            if (key.Length != Limits.WrappedKey) throw new ArgumentException("Wrapped key");
            id.TryWriteBytes(result.AsSpan(offset));
            key.CopyTo(result, offset + 16);
            offset += 16 + Limits.WrappedKey;
        }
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
        return ParseDelivery(body.AsSpan(0, DeliveryHeader), body[DeliveryHeader..]);
    }

    private static Delivery ParseDelivery(ReadOnlySpan<byte> header, byte[] data) =>
        new(new Guid(header[..16]), new Guid(header[16..32]), data, header[36..].ToArray(),
            BinaryPrimitives.ReadInt32BigEndian(header[32..]));

    public static async Task<Delivery> ReadDelivery(Stream stream, long length, CancellationToken ct)
    {
        if (length is < DeliveryHeader + 29 or > DeliveryHeader + Limits.Content + 29)
            throw new InvalidDataException("Неверный размер фрагмента.");
        var header = new byte[DeliveryHeader];
        await stream.ReadExactlyAsync(header, ct);
        var data = new byte[(int)length - DeliveryHeader];
        await stream.ReadExactlyAsync(data, ct);
        return ParseDelivery(header, data);
    }

    public static byte[] Encode(Signal signal, bool receipts = false)
    {
        var result = new byte[SignalSize + (receipts ? 1 : 0)];
        if (receipts) result[SignalSize] = signal.Received;
        result[0] = Protocol;
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(1), signal.Roster);
        (signal.Latest ?? Guid.Empty).TryWriteBytes(result.AsSpan(5));
        result[21] = (byte)(signal.Pending ? 1 : 0);
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(22), signal.Channel);
        return result;
    }

    public static Signal? Decode(ReadOnlySpan<byte> frame)
    {
        if ((frame.Length != SignalSize && frame.Length != SignalSize + 1) || frame[0] != Protocol) return null;
        var latest = new Guid(frame.Slice(5, 16));
        return new(BinaryPrimitives.ReadUInt32BigEndian(frame[1..]), latest == Guid.Empty ? null : latest,
            frame[21] == 1, BinaryPrimitives.ReadUInt32BigEndian(frame[22..]), frame.Length > SignalSize ? frame[SignalSize] : (byte)0);
    }
}

// Roster changes on presence, approval or revocation. Channel counts inbox and membership changes.
public readonly record struct Signal(uint Roster, Guid? Latest, bool Pending, uint Channel, byte Received = 0);
public record DeviceName(string Name);

public record ChannelMember(Guid Id, string Name, string PublicKey, string Proof, bool Files = false);
public record ChannelJoin(string Room, ChannelMember Member);
public record ChannelPoll(string Room, string PublicKey, Guid? Ack);
public record ChannelMessage(ChannelMember From, Delivery Item);
public record ChannelSnapshot(ChannelMember[] Members, ChannelMessage? Incoming);
public record ChannelSend(string Room, string PublicKey, Guid To, string ToKey, Envelope Item);

// A fresh ephemeral public key is the challenge. Only the paired device and server
// can compute this password-bound proof. Never reuse the clipboard key derivation.
public record PasswordChallenge(string PublicKey);
public record PasswordChange(string Password, byte[] Proof);
public static class PasswordProof
{
    public static byte[] Make(ECDiffieHellman local, string remote, Guid device, string password)
    {
        var bytes = Convert.FromBase64String(remote);
        if (bytes.Length != 64) throw new CryptographicException();
        using var peer = ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = bytes[..32], Y = bytes[32..] } });
        var secret = local.DeriveKeyFromHash(peer.PublicKey, HashAlgorithmName.SHA256,
            "ClipLink password reset v1"u8.ToArray(), device.ToByteArray());
        var body = System.Text.Encoding.UTF8.GetBytes(password);
        try { return HMACSHA256.HashData(secret, body); }
        finally { CryptographicOperations.ZeroMemory(secret); CryptographicOperations.ZeroMemory(body); }
    }
}
