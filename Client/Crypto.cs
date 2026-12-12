using System.Security.Cryptography;

namespace ClipLink;

static class Crypto
{
    public static ECDiffieHellman NewKey() => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

    public static string PublicKey(ECDiffieHellman key)
    {
        var point = key.ExportParameters(false).Q;
        return Convert.ToBase64String([.. point.X!, .. point.Y!]);
    }

    public static string PairCode(ECDiffieHellman key, string peer, Guid own, Guid other) =>
        Convert.ToHexString(PairKey(key, peer, own, other, "ClipLink verification v1").AsSpan(0, 12));

    public static byte[] LanKey(ECDiffieHellman key, Device peer, Guid own) =>
        PairKey(key, peer.PublicKey, own, peer.Id, "ClipLink LAN authentication v1");

    public static Envelope Encrypt(ECDiffieHellman key, Guid sender, byte[] content, IEnumerable<Device> peers)
    {
        var id = Guid.NewGuid();
        var contentKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            var data = Seal(contentKey, content, [.. id.ToByteArray(), .. sender.ToByteArray()]);
            var keys = peers.ToDictionary(peer => peer.Id, peer => Seal(
                PairKey(key, peer.PublicKey, sender, peer.Id, "ClipLink key wrap v1"), contentKey,
                Context(id, sender, peer.Id)));
            return new(id, sender, data, keys);
        }
        finally { CryptographicOperations.ZeroMemory(contentKey); }
    }

    public static byte[] Decrypt(ECDiffieHellman key, Guid recipient, Device sender, Delivery item)
    {
        var contentKey = Open(PairKey(key, sender.PublicKey, recipient, sender.Id, "ClipLink key wrap v1"),
            item.Key, Context(item.Id, sender.Id, recipient));
        try { return Open(contentKey, item.Data, [.. item.Id.ToByteArray(), .. sender.Id.ToByteArray()]); }
        finally { CryptographicOperations.ZeroMemory(contentKey); }
    }

    private static byte[] PairKey(ECDiffieHellman key, string peer, Guid own, Guid other, string purpose)
    {
        var point = Convert.FromBase64String(peer);
        if (point.Length != 64) throw new CryptographicException("Неверный ключ устройства.");
        using var peerKey = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = point[..32], Y = point[32..] }
        });
        var secret = key.DeriveRawSecretAgreement(peerKey.PublicKey);
        var first = own.CompareTo(other) <= 0 ? own : other;
        var second = first == own ? other : own;
        try
        {
            return HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32,
                salt: [.. first.ToByteArray(), .. second.ToByteArray()],
                info: System.Text.Encoding.ASCII.GetBytes(purpose));
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    private static byte[] Context(Guid item, Guid sender, Guid recipient) =>
        [.. item.ToByteArray(), .. sender.ToByteArray(), .. recipient.ToByteArray()];

    internal static byte[] Seal(byte[] key, byte[] value, byte[] context)
    {
        var result = new byte[28 + value.Length];
        RandomNumberGenerator.Fill(result.AsSpan(0, 12));
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(result.AsSpan(0, 12), value, result.AsSpan(28), result.AsSpan(12, 16), context);
        return result;
    }

    internal static byte[] Open(byte[] key, byte[] value, byte[] context)
    {
        if (value.Length < 28) throw new CryptographicException("Повреждённый фрагмент.");
        var result = new byte[value.Length - 28];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(value.AsSpan(0, 12), value.AsSpan(28), value.AsSpan(12, 16), result, context);
        return result;
    }
}
