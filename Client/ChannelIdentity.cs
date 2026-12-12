using System.Security.Cryptography;
using System.Text;

namespace ClipLink;

internal sealed class ChannelIdentity : IDisposable
{
    private readonly byte[] secret;
    private readonly ECDiffieHellman key = Crypto.NewKey();
    internal ChannelJoin Join { get; }
    internal string Name { get; }

    internal static string Invite(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 40 || name.Contains('#') || name.Any(char.IsControl))
            throw new InvalidOperationException("Введите название канала до 40 символов.");
        return name.Trim() + "#" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    }

    internal ChannelIdentity(string invite, Guid id, string alias)
    {
        var parts = invite.Trim().Split('#');
        if (parts.Length != 2 || parts[0].Length is < 1 or > 40 || parts[0].Any(char.IsControl) ||
            parts[1].Length != 64 || !parts[1].All(Uri.IsHexDigit))
            throw new InvalidOperationException("Вставьте приглашение целиком, включая название канала.");
        if (string.IsNullOrWhiteSpace(alias) || alias.Length > 60 || alias.Any(char.IsControl))
            throw new InvalidOperationException("Введите своё имя до 60 символов.");
        Name = parts[0];
        secret = Convert.FromHexString(parts[1]);
        var room = Convert.ToBase64String(HMACSHA256.HashData(secret,"ClipLink channel id v1"u8));
        var member = new ChannelMember(id,alias.Trim(),Crypto.PublicKey(key),"",true);
        Join = new(room,member with {Proof = Convert.ToBase64String(Proof(member))});
    }

    private byte[] Proof(ChannelMember m) => HMACSHA256.HashData(secret,
        Encoding.UTF8.GetBytes($"ClipLink channel member v1\n{m.Id:D}\n{m.PublicKey}\n{m.Name}"));

    internal bool Valid(ChannelMember m)
    {
        if (m.Name is not {Length: >= 1 and <= 60} || m.Name.Any(char.IsControl) || m.PublicKey?.Length != 88) return false;
        Span<byte> proof = stackalloc byte[32];
        return m.Proof != null && Convert.TryFromBase64String(m.Proof,proof,out var count) && count == 32 &&
            CryptographicOperations.FixedTimeEquals(Proof(m),proof);
    }

    private static Device Peer(ChannelMember m) => new(m.Id,m.Name,m.PublicKey,true,true);

    internal ChannelSend Seal(ChannelMember to,byte[] data)
    {
        if (!Valid(to)) throw new CryptographicException();
        return new(Join.Room,Join.Member.PublicKey,to.Id,to.PublicKey,Crypto.Encrypt(key,Join.Member.Id,data,[Peer(to)]));
    }

    internal byte[] Open(ChannelMessage message)
    {
        if (message.From.Id != message.Item.Sender || !Valid(message.From)) throw new CryptographicException();
        return Crypto.Decrypt(key,Join.Member.Id,Peer(message.From),message.Item);
    }

    public void Dispose() { key.Dispose(); CryptographicOperations.ZeroMemory(secret); }
}
