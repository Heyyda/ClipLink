namespace ClipLink;

public record Credentials(string Login, string Password, string Name, string PublicKey);
public record Session(Guid Device, string Token);
public record Device(Guid Id, string Name, string PublicKey, bool Online, bool Approved);
public record State(Device[] Devices, Guid? Latest);
public record Envelope(Guid Id, Guid Sender, byte[] Data, Dictionary<Guid, byte[]> Keys);
public record Delivery(Guid Id, Guid Sender, byte[] Data, byte[] Key, int SecondsLeft);

public static class Limits
{
    public const int Content = 8 * 1024 * 1024;
    public const int Devices = 8;
    public const int Request = 12 * 1024 * 1024;
    public const int TransferTimeoutSeconds = 180;
}
