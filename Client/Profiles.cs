using System.Security.Cryptography;
using System.Text.Json;

namespace ClipLink;

static class Profiles
{
    private static readonly string PathName = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClipLink", "profile.bin");

    public static Profile? Load() => !File.Exists(PathName) ? null : JsonSerializer.Deserialize<Profile>(
        ProtectedData.Unprotect(File.ReadAllBytes(PathName), null, DataProtectionScope.CurrentUser));

    public static void Save(Profile profile)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PathName)!);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(profile);
        try
        {
            File.WriteAllBytes(PathName + ".tmp", ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser));
            File.Move(PathName + ".tmp", PathName, true);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public static void Forget() => File.Delete(PathName);

    // Servers that moved keep the same accounts and devices, so a saved session can follow them.
    public const string DefaultAddress = "https://85.198.96.126:9443";
    private static readonly string[] MovedAddresses = ["https://162.248.164.225:8443", "https://193.232.91.87:9443"];

    public static Profile Migrate(Profile profile)
    {
        if (!MovedAddresses.Contains(profile.Address.Trim().TrimEnd('/'), StringComparer.OrdinalIgnoreCase)) return profile;
        var moved = profile with { Address = DefaultAddress };
        Save(moved);
        return moved;
    }
}
