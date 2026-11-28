using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace ClipLink;

internal sealed record ReleaseInfo(string Version, string Full, string Lite);

internal static class Updates
{
    internal const string SigningKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmOLnfH6ZPpIJ2kayfEcrLRMdisgBEiDnpaRr7hJyAG2DePkGP1x2EvZwGqy/uV+VR5+zSKrSwA6ZDqBTLqOsHg==";
    private const string Releases = "https://github.com/Heyyda/ClipLink/releases/";
    private static readonly HttpClient Metadata = new() { Timeout = TimeSpan.FromSeconds(20), MaxResponseContentBufferSize = 8192 };
    private static readonly HttpClient Downloads = new();
    internal static readonly Version Installed = typeof(Updates).Assembly.GetName().Version!;

    internal static ReleaseInfo Verify(byte[] envelope)
    {
        using var json = JsonDocument.Parse(envelope);
        var data = json.RootElement.GetProperty("body").GetBytesFromBase64();
        var signature = json.RootElement.GetProperty("signature").GetBytesFromBase64();
        using var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(Convert.FromBase64String(SigningKey), out _);
        if (!verifier.VerifyData(data, signature, HashAlgorithmName.SHA256))
            throw new InvalidDataException("Подпись релиза не прошла проверку.");
        var info = JsonSerializer.Deserialize<ReleaseInfo>(data) ?? throw new InvalidDataException();
        if (!Version.TryParse(info.Version, out var v) || v.Build < 0 || v.Revision >= 0 || info.Version != v.ToString(3) ||
            Convert.FromHexString(info.Full).Length != 32 || Convert.FromHexString(info.Lite).Length != 32)
            throw new InvalidDataException("Некорректное описание релиза.");
        return info;
    }

    internal static async Task<ReleaseInfo?> Check(CancellationToken ct)
    {
        var bytes = await Metadata.GetByteArrayAsync(Releases + "latest/download/cliplink-update.json", ct);
        var info = Verify(bytes);
        return Version.Parse(info.Version) > Installed ? info : null;
    }

    internal static async Task Install(ReleaseInfo info, CancellationToken ct)
    {
        bool full = File.Exists(Path.Combine(AppContext.BaseDirectory, "coreclr.dll"));
        string name = full ? "ClipLink-Setup-win-x64.exe" : "ClipLink-Lite-Update-win-x64.exe";
        var expected = Convert.FromHexString(full ? info.Full : info.Lite);
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClipLink", "updates");
        Directory.CreateDirectory(folder);
        foreach (var old in new DirectoryInfo(folder).EnumerateFiles("*.exe"))
            if (old.LastWriteTimeUtc < DateTime.UtcNow.AddDays(-1))
                try { old.Delete(); } catch (IOException) { }
        string path = Path.Combine(folder, Guid.NewGuid().ToString("N") + ".exe");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMinutes(15));
        var token = deadline.Token;
        try
        {
            using var response = await Downloads.GetAsync(Releases + $"download/v{info.Version}/{name}",
                HttpCompletionOption.ResponseHeadersRead, token);
            response.EnsureSuccessStatusCode();
            const int maxSize = 128 * 1024 * 1024;
            using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var source = await response.Content.ReadAsStreamAsync(token))
            {
                var buffer = new byte[81920];
                int read;
                while ((read = await source.ReadAsync(buffer, token)) > 0)
                {
                    if (output.Length + read > maxSize) throw new InvalidDataException("Превышен размер обновления.");
                    await output.WriteAsync(buffer.AsMemory(0, read), token);
                }
            }
            using var verified = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!CryptographicOperations.FixedTimeEquals(await SHA256.HashDataAsync(verified, token), expected))
                throw new InvalidDataException("Загруженный файл не совпадает с подписанным релизом.");
            token.ThrowIfCancellationRequested();
            var launch = new ProcessStartInfo(path) { UseShellExecute = false };
            foreach (var arg in new[] { "/SILENT", "/NORESTART", "/CLIPLINKUPDATE=1", "/DIR=" + Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory) })
                launch.ArgumentList.Add(arg);
            using var process = Process.Start(launch) ?? throw new IOException("Не удалось запустить установщик.");
        }
        catch
        {
            File.Delete(path);
            throw;
        }
    }
}
