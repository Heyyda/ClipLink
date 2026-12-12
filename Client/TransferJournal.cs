using System.Security.Cryptography;
using System.Text.Json;

namespace ClipLink;

internal sealed record TransferEvent(Guid Id, DateTimeOffset Time, string Direction, string Devices,
    string Kind, int? Bytes, string Route, string Result);

internal sealed class TransferJournal
{
    private readonly string path;
    private List<TransferEvent> events = [];
    internal IReadOnlyList<TransferEvent> Events => events;
    internal string? Warning { get; private set; }
    internal event Action? Changed;

    internal TransferJournal(Guid device)
    {
        path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ClipLink", "journal", device.ToString("N") + ".bin");
        try
        {
            if (File.Exists(path))
                events = (JsonSerializer.Deserialize<List<TransferEvent>>(ProtectedData.Unprotect(
                    File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser)) ?? []).Take(30).ToList();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        { Warning = "Предыдущие записи журнала недоступны."; }
    }

    internal void Clear()
    {
        File.Delete(path);
        File.Delete(path + ".tmp");
        events.Clear();
        Warning = null;
        Changed?.Invoke();
    }

    internal void Add(TransferEvent entry)
    {
        int index = events.FindIndex(e => e.Id == entry.Id && e.Direction == entry.Direction);
        if (index >= 0 && events[index].Result == entry.Result) return;
        if (index >= 0) events.RemoveAt(index);
        events.Insert(0, entry);
        if (events.Count > 30) events.RemoveAt(30);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path + ".tmp", ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(events),
                null, DataProtectionScope.CurrentUser));
            File.Move(path + ".tmp", path, true);
            Warning = null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
        { Warning = "Новые записи доступны только до закрытия приложения."; }
        Changed?.Invoke();
    }
}
