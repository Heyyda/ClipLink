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
    }

    internal void Show(Form owner)
    {
        using var dialog = new Form { Text = "Журнал передач · ClipLink", Font = owner.Font,
            StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(850, 385), MinimizeBox = false };
        var list = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
        foreach (var (name, width) in new[] { ("Время",105), ("Операция",85), ("Устройства",190),
            ("Тип",85), ("Размер",75), ("Маршрут",115), ("Результат",155) }) list.Columns.Add(name,width);
        void RefreshRows()
        {
            list.BeginUpdate();
            list.Items.Clear();
            foreach (var e in events)
                list.Items.Add(new ListViewItem(new[] { e.Time.LocalDateTime.ToString("dd.MM HH:mm:ss"),
                    e.Direction, e.Devices, e.Kind, e.Bytes is int size ? $"{size:N0} Б" : "—", e.Route, e.Result }));
            list.EndUpdate();
        }
        var note = new Label { Dock = DockStyle.Bottom, Height = 34, Padding = new Padding(6),
            Text = Warning ?? "Последние 30 передач на этом компьютере. Содержимое буфера в журнал не записывается." };
        dialog.Controls.Add(list);
        dialog.Controls.Add(note);
        RefreshRows();
        using var timer = new System.Windows.Forms.Timer { Interval = 1000 };
        var last = events.FirstOrDefault();
        timer.Tick += (_, _) => {
            if (last == events.FirstOrDefault()) return;
            last = events.FirstOrDefault();
            RefreshRows();
            if (Warning != null) note.Text = Warning;
        };
        timer.Start();
        dialog.ShowDialog(owner);
    }
}
