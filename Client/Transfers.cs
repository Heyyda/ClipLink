using System.Diagnostics;

namespace ClipLink;

sealed partial class MainWindow
{
    private readonly Button stopSending = Ui.Action("Отменить передачу", Look.Secondary);
    private readonly Label receipt = Ui.Text("", 9f, FontStyle.Regular, Theme.AccentInk, true);
    private CancellationTokenSource? activeSend;
    private string lastTransfer = "Передач за сеанс пока нет";
    private string lastFailure = "";
    private bool sending;
    private int sentCount;
    private readonly Label diagnostics = Ui.Text("",9f,FontStyle.Regular,Theme.Ink,true);
    private readonly System.Windows.Forms.Timer networkDelay = new() { Interval = 900 };

    private void AddressChanged(object? sender, EventArgs args)
    {
        try
        {
            BeginInvoke(() =>
            {
                if (resourcesDisposed || session == null) return;
                networkDelay.Stop();
                networkDelay.Start();
            });
        }
        catch (InvalidOperationException) { }
    }

    private async Task Diagnose(Button button)
    {
        if (connection is not { } client || session == null) return;
        var token = session.Token;
        button.Enabled = false;
        string status;
        try { status = $"Ответ HTTPS · {await client.Probe(token)} мс"; }
        catch (Exception e) { status = Friendly(e); }
        finally { if (!button.IsDisposed) button.Enabled = true; }
        if (token.IsCancellationRequested) return;
        diagnostics.Text = $"{status} · {Recipients().Length} в сети\n{lastTransfer}" +
            (lastFailure.Length > 0 ? $"\nПоследняя ошибка · {lastFailure}" : "");
        pages[SettingsTab].Fit();
    }

    private async Task RenameDevice(Device device)
    {
        if (connection is not { } client || session == null) return;
        var ct = session.Token;
        using var dialog = new Form { Text = "Имя компьютера", ClientSize = new Size(340,112),
            StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog,
            AutoScaleDimensions = new SizeF(96,96), AutoScaleMode = AutoScaleMode.Dpi,
            BackColor = Theme.Back, MinimizeBox = false, MaximizeBox = false };
        var input = Ui.Input(device.Name,"Имя компьютера");
        input.MaxLength = 60;
        input.SetBounds(12,12,316,32);
        var ok = Ui.Action("Сохранить",Look.Primary);
        ok.DialogResult = DialogResult.OK;
        ok.Location = new Point(12,58);
        dialog.Controls.AddRange([input,ok]);
        dialog.AcceptButton = ok;
        if (dialog.ShowDialog(this) != DialogResult.OK || ct.IsCancellationRequested) return;
        string name = input.Text.Trim();
        if (name.Length == 0 || name == device.Name) return;
        try
        {
            await client.Rename(device.Id,name,ct);
            await RefreshRoster(client,ct);
            ShowStatus("Имя компьютера обновлено.");
        }
        catch (Exception e) { if (!ct.IsCancellationRequested) ShowStatus(Friendly(e)); }
    }

    private static string Amount(long bytes) => bytes >= 1L << 30
        ? $"{bytes / (double)(1L << 30):0.##} ГиБ" : Ui.Size((int)bytes);

    private async Task SendLarge(string path, Guid? id, IProgress<int> progress, CancellationToken ct)
    {
        if (lan is not { } transport || !transport.DirectEnabled ||
            lanPeers.FirstOrDefault(d => d.Id == id && IsTrusted(d)) is not { } peer)
            throw new InvalidOperationException("Выберите один подтверждённый компьютер для прямой передачи.");
        long length = new FileInfo(path).Length;
        SetSend($"Ожидаем выбора папки на «{peer.Name}» · {Amount(length)}",null);
        var clock = Stopwatch.StartNew();
        var sent = await Task.Run(() => transport.SendFile(path,peer.Id,progress,ct),ct);
        ct.ThrowIfCancellationRequested();
        string speed = Amount((long)(length / Math.Max(clock.Elapsed.TotalSeconds,0.001))) + "/с";
        lastTransfer = $"Прямая LAN · {Amount(length)} · {speed}";
        SetSend($"Сохранено на «{peer.Name}» · {lastTransfer}",Theme.Accent);
        journal?.Add(new(sent,DateTimeOffset.Now,"Отправка",peer.Name,"Файл",null,"Прямая LAN","Сохранено"));
        ShowStatus($"«{peer.Name}» подтвердил сохранение файла.",true);
    }

    private void ConnectFileReceiver(LanTransfer source)
    {
        void OnUi(Action action)
        {
            try { BeginInvoke(() => { if (source == lan && !IsDisposed) action(); }); }
            catch (InvalidOperationException) { }
        }
        source.SelectFolder = (peer,offer,ct) =>
        {
            var result = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
            OnUi(() =>
            {
                try
                {
                    if (!source.DirectEnabled || ct.IsCancellationRequested ||
                        lanPeers.FirstOrDefault(d => d.Id == peer && IsTrusted(d)) is not { } sender) return;
                    using var picker = new FolderBrowserDialog
                    {
                        Description = $"От «{sender.Name}» · {offer.Name} · {Amount(offer.Size)}. Выберите папку для сохранения",
                        UseDescriptionForTitle = true
                    };
                    if (picker.ShowDialog(Visible ? this : null) == DialogResult.OK && !ct.IsCancellationRequested)
                    {
                        if (Path.Exists(Path.Combine(picker.SelectedPath,offer.Name)))
                            ShowStatus("В этой папке уже есть файл с таким именем.",true);
                        else result.TrySetResult(picker.SelectedPath);
                    }
                }
                catch (Exception e) { ShowStatus(Friendly(e),true); }
                finally { result.TrySetResult(null); }
            });
            return result.Task;
        };
        source.Receiving += (_,percent) => OnUi(() => ShowStatus($"Получение по LAN · {percent}%"));
        source.Saved += (peer,path) => OnUi(() =>
        {
            var name = lanPeers.FirstOrDefault(d => d.Id == peer)?.Name ?? "ПК";
            journal?.Add(new(Guid.NewGuid(),DateTimeOffset.Now,"Получение",name,"Файл",null,"Прямая LAN","Сохранено"));
            ShowStatus("Файл сохранён · " + path,true);
        });
    }
}
