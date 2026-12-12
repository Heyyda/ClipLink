using Microsoft.Win32;

namespace ClipLink;

sealed partial class MainWindow
{
    private readonly Toggle directMode = new("Локальный обмен без сервера");
    private readonly SemaphoreSlim directGate = new(1);

    private void SetDirectMode()
    {
        if (lan == null) return;
        lan.DirectEnabled = directMode.Checked;
        if (!directMode.Checked) lan.ClearPartial();
        receipt.Visible = false;
        ClearCache();
        UpdateDevices();
        if (!directMode.Checked && connection is { } client && session != null)
            _ = RestoreBuffer(client, session.Token);
        ShowStatus(directMode.Checked
            ? "Выберите один ПК. Включите локальный режим на обоих устройствах."
            : "Общий буфер через сервер включён.");
    }

    private async Task RestoreBuffer(Connection client, CancellationToken ct)
    {
        try { await ReadLatest(client, ct); }
        catch (Exception e) { if (!ct.IsCancellationRequested) ShowStatus(Friendly(e)); }
    }

    private Task<bool> ReceiveDirect(LanTransfer source, Delivery item)
    {
        var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            BeginInvoke(async () =>
            {
                await directGate.WaitAsync();
                try
                {
                    var sender = lanPeers.FirstOrDefault(d => d.Id == item.Sender && IsTrusted(d));
                    if (sender == null || source != lan || !source.DirectEnabled || profile is not { } current) return;
                    var data = await Task.Run(() =>
                    {
                        using var local = Crypto.NewKey();
                        local.ImportPkcs8PrivateKey(current.PrivateKey, out _);
                        return Content.Unpack(Crypto.Decrypt(local,current.Session.Device,sender,item));
                    });
                    if (source != lan || !source.DirectEnabled || !lanPeers.Contains(sender) ||
                        data.Length == 0 || data[0] is not (Content.Png or Content.Text or Content.Files)) return;
                    if (cachedId == item.Id) { done.TrySetResult(true); return; }
                    cachedContent = data;
                    cachedId = item.Id;
                    deadline = DateTimeOffset.UtcNow.AddMinutes(10);
                    var kind = Content.Kind(data);
                    fragment = new(item.Id,kind,sender.Name,DateTimeOffset.Now,"Прямая LAN",data.Length-1);
                    RememberRecent(fragment,data);
                    RenderFragment();
                    journal?.Add(new(item.Id,fragment.Time,"Получение",sender.Name,kind,data.Length-1,"Прямая LAN",data[0] == Content.Files ? "Можно сохранить" : "Готово к вставке"));
                    if (notifyIncoming) tray.ShowBalloonTip(3500,"ClipLink · LAN",$"{kind} · {sender.Name} · Alt+{pasteKey}",ToolTipIcon.Info);
                    done.TrySetResult(true);
                }
                catch (Exception e) { if (!IsDisposed) ShowStatus(Friendly(e)); }
                finally { done.TrySetResult(false); directGate.Release(); }
            });
        }
        catch (InvalidOperationException) { done.TrySetResult(false); }
        return done.Task;
    }

    private sealed record Destination(Guid? Id, string Name)
    {
        public override string ToString() => Name;
    }
    private readonly ComboBox destination = new() { BackColor = Theme.Surface, ForeColor = Theme.Ink, FlatStyle = FlatStyle.Flat, DropDownStyle = ComboBoxStyle.DropDownList,
        AccessibleName = "Кому отправлять", DropDownWidth = 340 };
    private readonly Card recentCard = new() { Visible = false };
    private readonly TableLayoutPanel recentRows = Ui.Stack();
    private readonly Toggle privateText = new("Скрывать текст в окне");
    private readonly Toggle confirmText = new("Спрашивать перед отправкой текста");

    private bool ConfirmText(string recipients) => !confirmText.Checked ||
        MessageBox.Show($"Отправить выделенный текст?\n\nКому · {recipients}", "ClipLink",
            MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes;

    private void SaveSwitch(string key, Toggle option)
    {
        try
        {
            using var settings = Registry.CurrentUser.CreateSubKey(SettingsKey);
            settings.SetValue(key, option.Checked ? 1 : 0);
        }
        catch (Exception e) { ShowStatus(Friendly(e)); }
    }

    private readonly Toggle history = new("История в памяти");
    private readonly List<(Fragment Info, byte[] Data, DateTimeOffset Until)> recent = [];
    private readonly Label response = Ui.Text("", 9, FontStyle.Regular, Theme.Muted, true);

    private void RefreshTargets()
    {
        var previous = (destination.SelectedItem as Destination)?.Id;
        var list = new List<Destination> { new(null, directMode.Checked ? "Выберите один компьютер" : "Всем подтверждённым в сети") };
        list.AddRange((directMode.Checked ? lanPeers : roster).Where(d => d.Id != profile?.Session.Device && d.Approved && IsTrusted(d))
            .Select(d => new Destination(d.Id, d.Name + (directMode.Checked ? " · LAN" : d.Online ? "" : " · не в сети"))));
        // Never silently switch an explicit private recipient to a broadcast.
        if (previous != null && profile != null && list.All(d => d.Id != previous))
            list.Add(new(previous, "Адресат недоступен · выберите другого"));
        destination.BeginUpdate();
        destination.Items.Clear();
        destination.Items.AddRange(list.ToArray());
        destination.SelectedIndex = Math.Max(0, list.FindIndex(d => d.Id == previous));
        destination.EndUpdate();
        response.Text = connected && connection?.ResponseMs is long ms
            ? $"Последний ответ сервера · {ms} мс" : "Нет замера ответа сервера";
    }

    private void AddPreferences(Page page)
    {
        directMode.CheckedChanged += (_, _) => SetDirectMode();
        using (var settings = ReadSettings(SettingsKey))
        {
            privateText.Checked = settings?.GetValue("HideText") is 1;
            confirmText.Checked = settings?.GetValue("ConfirmText") is 1;
        }
        privateText.CheckedChanged += (_,_) =>
        {
            SaveSwitch("HideText",privateText);
            if (channel != null) channel.HideText = privateText.Checked;
            RenderFragment();
            RenderRecent();
        };
        confirmText.CheckedChanged += (_,_) => SaveSwitch("ConfirmText",confirmText);
        var dark = new Toggle("Тёмная тема") { Checked = Theme.Dark };
        var copy = Ui.Action("Копировать логин", Look.Secondary);
        copy.Click += (_, _) =>
        {
            try { if (profile != null) { WindowsClipboard.SetPrivateText(profile.Login); ShowStatus("Логин скопирован."); } }
            catch (Exception e) { ShowStatus(Friendly(e)); }
        };
        var change = Ui.Action("Сменить пароль", Look.Secondary);
        change.Click += async (_, _) => await ChangePassword(change);
        var check = Ui.Action("Проверить соединение",Look.Secondary);
        check.Click += async (_,_) => await Diagnose(check);
        page.Add(new Card()).AddItems(response,check,diagnostics,
            Ui.Row(0, Ui.Text("Скрывать текст в окне", wrap:true), privateText),
            Ui.Row(0, Ui.Text("Спрашивать перед отправкой текста", wrap:true), confirmText),
            Ui.Row(0, Ui.Text("История в памяти · 5 фрагментов", wrap:true), history),
            Ui.Row(0, Ui.Text("Тёмная тема после перезапуска", wrap:true), dark),
            Ui.Split(copy,change));
        history.CheckedChanged += (_, _) =>
        {
            if (!history.Checked) ClearRecent();
            else if (fragment != null && cachedContent != null) RememberRecent(fragment,cachedContent);
        };
        dark.CheckedChanged += (_, _) =>
        {
            try
            {
                using var settings = Registry.CurrentUser.CreateSubKey(SettingsKey);
                settings.SetValue("Dark", dark.Checked ? 1 : 0);
                ShowStatus("Тема изменится после выхода из программы и повторного запуска.");
            }
            catch (Exception e) { ShowStatus(Friendly(e)); }
        };
    }

    private async Task ChangePassword(Button button)
    {
        if (profile is not { } current || connection is not { } client || session == null || working) return;
        var token = session.Token;
        using var dialog = new Form { Text = "Смена пароля ClipLink", Font = Font, ClientSize = new Size(390,260),
            BackColor = Theme.Back, ForeColor = Theme.Ink, StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false };
        var first = Ui.Input("", "Новый пароль");
        var second = Ui.Input("", "Повторите пароль");
        first.UseSystemPasswordChar = second.UseSystemPasswordChar = true;
        first.MaxLength = second.MaxLength = 256;
        var submit = Ui.Action("Изменить",Look.Primary);
        submit.Enabled = false;
        submit.DialogResult = DialogResult.OK;
        var cancel = Ui.Action("Отмена",Look.Secondary);
        cancel.DialogResult = DialogResult.Cancel;
        first.TextChanged += ValidateInput;
        second.TextChanged += ValidateInput;
        void ValidateInput(object? sender, EventArgs args) =>
            submit.Enabled = first.Text.Length >= 12 && first.Text == second.Text;
        var page = new Page { Dock = DockStyle.Fill };
        dialog.Controls.Add(page);
        page.Add(Ui.Text("Новый пароль · от 12 символов"));
        page.Add(first);
        page.Add(Ui.Text("Повторите пароль"));
        page.Add(second);
        page.Add(Ui.Text("Подключённые устройства останутся в аккаунте.", wrap:true));
        page.Add(Ui.Split(submit,cancel));
        dialog.AcceptButton = submit;
        dialog.CancelButton = cancel;
        dialog.Shown += (_,_) => page.Fit();
        if (dialog.ShowDialog(this) != DialogResult.OK || token.IsCancellationRequested) return;
        button.Enabled = false;
        try
        {
            await client.ChangePassword(current,first.Text,token);
            if (!token.IsCancellationRequested) ShowStatus("Пароль изменён. Для нового входа используйте новый пароль.");
        }
        catch (HttpRequestException e) when ((int?)e.StatusCode is 404 or 405)
        { ShowStatus("Обновите сервер для смены пароля."); }
        catch (Exception e) { if (!token.IsCancellationRequested) ShowStatus(Friendly(e)); }
        finally { if (!button.IsDisposed) button.Enabled = true; }
    }

    private void RememberRecent(Fragment info, byte[] bytes)
    {
        if (!history.Checked) return;
        recent.RemoveAll(x => x.Info.Id == info.Id || x.Until <= DateTimeOffset.UtcNow);
        recent.Insert(0, (info,bytes,deadline));
        if (recent.Count > 5) recent.RemoveAt(5);
        RenderRecent();
    }

    private void PruneRecent()
    {
        if (recent.RemoveAll(x => x.Until <= DateTimeOffset.UtcNow) > 0) RenderRecent();
    }

    private void ClearRecent()
    {
        recent.Clear();
        RenderRecent();
    }

    private void RenderRecent()
    {
        Ui.Clear(recentRows);
        foreach (var entry in recent)
        {
            var sender = entry.Info.Sender;
            if (sender.Length > 15) sender = sender[..14] + "…";
            var b = Ui.Action($"{entry.Info.Time:HH:mm:ss} · {entry.Info.Kind} · {sender} · {Ui.Size(entry.Info.Bytes)}", Look.Secondary);
            b.AccessibleDescription = entry.Data[0] == Content.Files
                ? $"Сохранить файлы от {entry.Info.Sender}" : $"Скопировать фрагмент от {entry.Info.Sender}";
            b.Click += async (_, _) =>
            {
                if (entry.Until <= DateTimeOffset.UtcNow) { PruneRecent(); return; }
                if (entry.Data[0] == Content.Files) { await SaveFiles(entry.Data, this); return; }
                try { WindowsClipboard.Put(entry.Data); ShowStatus("Скопировано из истории. Вставьте Ctrl+V."); }
                catch (Exception e) { ShowStatus(Friendly(e)); }
            };
            var remove = Ui.Action("Убрать",Look.Secondary);
            remove.Click += (_,_) => { recent.Remove(entry); RenderRecent(); };
            var preview = entry.Data[0] == Content.Files ? FileBundle.Preview(entry.Data).Split('\n').First()
                : entry.Data[0] == Content.Png ? "Изображение · нажмите, чтобы скопировать"
                : privateText.Checked ? "Текст скрыт" : System.Text.Encoding.UTF8.GetString(entry.Data,1,
                    Math.Min(120,entry.Data.Length-1)).ReplaceLineEndings(" ");
            Ui.Append(recentRows, Ui.Scaled(Ui.Stack(Ui.Row(0,b,remove), Ui.Text(preview,8.5f,FontStyle.Regular,Theme.Muted,true)),this));
        }
        recentCard.Visible = recent.Count > 0;
        pages[ClipTab].Fit();
    }
}
