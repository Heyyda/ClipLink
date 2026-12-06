using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace ClipLink;

static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        using var instance = new Mutex(true, @"Local\ClipLink-" + Environment.UserName, out var first);
        using var activate = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\ClipLink-Show-" + Environment.UserName);
        if (!first)
        {
            if (!args.Contains("--tray")) activate.Set();
            return;
        }
        ApplicationConfiguration.Initialize();
        using var window = new MainWindow();
        var context = new ApplicationContext(window);
        if (args.Contains("--tray") && window.SignedIn) context.MainForm!.Load += (_, _) => window.HideOnStart();
        window.Show();
        var activation = ThreadPool.RegisterWaitForSingleObject(activate, (_, _) =>
        {
            try { window.BeginInvoke(window.OpenWindow); }
            catch (InvalidOperationException) { }
        }, null, Timeout.Infinite, false);
        try { Application.Run(context); }
        finally { activation.Unregister(null); }
    }
}

sealed class MainWindow : Form
{
    private readonly TextBox address = new() { Text = Profiles.DefaultAddress, Width = 345, AccessibleName = "Адрес сервера" };
    private readonly TextBox login = new() { Width = 345, AccessibleName = "Логин" };
    private readonly TextBox password = new() { Width = 345, UseSystemPasswordChar = true, AccessibleName = "Пароль" };
    private readonly TextBox deviceName = new() { Text = Environment.MachineName, Width = 345, AccessibleName = "Имя устройства" };
    private readonly Label status = new() { AutoSize = true, MaximumSize = new Size(345, 0) };
    private readonly Label onlineSummary = new() { AutoSize = true, MaximumSize = new Size(345, 0), ForeColor = Color.Teal };
    private readonly ListBox devices = new() { Width = 345, Height = 115, AccessibleName = "Устройства" };
    private readonly CheckBox startup = new() { AutoSize = true, Text = "Запускать при входе в Windows" };
    private readonly FlowLayoutPanel signIn = Panel();
    private readonly FlowLayoutPanel account = Panel();
    private readonly System.Windows.Forms.Panel viewport = new() { Dock = DockStyle.Fill, AutoScroll = true };
    private readonly TableLayoutPanel layout = new() { ColumnCount = 1, AutoSize = true, Dock = DockStyle.Top };
    private readonly NotifyIcon tray = new() { Icon = SystemIcons.Application, Text = "ClipLink", Visible = true };
    private readonly Hotkeys hotkeys = new();
    private readonly SemaphoreSlim latestGate = new(1);
    private Profile? profile;
    private Connection? connection;
    private LanTransfer? lan;
    private Device[] lanPeers = [];
    private ECDiffieHellman? key;
    private CancellationTokenSource? session;
    private Device[] roster = [];
    private Guid? cachedId;
    private Guid? ownLatest;
    private Guid? notified;
    // Last server signal. While the event socket is live, it tells exactly what changed.
    private Signal? lastSignal;
    private bool live;
    private CancellationTokenSource? watchCycle;
    private Keys captureKey = Keys.X;
    private Keys pasteKey = Keys.V;
    private readonly Label received = new() { Text = "Пока пусто", AutoSize = true, MaximumSize = new Size(345, 0) };
    private byte[]? cachedContent;
    private DateTimeOffset deadline;
    private readonly Button channelButton;
    private ChannelWindow? channel;
    private TransferJournal? journal;
    private readonly FlowLayoutPanel settingsPanel = Panel();
    private bool working;
    private bool connected;
    private bool exiting;
    private bool signingIn;
    private bool changingStartup;
    private bool resourcesDisposed;
    private readonly CancellationTokenSource lifetime = new();
    private readonly System.Windows.Forms.Timer updateTimer = new() { Interval = 6 * 60 * 60 * 1000 };
    private readonly LinkLabel updateLink = new() { AutoSize = true, Text = "Проверить обновления" };
    private bool checkingUpdate;
    private ReleaseInfo? available;
    private readonly Button pair;
    private readonly Button revoke;
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public bool SignedIn => profile is not null;

    public MainWindow()
    {
        SuspendLayout();
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "ClipLink";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Application;
        tray.Icon = Icon;
        Font = new Font("Segoe UI", 9);
        ClientSize = new Size(440, 470);
        MinimumSize = new Size(392, 440);
        BackColor = Color.FromArgb(240, 245, 245);
        ForeColor = Color.FromArgb(28, 52, 56);
        StartPosition = FormStartPosition.CenterScreen;
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        layout.Padding = new Padding(14);
        viewport.Controls.Add(layout);
        Controls.Add(viewport);
        var header = Panel();
        header.Margin = new Padding(0, 0, 0, 3);
        header.Padding = new Padding(12, 6, 12, 7);
        header.BackColor = Color.FromArgb(21, 66, 71);
        header.ForeColor = Color.White;
        header.Controls.Add(new Label { Text = "ClipLink", AutoSize = true, Font = new Font(Font.FontFamily, 16, FontStyle.Bold) });

        layout.Controls.Add(header);
        status.Margin = new Padding(5, 8, 0, 8);
        status.Visible = false;
        layout.Controls.Add(status);
        layout.Controls.Add(signIn);
        layout.Controls.Add(account);
        layout.Controls.Add(updateLink);
        updateLink.LinkClicked += async (_, _) => await CheckUpdate(true);
        updateTimer.Tick += async (_, _) => await CheckUpdate(false);

        foreach (var card in new[] { signIn, account })
        {
            card.BackColor = Color.White;
            card.Margin = new Padding(0);
            card.Padding = new Padding(12);
        }
        signIn.Controls.Add(Heading("Вход в аккаунт"));
        AddField(signIn, "Логин", login);
        AddField(signIn, "Пароль", password);
        AddField(signIn, "Имя компьютера", deviceName);
        signIn.Controls.Add(Row(Button("Войти", () => SignIn(false)), Button("Регистрация", () => SignIn(true))));
        var customServer = new LinkLabel { Text = "Свой сервер…", AutoSize = true };
        var serverField = Panel();
        AddField(serverField, "Адрес сервера ClipLink", address);
        serverField.Visible = false;
        customServer.LinkClicked += (_, _) =>
        {
            serverField.Visible = true;
            customServer.Visible = false;
            address.Focus();
        };
        signIn.Controls.Add(customServer);
        signIn.Controls.Add(serverField);

        channelButton = Button("Каналы…", () => { OpenChannel(); return Task.CompletedTask; });
        account.Controls.Add(Row(Heading("Личный буфер"), channelButton));
        devices.Height = 85;
        account.Controls.Add(received);
        received.ForeColor = Color.Teal;
        account.Controls.Add(Heading("Мои устройства"));
        account.Controls.Add(onlineSummary);
        account.Controls.Add(devices);
        pair = Button("Сверить код", Pair);
        revoke = Button("Отвязать выбранное устройство", Revoke);
        account.Controls.Add(pair);
        var settingsButton = Button("Настройки", () => {
            settingsPanel.Visible = !settingsPanel.Visible;
            SelectDevice();
            return Task.CompletedTask;
        });
        account.Controls.Add(Row(Button("Журнал передач", () => {
            journal?.Show(this);
            return Task.CompletedTask;
        }), settingsButton));
        account.Controls.Add(settingsPanel);
        settingsPanel.Visible = false;
        settingsPanel.Controls.Add(Button("Горячие клавиши…", () => { ConfigureKeys(); return Task.CompletedTask; }));
        settingsPanel.Controls.Add(revoke);
        account.Controls.Add(new Label { AutoSize = true, Text = "Alt+C — отправить · Alt+V — вставить", Name = "shortcuts" });
        settingsPanel.Controls.Add(startup);
        startup.CheckedChanged += (_, _) => ChangeStartup();
        settingsPanel.Controls.Add(Button("Выйти из аккаунта", SignOut));
        devices.SelectedIndexChanged += (_, _) => SelectDevice();
        var peerMenu = new ContextMenuStrip();
        peerMenu.Items.Add("Показать код связи", null, (_, _) =>
        {
            if (devices.SelectedItem is DeviceRow row && profile != null && key != null)
                MessageBox.Show(this, PairCode(row.Device), $"Код связи с «{row.Device.Name}»");
        });
        peerMenu.Opening += (_, e) => e.Cancel = devices.SelectedItem is not DeviceRow row ||
            row.Device.Id == profile?.Session.Device || !IsTrusted(row.Device);
        devices.ContextMenuStrip = peerMenu;

        var menu = new ContextMenuStrip();
        menu.Items.Add("Открыть ClipLink", null, (_, _) => OpenWindow());
        menu.Items.Add("Каналы…", null, (_, _) => OpenChannel());
        menu.Items.Add("Горячие клавиши…", null, (_, _) => ConfigureKeys());
        menu.Items.Add("Обновления…", null, async (_, _) => { OpenWindow(); await CheckUpdate(true); });
        menu.Items.Add("Выход", null, (_, _) => { exiting = true; Close(); });
        tray.ContextMenuStrip = menu;
        tray.DoubleClick += (_, _) => OpenWindow();
        hotkeys.Pressed += async id => await UseClipboard(id);
        FormClosing += (_, e) =>
        {
            if (exiting || e.CloseReason == CloseReason.WindowsShutDown) return;
            e.Cancel = true;
            Hide();
        };

        try { profile = Profiles.Load() is { } saved ? Profiles.Migrate(saved) : null; }
        catch (Exception error) { ShowStatus("Профиль недоступен. Войдите снова. " + error.Message); }
        ShowAccount();
        SystemEvents.PowerModeChanged += PowerChanged;
        System.Net.NetworkInformation.NetworkChange.NetworkAvailabilityChanged += NetworkAvailability;
        Shown += (_, _) =>
        {
            if (profile is not null) StartSession();
            else login.Focus();
            updateTimer.Start();
            _ = CheckUpdate(false);
        };
        void FitWidth()
        {
            int width = Math.Max(120, viewport.ClientSize.Width - layout.Padding.Horizontal);
            foreach (var card in new[] { header, signIn, account })
            {
                card.MaximumSize = new Size(width, 0);
                card.MinimumSize = new Size(width, 0);
            }
            int inner = Math.Max(100, width - account.Padding.Horizontal - devices.Margin.Horizontal - 4);
            foreach (Control input in new Control[]{devices, login, password, deviceName, address}) input.Width = inner;
            foreach (Control label in new Control[]{status,received,onlineSummary,account.Controls["shortcuts"]!})
                label.MaximumSize = new Size(inner,0);
            foreach (var card in new[]{account,signIn,settingsPanel})
                foreach (var row in card.Controls.OfType<FlowLayoutPanel>().Where(p=>p.FlowDirection==FlowDirection.LeftToRight))
                    row.MaximumSize = new Size(inner,0);
        }
        viewport.ClientSizeChanged += (_,_) => FitWidth();
        Shown += (_,_) => FitWidth();
        FitWidth();
        ResumeLayout(true);
    }

    public void HideOnStart()
    {
        ShowInTaskbar = false;
        WindowState = FormWindowState.Minimized;
        Shown += (_, _) => Hide();
    }

    internal void OpenWindow()
    {
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private static FlowLayoutPanel Panel() => new()
    {
        AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
        FlowDirection = FlowDirection.TopDown, WrapContents = false
    };

    private static FlowLayoutPanel Row(params Control[] controls)
    {
        var row = Panel();
        row.FlowDirection = FlowDirection.LeftToRight;
        row.WrapContents = true;
        row.Margin = new Padding(0,2,0,2);
        row.Controls.AddRange(controls);
        return row;
    }

    private static void AddField(Control parent, string label, Control input)
    {
        parent.Controls.Add(new Label { AutoSize = true, Text = label });
        parent.Controls.Add(input);
    }

    private Label Heading(string title) => new() { Text = title, AutoSize = true,
        Margin = new Padding(2, 7, 2, 5), Font = new Font(Font.FontFamily, 11, FontStyle.Bold) };

    private static Button Button(string label, Func<Task> action)
    {
        var button = new Button { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Margin = new Padding(2), Text = label };
        button.FlatStyle = FlatStyle.Flat;
        button.FlatAppearance.BorderSize = 0;
        button.BackColor = Color.FromArgb(224, 239, 236);
        button.ForeColor = Color.FromArgb(16, 77, 73);
        button.Padding = new Padding(4, 0, 4, 0);
        if (label is "Войти" or "Сверить код" or "Сохранить")
        {
            button.BackColor = Color.FromArgb(22, 103, 95);
            button.ForeColor = Color.White;
        }
        button.Click += async (_, _) => await action();
        return button;
    }

    private async Task SignIn(bool register)
    {
        if (signingIn) return;
        signingIn = true;
        signIn.Enabled = false;
        try
        {
            using var deviceKey = Crypto.NewKey();
            using var signInConnection = new Connection(address.Text);
            var connectionAddress = address.Text.Trim();
            var user = login.Text.Trim();
            var result = await signInConnection.Login(new(user, password.Text, deviceName.Text, Crypto.PublicKey(deviceKey)), register);
            var next = new Profile(connectionAddress, user, result, deviceKey.ExportPkcs8PrivateKey(), new());
            try { Profiles.Save(next); }
            catch
            {
                using var temporary = new Connection(next.Address, next.Session.Token);
                await temporary.Revoke(next.Session.Device, CancellationToken.None);
                throw;
            }
            profile = next;
            password.Clear();
            ShowAccount();
            StartSession();
        }
        catch (Exception error) { ShowStatus(Friendly(error)); }
        finally { signingIn = false; signIn.Enabled = true; }
    }

    private void ShowAccount()
    {
        signIn.Visible = profile is null;
        account.Visible = profile is not null;
        changingStartup = true;
        using var run = Registry.CurrentUser.OpenSubKey(RunKey);
        startup.Checked = run?.GetValue("ClipLink") is string;
        changingStartup = false;
        SelectDevice();
    }

    private void StartSession()
    {
        if (profile is not { } current) return;
        try
        {
            key = Crypto.NewKey();
            key.ImportPkcs8PrivateKey(current.PrivateKey, out _);
            connection = new Connection(current.Address, current.Session.Token);
            session = new();
            journal = new TransferJournal(current.Session.Device);
            lan = new LanTransfer(current.Session.Device);
            BindKeys();
            _ = Watch(connection, session.Token);
        }
        catch (Exception error)
        {
            StopSession();
            ShowStatus("Войдите снова. " + Friendly(error));
        }
    }

    // After sleep or a network change the old socket may be silently dead: reconnect at once.
    private void PowerChanged(object? sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Resume) Wake();
    }

    private void NetworkAvailability(object? sender, System.Net.NetworkInformation.NetworkAvailabilityEventArgs e)
    {
        if (e.IsAvailable) Wake();
    }

    private void Wake()
    {
        try
        {
            BeginInvoke(() =>
            {
                try { watchCycle?.Cancel(); }
                catch (ObjectDisposedException) { }
            });
        }
        catch (InvalidOperationException) { }
    }

    private async Task Watch(Connection client, CancellationToken ct)
    {
        int failures = 0;
        while (!ct.IsCancellationRequested)
        {
            using var cycle = watchCycle = CancellationTokenSource.CreateLinkedTokenSource(ct);
            long started = Environment.TickCount64;
            try
            {
                ShowStatus("Подключение…");
                lastSignal = null;
                await client.Watch(signal => OnSignal(client, signal, cycle.Token), cycle.Token);
            }
            catch (Exception error)
            {
                if (ct.IsCancellationRequested) return;
                live = false;
                lastSignal = null;
                client.SetWarm(false);
                connected = false;
                roster = roster.Select(d => d with { Online = false }).ToArray();
                UpdateDevices();
                onlineSummary.Text = "Ожидаем подключения";
                lanPeers = [];
                lan?.SetPeers(new());
                if (error is HttpRequestException { StatusCode: HttpStatusCode.Unauthorized })
                {
                    ForgetSession();
                    ShowStatus("Устройство отвязано. Войдите снова.");
                    return;
                }
                bool woken = cycle.IsCancellationRequested;
                // A connection that lived a while was healthy; start counting failures again.
                if (woken || Environment.TickCount64 - started > 60_000) failures = 0;
                if (woken) continue;
                failures++;
                ShowStatus("Связь с сервером потеряна. Переподключение…");
                // 1, 2, 4 ... 60 seconds with jitter, so a restarted server is not flooded.
                double seconds = Math.Min(60, Math.Pow(2, failures - 1));
                if (error is HttpRequestException { StatusCode: HttpStatusCode.TooManyRequests }) seconds = Math.Max(seconds, 30);
                var delay = TimeSpan.FromSeconds(seconds * (0.8 + Random.Shared.NextDouble() * 0.4));
                using var pause = watchCycle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                try { await Task.Delay(delay, pause.Token); }
                catch (OperationCanceledException) { if (ct.IsCancellationRequested) return; failures = 0; }
            }
        }
    }

    private async Task OnSignal(Connection client, Signal? signal, CancellationToken ct)
    {
        if (signal is not { } current)
        {
            // An older server: refresh everything as before.
            await Refresh(client, ct);
            return;
        }
        var previous = lastSignal;
        lastSignal = current;
        if (previous?.Roster != current.Roster) await RefreshRoster(client, ct);
        live = true;
        if (current.Pending && cachedId != null) ClearCache();
        await SyncLatest(client, current.Latest, ct);
        if (previous is { } before && before.Channel != current.Channel) channel?.Poke();
    }

    private async Task Refresh(Connection client, CancellationToken ct)
    {
        var snapshot = await client.State(ct);
        ct.ThrowIfCancellationRequested();
        ApplyRoster(client, snapshot.Devices);
        await SyncLatest(client, snapshot.Latest, ct);
    }

    private async Task RefreshRoster(Connection client, CancellationToken ct)
    {
        var snapshot = await client.State(ct);
        ct.ThrowIfCancellationRequested();
        ApplyRoster(client, snapshot.Devices);
    }

    private void ApplyRoster(Connection client, Device[] devices)
    {
        roster = devices;
        if (lan != null && profile is { } current && key != null)
        {
            var approved = roster.Where(d => d.Id != current.Session.Device && d.Approved && IsTrusted(d)).ToArray();
            if (!approved.SequenceEqual(lanPeers))
            {
                lan.SetPeers(approved.ToDictionary(d => d.Id, d => Crypto.LanKey(key,d,current.Session.Device)));
                lanPeers = approved;
            }
        }
        UpdateDevices();
        // Full speed only while someone can receive: then a warm HTTP/2 connection waits for Alt+C.
        client.SetWarm(Recipients().Length > 0);
        if (!connected) ShowStatus("Подключено · " + profile!.Login);
        connected = true;
    }

    private Device[] Recipients() => profile is { } current
        ? roster.Where(d => d.Id != current.Session.Device && d.Online && d.Approved && IsTrusted(d)).ToArray()
        : [];

    private async Task SyncLatest(Connection client, Guid? latest, CancellationToken ct)
    {
        if (latest == ownLatest || latest is null)
        {
            if (cachedId != latest) ClearCache();
        }
        else if (latest != cachedId)
        {
            try { await ReadLatest(client, ct); }
            catch (Exception error) when (!ct.IsCancellationRequested &&
                (error is IOException or CryptographicException or UnauthorizedAccessException or InvalidDataException))
            {
                received.Text = "Не удалось получить фрагмент. " + Friendly(error);
            }
        }
    }

    // While signals are live, a fragment already downloaded is current: paste without a round trip.
    private byte[]? FreshCache() =>
        live && lastSignal is { Pending: false } signal && signal.Latest is { } id && id == cachedId &&
        cachedContent != null && deadline > DateTimeOffset.UtcNow ? cachedContent : null;

    private async Task<byte[]?> ReadLatest(Connection client, CancellationToken ct, bool forPaste = false)
    {
        await latestGate.WaitAsync(ct);
        try
        {
            if (deadline <= DateTimeOffset.UtcNow) ClearCache();
            var (unchanged, item, pending) = await client.Latest(cachedId, ct);
            ct.ThrowIfCancellationRequested();
            if (unchanged) return deadline > DateTimeOffset.UtcNow ? cachedContent : null;
            ClearCache();
            if (pending && forPaste)
                throw new InvalidOperationException("Новый фрагмент загружается. Нажмите вставку ещё раз.");
            if (item is null || profile is not { } current || key is null) return null;
            var sender = roster.FirstOrDefault(d => d.Id == item.Sender && IsTrusted(d));
            if (sender is null) return null;

            bool direct = LanTransfer.IsMarker(item.Data);
            try
            {
                if (direct)
                    item = item with { Data = lan?.Resolve(item.Data) ?? throw new IOException("Повторите отправку фрагмента.") };
                cachedContent = Content.Unpack(Crypto.Decrypt(key, current.Session.Device, sender, item));
            }
            catch (Exception e) when (e is CryptographicException or IOException or UnauthorizedAccessException or InvalidDataException)
            {
                journal?.Add(new(item.Id, DateTimeOffset.Now, "Получение", sender.Name, "—", null,
                    direct ? "Локальная сеть" : "VPS", "Ошибка получения"));
                throw;
            }
            cachedId = item.Id;
            deadline = DateTimeOffset.UtcNow.AddSeconds(Math.Clamp(item.SecondsLeft, 0, 600));
            if (sender.Id != current.Session.Device && cachedContent.Length > 0 && deadline > DateTimeOffset.UtcNow)
            {
                var kind = cachedContent[0] == 2 ? "Изображение" : "Текст";
                var route = direct ? "Локальная сеть" : "VPS";
                var now = DateTimeOffset.Now;
                received.Text = $"{kind} с «{sender.Name}»\n{now:HH:mm} · {route} · Готово к вставке: Alt+{pasteKey}";
                journal?.Add(new(item.Id, now, "Получение", sender.Name, kind, cachedContent.Length - 1, route, "Готово к вставке"));
                if (notified != item.Id && !forPaste)
                    tray.ShowBalloonTip(3500, "ClipLink · Можно вставлять", received.Text, ToolTipIcon.Info);
                notified = item.Id;
            }
            return cachedContent;
        }
        finally { latestGate.Release(); }
    }

    private void ClearCache()
    {
        cachedContent = null;
        received.Text = "Пока пусто";
        cachedId = null;
        deadline = default;
    }

    private bool IsTrusted(Device device) => profile is { } current &&
        (device.Id == current.Session.Device
            ? key is not null && Crypto.PublicKey(key) == device.PublicKey
            : current.Trusted.GetValueOrDefault(device.Id) == device.PublicKey);

    private void UpdateDevices()
    {
        var count = roster.Count(d => d.Id != profile?.Session.Device && d.Online && d.Approved && IsTrusted(d));
        onlineSummary.Text = count == 0 ? "Нет подтверждённых получателей в сети" : $"Получателей в сети: {count} · Отправка всем";
        var selected = (devices.SelectedItem as DeviceRow)?.Device.Id;
        var rows = roster.Select(d => new DeviceRow(d, Describe(d))).ToArray();
        if (devices.Items.Cast<DeviceRow>().SequenceEqual(rows)) return;
        devices.BeginUpdate();
        devices.Items.Clear();
        devices.Items.AddRange(rows);
        devices.SelectedIndex = Array.FindIndex(rows, r => r.Device.Id == selected);
        devices.EndUpdate();
        SelectDevice();
    }

    private string Describe(Device device)
    {
        var who = device.Id == profile?.Session.Device ? " (этот ПК)" : "";
        var trust = IsTrusted(device) && device.Approved ? "" : " · ждёт подтверждения";
        return $"{device.Name}{who} · {(device.Online ? "в сети" : "не в сети")}{trust}";
    }

    private sealed record DeviceRow(Device Device, string Name)
    {
        public override string ToString() => Name;
    }

    private void SelectDevice()
    {
        var peer = (devices.SelectedItem as DeviceRow)?.Device;
        var self = roster.FirstOrDefault(d => d.Id == profile?.Session.Device);
        bool other = peer != null && self != null && peer.Id != self.Id;
        pair.Visible = other && (peer!.Approved || self!.Approved) &&
            (!IsTrusted(peer) || (!peer.Approved && self!.Approved));
        revoke.Visible = other && self!.Approved;
    }

    private string PairCode(Device peer)
    {
        var code = Crypto.PairCode(key!, peer.PublicKey, profile!.Session.Device, peer.Id);
        return string.Join(" ", Enumerable.Range(0, 6).Select(i => code.Substring(i * 4, 4)));
    }

    private async Task Pair()
    {
        if (devices.SelectedItem is not DeviceRow row || profile is not { } current ||
            connection is not { } client || key is null || session is null) return;
        var token = session.Token;
        try
        {
            var peer = row.Device;
            var grouped = PairCode(peer);
            if (MessageBox.Show(this,
                $"На компьютере «{peer.Name}» выберите этот ПК и нажмите «Сверить код».\n\n{grouped}\n\nКоды полностью совпадают?",
                "Подтверждение устройства", MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;

            token.ThrowIfCancellationRequested();
            var trusted = new Dictionary<Guid, string>(profile!.Trusted) { [peer.Id] = peer.PublicKey };
            var next = profile with { Trusted = trusted };
            Profiles.Save(next);
            profile = next;
            if (roster.Any(d => d.Id == current.Session.Device && d.Approved) && !peer.Approved)
                await client.Approve(peer.Id, token);
            await Refresh(client, token);
        }
        catch (Exception error)
        {
            if (!token.IsCancellationRequested) ShowStatus(Friendly(error), true);
        }
    }

    private async Task Revoke()
    {
        if (devices.SelectedItem is not DeviceRow row || connection is not { } client || session is null) return;
        var ct = session.Token;
        if (MessageBox.Show(this, $"Отвязать «{row.Device.Name}»?", "Устройства", MessageBoxButtons.YesNo,
            MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        try
        {
            await client.Revoke(row.Device.Id, ct);
            ct.ThrowIfCancellationRequested();
            profile!.Trusted.Remove(row.Device.Id);
            Profiles.Save(profile);
            await Refresh(client, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception error) { ShowStatus(Friendly(error)); }
    }

    private async Task SignOut()
    {
        try
        {
            if (connection is { } client && profile is { } current && session is { } active)
                await client.Revoke(current.Session.Device, active.Token);
            ForgetSession();
            ShowStatus("Вы вышли из аккаунта.");
        }
        catch (HttpRequestException error) when (error.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.NotFound)
        {
            ForgetSession();
            ShowStatus("Вы вышли из аккаунта.");
        }
        catch (Exception error) { ShowStatus(Friendly(error)); }
    }

    private void ForgetSession()
    {
        StopSession();
        profile = null;
        Profiles.Forget();
        ShowAccount();
    }

    private void OpenChannel()
    {
        if (connection is null || profile is null) { OpenWindow(); ShowStatus("Войдите в аккаунт для доступа к каналам."); return; }
        channel ??= new ChannelWindow(connection, profile.Session.Device,
            message => {
                channelButton.Text = "Каналы · новое";
                tray.ShowBalloonTip(3500, "ClipLink · Канал", message, ToolTipIcon.Info);
            }, () => working, profile.ChannelInvites ?? [], code => {
                if (profile == null) return;
                var updated = profile with { ChannelInvites = new[]{code}.Concat(profile.ChannelInvites ?? []).Distinct().Take(32).ToArray() };
                Profiles.Save(updated);
                profile = updated;
            });
        channelButton.Text = "Каналы…";
        channel.Show();
        if(channel.WindowState == FormWindowState.Minimized) channel.WindowState = FormWindowState.Normal;
        channel.Activate();
    }

    private void StopSession()
    {
        channel?.Dispose();
        channel = null;
        channelButton.Text = "Каналы…";
        session?.Cancel();
        session?.Dispose();
        session = null;
        connection?.Dispose();
        connection = null;
        lan?.Dispose();
        lan = null;
        lanPeers = [];
        key?.Dispose();
        key = null;
        hotkeys.Clear();
        connected = false;
        roster = [];
        journal = null;
        settingsPanel.Visible = false;
        ownLatest = null;
        notified = null;
        lastSignal = null;
        live = false;
        UpdateDevices();
        ClearCache();
    }

    private async Task UseClipboard(int id)
    {
        if (working) { ShowStatus("Предыдущая операция ещё выполняется.", true); return; }
        if (profile is not { } current || connection is not { } client || key is null || session is null)
        {
            ShowStatus("Войдите в ClipLink для общего буфера.", true);
            return;
        }

        var ct = session.Token;
        var target = WindowsClipboard.GetForegroundWindow();
        working = true;
        try
        {
            if (id == 4)
            {
                if (channel is null) throw new InvalidOperationException("Откройте «Каналы» и выберите адресата.");
                await channel.SendSelection(target);
            }
            else if (id is 1 or 3)
            {
                byte[]? screenshot = null;
                if (id == 3)
                {
                    using var capture = ScreenSelection.SelectArea(captureKey, ct);
                    if (capture is null) return;
                    ct.ThrowIfCancellationRequested();
                    screenshot = await WindowsClipboard.CaptureImage(capture);
                }
                var content = screenshot ?? await WindowsClipboard.Copy(target, ct);
                if (!live)
                {
                    // Without live signals the roster may be stale: ask the server first.
                    var snapshot = await client.State(ct);
                    ct.ThrowIfCancellationRequested();
                    roster = snapshot.Devices;
                    UpdateDevices();
                }
                var peers = Connection.OnlineAudience(roster, current.Session.Device, IsTrusted);
                var recipients = peers.Where(d => d.Id != current.Session.Device).ToArray();
                if (recipients.Length == 0 || !peers.Any(d => d.Id == current.Session.Device))
                {
                    journal?.Add(new(Guid.NewGuid(), DateTimeOffset.Now, "Отправка", "—",
                        content[0] == 2 ? "Изображение" : "Текст", content.Length - 1, "—", "Нет получателей"));
                    throw new InvalidOperationException("Нет подтверждённых устройств в сети. Откройте ClipLink на другом компьютере и проверьте связь.");
                }
                // Compressed text only for devices that understand it.
                var packed = Content.Pack(content, recipients.All(d => d.Protocol >= Wire.Protocol));
                var item = Crypto.Encrypt(key!, current.Session.Device, packed, peers);
                ShowStatus("Отправка фрагмента…");
                ownLatest = item.Id;
                var names = string.Join(", ", recipients.Select(d => d.Name));
                var kind = content[0] == 2 ? "Изображение" : "Текст";
                Task<Envelope>? prepared = null;
                try
                {
                    if (lan != null && lan.Eligible(item, current.Session.Device))
                    {
                        // Announce and try the local network at the same time, then upload only a link.
                        var begin = client.Begin(item.Id, ct);
                        prepared = lan.Prepare(item, current.Session.Device, ct);
                        await Task.WhenAll(begin, prepared);
                        await client.Publish(await prepared, true, ct);
                    }
                    else await client.Publish(item, false, ct);
                }
                catch (Exception) when (!ct.IsCancellationRequested)
                {
                    journal?.Add(new(item.Id, DateTimeOffset.Now, "Отправка", names, kind, content.Length - 1, "—", "Ошибка отправки"));
                    throw;
                }
                ct.ThrowIfCancellationRequested();
                var route = prepared != null && LanTransfer.IsMarker((await prepared).Data) ? "Локальная сеть" : "VPS";
                journal?.Add(new(item.Id, DateTimeOffset.Now, "Отправка", names, kind, content.Length - 1, route, "Отправлено"));
                ShowStatus($"Отправлено · {route} → {names}");
            }
            else
            {
                ShowStatus("Получение фрагмента…");
                var content = FreshCache() ?? await ReadLatest(client, ct, forPaste: true);
                if (content is null) throw new InvalidOperationException("Нет доступного фрагмента. Повторите отправку с другого ПК.");
                var pasted = await WindowsClipboard.Paste(target, content, ct);
                ShowStatus(pasted ? "Команда вставки передана." : "Фрагмент в буфере Windows. Нажмите Ctrl+V.", !pasted);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception error) { ShowStatus(Friendly(error), true); }
        finally { working = false; }
    }

    private void ShowStatus(string message, bool notify = false)
    {
        status.Text = message;
        status.Visible = true;
        if (notify) tray.ShowBalloonTip(2500, "ClipLink", message, ToolTipIcon.Info);
    }

    private static string Friendly(Exception error) => error switch
    {
        HttpRequestException { StatusCode: HttpStatusCode.TooManyRequests } => "Слишком много запросов. Повторите через минуту.",
        HttpRequestException or WebSocketException or OperationCanceledException => "Не удалось связаться с сервером. Проверьте адрес и подключение.",
        CryptographicException => "Не удалось проверить фрагмент. Сверьте код устройства.",
        _ => error.Message
    };

    private async Task CheckUpdate(bool manual)
    {
        if (checkingUpdate || resourcesDisposed) return;
        checkingUpdate = true;
        var ct = lifetime.Token;
        try
        {
            var previous = available?.Version;
            if (manual) updateLink.Text = "Проверяем GitHub…";
            available = await Updates.Check(ct);
            ct.ThrowIfCancellationRequested();
            if (available == null)
            {
                updateLink.Text = manual ? $"Установлена последняя версия {Updates.Installed.ToString(3)} · Проверить снова" : "Проверить обновления";
                return;
            }
            updateLink.Text = $"Обновить до {available.Version}";
            if (!manual)
            {
                if (previous != available.Version)
                    tray.ShowBalloonTip(3500, "Обновление ClipLink", $"Доступна версия {available.Version}. Откройте ClipLink для установки.", ToolTipIcon.Info);
                return;
            }
            if (MessageBox.Show(this, $"Установить ClipLink {available.Version} и перезапустить приложение?",
                "Обновление ClipLink", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            if (working) { ShowStatus("Дождитесь завершения передачи и повторите обновление."); return; }
            working = true;
            try
            {
                updateLink.Text = $"Загрузка версии {available.Version}…";
                await Updates.Install(available, ct);
                exiting = true;
                Close();
            }
            finally { working = false; }
        }
        catch (Exception error)
        {
            if (manual && !ct.IsCancellationRequested)
            {
                updateLink.Text = "Проверить обновления";
                ShowStatus($"Обновление не выполнено. {error.Message}");
            }
        }
        finally { checkingUpdate = false; }
    }

    private void ChangeStartup()
    {
        if (changingStartup) return;
        try
        {
            using var run = Registry.CurrentUser.CreateSubKey(RunKey);
            if (startup.Checked) run.SetValue("ClipLink", $"\"{Application.ExecutablePath}\" --tray");
            else run.DeleteValue("ClipLink", false);
        }
        catch (Exception error) { ShowStatus(error.Message); }
    }

    private void BindKeys()
    {
        using var settings = Registry.CurrentUser.OpenSubKey(@"Software\ClipLink");
        var copy = ReadKey(settings, "Copy", Keys.C);
        var paste = ReadKey(settings, "Paste", Keys.V);
        captureKey = ReadKey(settings, "Capture", FreeCaptureKey(copy, paste));
        pasteKey = paste;
        account.Controls["shortcuts"]!.Text = $"Alt+{copy} — отправить · Alt+{paste} — вставить\nAlt+{captureKey} — выделить область экрана";
        if (session is null) return;
        hotkeys.Clear();
        var copyBound = hotkeys.Bind(1, copy);
        var pasteBound = hotkeys.Bind(2, paste);
        var captureBound = hotkeys.Bind(3, captureKey);
        bool channelBound = hotkeys.Bind(4, Keys.C);
        if (!channelBound) ShowStatus("Alt+Shift+C занято другой программой.", true);
        if (!copyBound || !pasteBound || !captureBound)
            ShowStatus("Горячая клавиша занята. Выберите замену в меню значка.", true);
    }

    private static Keys ReadKey(RegistryKey? settings, string name, Keys fallback) =>
        settings?.GetValue(name) is int key && key is >= (int)Keys.A and <= (int)Keys.Z ? (Keys)key : fallback;

    private static Keys FreeCaptureKey(Keys copy, Keys paste) =>
        new[] { Keys.X, Keys.S, Keys.Z }.First(k => k != copy && k != paste);

    private void ConfigureKeys()
    {
        using var dialog = new Form { Text = "Горячие клавиши", ClientSize = new Size(290, 245),
            StartPosition = FormStartPosition.CenterScreen, FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false, MinimizeBox = false };
        using var settings = Registry.CurrentUser.CreateSubKey(@"Software\ClipLink");
        var currentCopy = ReadKey(settings, "Copy", Keys.C);
        var currentPaste = ReadKey(settings, "Paste", Keys.V);
        var copy = KeyPicker(currentCopy);
        var paste = KeyPicker(currentPaste);
        var capture = KeyPicker(ReadKey(settings, "Capture", FreeCaptureKey(currentCopy, currentPaste)));
        var panel = Panel();
        panel.Padding = new Padding(8);
        dialog.Controls.Add(panel);
        AddField(panel, "Копирование · Alt +", copy);
        AddField(panel, "Вставка · Alt +", paste);
        AddField(panel, "Снимок области · Alt +", capture);
        panel.Controls.Add(Button("Сохранить", () =>
        {
            if (new[] { copy.SelectedIndex, paste.SelectedIndex, capture.SelectedIndex }.Distinct().Count() != 3)
                MessageBox.Show(dialog, "Выберите разные клавиши.");
            else
            {
                settings.SetValue("Capture", (int)Keys.A + capture.SelectedIndex);
                settings.SetValue("Copy", (int)Keys.A + copy.SelectedIndex);
                settings.SetValue("Paste", (int)Keys.A + paste.SelectedIndex);
                BindKeys();
                dialog.Close();
            }
            return Task.CompletedTask;
        }));
        dialog.ShowDialog();
    }

    private static ComboBox KeyPicker(Keys selected)
    {
        var picker = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 130 };
        picker.Items.AddRange(Enumerable.Range('A', 26).Select(i => ((char)i).ToString()).ToArray());
        picker.SelectedIndex = (int)selected - (int)Keys.A;
        return picker;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !resourcesDisposed)
        {
            resourcesDisposed = true;
            updateTimer.Dispose();
            SystemEvents.PowerModeChanged -= PowerChanged;
            System.Net.NetworkInformation.NetworkChange.NetworkAvailabilityChanged -= NetworkAvailability;
            lifetime.Cancel();
            lifetime.Dispose();
            StopSession();
            hotkeys.Dispose();
            tray.Dispose();
        }
        base.Dispose(disposing);
    }
}
