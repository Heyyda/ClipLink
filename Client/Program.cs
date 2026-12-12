using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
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

sealed partial class MainWindow : Form
{
    private const int ClipTab = 0, DevicesTab = 1, ChannelsTab = 2, JournalTab = 3, SettingsTab = 4;
    private static readonly CultureInfo Russian = CultureInfo.GetCultureInfo("ru-RU");

    // Sign-in
    private readonly TextBox address = Ui.Input(Profiles.DefaultAddress, "Адрес сервера");
    private readonly TextBox login = Ui.Input("", "Логин");
    private readonly TextBox password = Ui.Input("", "Пароль");
    private readonly TextBox deviceName = Ui.Input(Environment.MachineName, "Имя этого компьютера");
    private readonly Button signInButton = Ui.Action("Войти", Look.Primary);
    private readonly Button registerButton = Ui.Action("Регистрация", Look.Secondary);
    private readonly Card signInCard = new();

    // Window chrome
    private readonly Page signInPage = new();
    private readonly Page[] pages = [new(), new(), new(), new(), new()];
    private readonly FlowLayoutPanel tabStrip = new()
    {
        Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true,
        BackColor = Theme.Strip, Padding = new Padding(8, 7, 8, 0)
    };
    private readonly List<Button> tabButtons = [];
    private readonly Badge modeDot = new(Theme.Offline) { Anchor = AnchorStyles.None, Margin = new Padding(0, 0, 7, 0) };
    private readonly Label modeText = Ui.Text("", 9f, FontStyle.Regular, Color.White);
    private readonly Label status = new()
    {
        Dock = DockStyle.Bottom, AutoSize = false, Height = 28, Padding = new Padding(12, 0, 12, 0), UseMnemonic = false,
        TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true, BackColor = Theme.Strip, ForeColor = Theme.Muted
    };
    private readonly ToolTip tips = new();
    private int tab;
    private bool channelMark;

    // «Буфер»
    private readonly Card banner = new(Theme.Calm, Theme.Calm);
    private readonly Label bannerTitle = Ui.Text("", 9.5f, FontStyle.Bold);
    private readonly Label bannerText = Ui.Text("", 8.5f, FontStyle.Regular, null, true);
    private readonly Label fragmentMeta = Ui.Text("", 9.5f, FontStyle.Regular, null, true);
    private readonly Card quote = new(Theme.Quote, Color.FromArgb(225, 233, 233)) { Margin = new Padding(0, 6, 0, 6), Padding = new Padding(8) };
    private readonly TextBox fragmentText = new()
    {
        Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.None,
        BackColor = Theme.Quote, ForeColor = Theme.Ink, Font = Ui.Font(9f, FontStyle.Regular, "Consolas"), Height = 84,
        Margin = Padding.Empty, AccessibleName = "Полученный текст"
    };
    private readonly PictureBox fragmentPicture = new()
    {
        SizeMode = PictureBoxSizeMode.Zoom, Height = 140, BackColor = Theme.Quote, Margin = new Padding(0, 6, 0, 6),
        AccessibleName = "Полученное изображение"
    };
    private readonly Button copyFragment = Ui.Action("Скопировать в буфер", Look.Primary);
    private readonly Label fragmentHint = Ui.Text("", 8.5f, FontStyle.Regular, Theme.Muted);
    private readonly Label sendStatus = Ui.Text("", 9.5f, FontStyle.Regular, null, true);
    private readonly Meter sendMeter = new();
    private readonly Label keycaps = Ui.Text("", 8.5f, FontStyle.Regular, Theme.Muted, true);
    private readonly System.Windows.Forms.Timer expiry = new() { Interval = 15_000 };
    private Fragment? fragment;
    private bool sendIdle = true;

    // «Устройства»
    private readonly Label deviceSummary = Ui.Text("", 9.5f, FontStyle.Regular, Theme.Ink, true);
    private readonly TableLayoutPanel deviceRows = Ui.Stack();
    private readonly Card pairCard = new(Theme.Warm, Theme.WarmLine);
    private readonly Label pairText = Ui.Text("", 9f, FontStyle.Regular, null, true);
    private readonly Label pairCode = Ui.Text("", 15f, FontStyle.Regular, Theme.Ink);
    private string deviceSignature = "";
    private Device? pairing;

    // «Каналы» and «Журнал»
    private readonly Label channelPlaceholder = Ui.Text("Каналы появятся после входа в аккаунт.", 9f, FontStyle.Regular, Theme.Muted, true);
    private readonly TableLayoutPanel journalRows = Ui.Stack();
    private readonly Label journalNote = Ui.Text("", 8.5f, FontStyle.Regular, Theme.Muted, true);
    private bool journalStale = true;

    // «Настройки»
    private readonly Button keyCopy, keyPaste, keyCapture;
    private readonly Toggle startup = new("Запускать вместе с Windows");
    private readonly Toggle notifications = new("Уведомления о входящих");
    private readonly Label serverLine = Ui.Text("", 8.5f, FontStyle.Regular, Theme.Muted);
    private readonly Label accountLine = Ui.Text("", 8.5f, FontStyle.Regular, Theme.Muted);
    private readonly LinkLabel updateLink = new() { AutoSize = true, Text = "Проверить обновления", LinkColor = Theme.Dark ? Theme.Live : Theme.Accent, Margin = new Padding(0, 2, 0, 2) };
    private string? capturing;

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
    private Keys copyKey = Keys.C;
    private Keys pasteKey = Keys.V;
    private Keys captureKey = Keys.X;
    private byte[]? cachedContent;
    private DateTimeOffset deadline;
    private ChannelPanel? channel;
    private TransferJournal? journal;
    private bool working;
    private bool connected;
    private string linkState = "Подключение…";
    private bool notifyIncoming = true;
    private bool exiting;
    private bool signingIn;
    private bool changingStartup;
    private bool resourcesDisposed;
    private readonly CancellationTokenSource lifetime = new();
    private readonly System.Windows.Forms.Timer updateTimer = new() { Interval = 6 * 60 * 60 * 1000 };
    private bool checkingUpdate;
    private ReleaseInfo? available;
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string SettingsKey = @"Software\ClipLink";

    private sealed record Fragment(Guid Id, string Kind, string Sender, DateTimeOffset Time, string Route, int Bytes);

    public bool SignedIn => profile is not null;

    public MainWindow()
    {
        SuspendLayout();
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "ClipLink";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Application;
        tray.Icon = Icon;
        Font = Ui.Font(9f);
        ClientSize = new Size(440, 640);
        MinimumSize = new Size(420, 480);
        BackColor = Theme.Back;
        ForeColor = Theme.Ink;
        StartPosition = FormStartPosition.CenterScreen;

        keyCopy = KeyButton("Copy");
        keyPaste = KeyButton("Paste");
        keyCapture = KeyButton("Capture");

        var content = new Panel { Dock = DockStyle.Fill };
        content.Controls.Add(signInPage);
        foreach (var page in pages) content.Controls.Add(page);
        Controls.Add(content);
        Controls.Add(tabStrip);
        Controls.Add(BuildHeader());
        Controls.Add(status);
        BuildTabs();
        BuildSignIn();
        BuildClip();
        BuildDevices();
        pages[ChannelsTab].Add(channelPlaceholder);
        BuildJournal();
        BuildSettings();

        var menu = new ContextMenuStrip();
        menu.Items.Add("Открыть ClipLink", null, (_, _) => OpenTab(ClipTab));
        var cancelItem = menu.Items.Add("Отменить передачу",null,(_,_) => activeSend?.Cancel());
        menu.Opening += (_,_) => cancelItem.Visible = activeSend != null && sending;
        menu.Items.Add("Каналы", null, (_, _) => OpenTab(ChannelsTab));
        menu.Items.Add("Настройки", null, (_, _) => OpenTab(SettingsTab));
        menu.Items.Add("Проверить обновления", null, async (_, _) => { OpenTab(SettingsTab); await CheckUpdate(true); });
        menu.Items.Add("Выход", null, (_, _) => { exiting = true; Close(); });
        tray.ContextMenuStrip = menu;
        tray.DoubleClick += (_, _) => OpenWindow();
        tray.BalloonTipClicked += (_, _) => OpenWindow();
        hotkeys.Pressed += async id => await UseClipboard(id);
        AllowDrop = true;
        DragEnter += (_, e) => e.Effect = !working && profile != null && tab == ClipTab &&
            e.Data?.GetDataPresent(DataFormats.FileDrop) == true ? DragDropEffects.Copy : DragDropEffects.None;
        DragDrop += async (_,e) =>
        {
            if (tab == ClipTab && e.Data?.GetData(DataFormats.FileDrop) is string[] paths)
                await UseClipboard(1, paths);
        };
        stopSending.Visible = receipt.Visible = false;
        stopSending.Click += (_,_) => activeSend?.Cancel();
        FormClosing += (_, e) =>
        {
            if (exiting || e.CloseReason == CloseReason.WindowsShutDown) return;
            e.Cancel = true;
            Hide();
        };
        expiry.Tick += (_, _) => { if (cachedId != null && deadline <= DateTimeOffset.UtcNow) ClearCache(); PruneRecent(); };
        expiry.Start();
        updateLink.LinkClicked += async (_, _) => await CheckUpdate(true);
        updateTimer.Tick += async (_, _) => await CheckUpdate(false);

        using (var settings = ReadSettings(SettingsKey))
            notifyIncoming = settings?.GetValue("Notify") is not int value || value != 0;
        try { profile = Profiles.Load() is { } saved ? Profiles.Migrate(saved) : null; }
        catch (Exception error) { ShowStatus("Профиль недоступен. Войдите снова. " + error.Message); }
        ShowKeys();
        ShowAccount();
        SetSendIdle();
        RenderFragment();
        SystemEvents.PowerModeChanged += PowerChanged;
        System.Net.NetworkInformation.NetworkChange.NetworkAvailabilityChanged += NetworkAvailability;
        System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += AddressChanged;
        networkDelay.Tick += (_,_) => { networkDelay.Stop(); Wake(); };
        Shown += (_, _) =>
        {
            if (profile is not null) StartSession();
            else login.Focus();
            updateTimer.Start();
            _ = CheckUpdate(false);
            FitPages();
        };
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

    private void OpenTab(int index)
    {
        OpenWindow();
        if (profile is not null) SelectTab(index);
    }

    private void FitPages()
    {
        signInPage.Fit();
        foreach (var page in pages) page.Fit();
    }

    // ───────────── Layout ─────────────

    private Control BuildHeader()
    {
        var header = new TableLayoutPanel
        {
            Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 4, RowCount = 1,
            BackColor = Theme.Header, Padding = new Padding(14, 9, 14, 9)
        };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var logo = new PictureBox
        {
            Image = Icon!.ToBitmap(), SizeMode = PictureBoxSizeMode.Zoom, Size = new Size(22, 22),
            Margin = new Padding(0, 0, 8, 0), Anchor = AnchorStyles.None
        };
        var name = Ui.Text("ClipLink", 13f, FontStyle.Bold, Color.White);
        modeText.Anchor = AnchorStyles.None;
        header.Controls.Add(logo, 0, 0);
        header.Controls.Add(name, 1, 0);
        header.Controls.Add(modeDot, 2, 0);
        header.Controls.Add(modeText, 3, 0);
        return header;
    }

    private void BuildTabs()
    {
        string[] names = ["Буфер", "Устройства", "Каналы", "Журнал", "Настройки"];
        for (int i = 0; i < names.Length; i++)
        {
            var button = new Button
            {
                Text = names[i], AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlatStyle = FlatStyle.Flat,
                UseVisualStyleBackColor = false, Margin = new Padding(0, 0, 1, 0), Padding = new Padding(3, 3, 3, 3),
                Cursor = Cursors.Hand, AccessibleRole = AccessibleRole.PageTab, Font = Ui.Font(9.5f)
            };
            button.FlatAppearance.BorderSize = 0;
            int index = i;
            button.Click += (_, _) => SelectTab(index);
            tabButtons.Add(button);
            tabStrip.Controls.Add(button);
        }
        RenderTabs();
    }

    private void RenderTabs()
    {
        for (int i = 0; i < tabButtons.Count; i++)
        {
            var button = tabButtons[i];
            bool chosen = i == tab;
            button.BackColor = chosen ? Theme.Back : Theme.Strip;
            button.ForeColor = chosen ? Theme.Ink : Theme.Muted;
            button.FlatAppearance.MouseOverBackColor = chosen ? Theme.Back : Theme.Calm;
            button.FlatAppearance.MouseDownBackColor = Theme.Back;
            button.AccessibleDescription = chosen ? "выбрана" : null;
        }
        tabButtons[ChannelsTab].Text = channelMark ? "Каналы •" : "Каналы";
    }

    private void SelectTab(int index)
    {
        tab = index;
        if (profile is null) return;
        SuspendLayout();
        for (int i = 0; i < pages.Length; i++) pages[i].Visible = i == index;
        ResumeLayout(true);
        if (index == ChannelsTab) channelMark = false;
        if (index == JournalTab && journalStale) RenderJournal();
        if (index != DevicesTab) HidePair();
        RenderTabs();
        pages[index].Fit();
    }

    private static Label Caption(string text) => Ui.Text(text, 8.5f, FontStyle.Regular, Theme.Muted);

    private void BuildSignIn()
    {
        password.UseSystemPasswordChar = true;
        var serverCaption = Caption("Адрес сервера ClipLink");
        var customServer = new LinkLabel { Text = "Свой сервер…", AutoSize = true, LinkColor = Theme.Dark ? Theme.Live : Theme.Accent, Margin = new Padding(0, 8, 0, 2) };
        serverCaption.Visible = address.Visible = false;
        customServer.LinkClicked += (_, _) =>
        {
            serverCaption.Visible = address.Visible = true;
            customServer.Visible = false;
            address.Focus();
        };
        signInButton.Click += async (_, _) => await SignIn(false);
        registerButton.Click += async (_, _) => await SignIn(true);
        signInCard.Padding = new Padding(16, 14, 16, 14);
        signInCard.AddItems(
            Ui.Text("Вход в аккаунт", 13f, FontStyle.Bold),
            Caption("Логин"), login,
            Caption("Пароль (от 12 символов)"), password,
            Caption("Имя этого компьютера"), deviceName,
            Ui.Split(signInButton, registerButton),
            customServer, serverCaption, address);
        signInPage.Add(signInCard);
        signInPage.Add(Ui.Text("Первый раз — «Регистрация». На втором компьютере войдите с тем же логином, " +
            "затем сверьте код на вкладке «Устройства».", 8.5f, FontStyle.Regular, Theme.Muted, true));
    }

    private void BuildClip()
    {
        var page = pages[ClipTab];
        page.Add(banner).AddItems(bannerTitle, bannerText);

        quote.AddItems(fragmentText);
        fragmentText.Anchor = fragmentPicture.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        copyFragment.Click += async (_, _) => await CopyFragment();
        copyFragment.Margin = new Padding(0, 2, 10, 2);
        page.Add(new Card()).AddItems(
            Caption("ПОСЛЕДНИЙ ФРАГМЕНТ"), fragmentMeta, quote, fragmentPicture, Ui.Row(1, copyFragment, fragmentHint));

        page.Add(new Card()).AddItems(Caption("ОТПРАВКА"), Ui.Row(0,Ui.Text("Только локальная сеть"),directMode), destination, sendStatus, sendMeter, stopSending, receipt);
        var clear = Ui.Action("Очистить историю",Look.Secondary);
        clear.Click += (_,_) => { ClearRecent(); ShowStatus("История очищена. Последний фрагмент остаётся в общем буфере."); };
        page.Add(recentCard).AddItems(Caption("НЕДАВНИЕ · ТОЛЬКО В ПАМЯТИ"), recentRows, clear);
        page.Add(keycaps);
    }

    private void BuildDevices()
    {
        var page = pages[DevicesTab];
        page.Add(deviceSummary).Margin = new Padding(2, 0, 0, 8);
        page.Add(deviceRows);
        var yes = Ui.Action("Коды совпадают", Look.Primary);
        var no = Ui.Action("Не совпадают", Look.Secondary);
        yes.Click += async (_, _) => await ConfirmPair();
        no.Click += (_, _) =>
        {
            HidePair();
            ShowStatus("Коды не совпали — не подтверждайте это устройство. Возможно, это чужой компьютер.");
        };
        pairCode.Font = Ui.Font(15f, FontStyle.Regular, "Consolas");
        pairCode.Margin = new Padding(0, 6, 0, 8);
        page.Add(pairCard).AddItems(pairText, pairCode, Ui.Split(yes, no));
        pairCard.Visible = false;
        page.Add(Ui.Text("Новый компьютер: установите ClipLink, войдите с тем же логином и сверьте код на обоих компьютерах. " +
            "Фрагменты получают только подтверждённые устройства.", 8.5f, FontStyle.Regular, Theme.Muted, true));
    }

    private void BuildJournal()
    {
        pages[JournalTab].Add(journalRows);
        pages[JournalTab].Add(journalNote);
        var clear = Ui.Action("Очистить журнал",Look.Secondary);
        clear.Click += (_,_) =>
        {
            if (MessageBox.Show(this,"Удалить записи журнала на этом ПК?","ClipLink",MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            try { journal?.Clear(); }
            catch (Exception error) { ShowStatus(Friendly(error)); }
        };
        pages[JournalTab].Add(clear);
    }

    private void BuildSettings()
    {
        var page = pages[SettingsTab];
        page.Add(Caption("Горячие клавиши · нажмите кнопку, затем букву")).Margin = new Padding(2, 0, 0, 4);
        var keys = page.Add(new Card { Padding = new Padding(12, 4, 12, 4) });
        keys.AddItems(
            Ui.Row(0, Ui.Text("Отправить выделение"), keyCopy),
            Ui.Row(0, Ui.Text("Вставить полученное"), keyPaste),
            Ui.Row(0, Ui.Text("Снимок области экрана"), keyCapture),
            Ui.Row(0, Ui.Text("Отправить в канал"), Ui.Text("Alt + Shift + C", 9f, FontStyle.Regular, Theme.Muted)));

        startup.CheckedChanged += (_, _) => ChangeStartup();
        notifications.Checked = notifyIncoming;
        notifications.CheckedChanged += (_, _) => ChangeNotifications();
        var switches = page.Add(new Card { Padding = new Padding(12, 6, 12, 6) });
        switches.AddItems(
            Ui.Row(0, Ui.Text("Запускать вместе с Windows"), startup),
            Ui.Row(0, Ui.Text("Уведомления о входящих"), notifications),
            Ui.Row(0, Ui.Text("Сервер"), serverLine));

        var signOut = Ui.Action("Выйти", Look.Danger);
        signOut.Margin = new Padding(8, 2, 0, 2);
        signOut.Click += async (_, _) => await SignOut();
        AddPreferences(page);
        page.Add(Ui.Row(0, Ui.Stack(accountLine, updateLink), signOut));
    }

    private Button KeyButton(string setting)
    {
        var button = Ui.Action("", Look.Key);
        button.MinimumSize = new Size(118, 32);
        button.Margin = new Padding(8, 3, 0, 3);
        button.AccessibleDescription = "Нажмите и затем букву, чтобы сменить сочетание";
        button.Click += (_, _) =>
        {
            EndCapture();
            capturing = setting;
            button.Text = "Нажмите букву…";
            Ui.Style(button, Look.Primary);
        };
        button.PreviewKeyDown += (_, e) => { if (capturing == setting) e.IsInputKey = true; };
        button.KeyDown += (_, e) =>
        {
            if (capturing != setting) return;
            e.Handled = e.SuppressKeyPress = true;
            TakeKey(setting, e.KeyCode);
        };
        button.Leave += (_, _) => { if (capturing == setting) EndCapture(); };
        return button;
    }

    // ───────────── Account ─────────────

    private async Task SignIn(bool register)
    {
        if (signingIn) return;
        signingIn = true;
        signInCard.Enabled = false;
        ShowStatus(register ? "Регистрация…" : "Вход…");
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
            tab = ClipTab;
            ShowAccount();
            StartSession();
        }
        catch (Exception error) { ShowStatus(Friendly(error)); }
        finally { signingIn = false; signInCard.Enabled = true; }
    }

    private void ShowAccount()
    {
        bool signed = profile is not null;
        SuspendLayout();
        signInPage.Visible = !signed;
        tabStrip.Visible = signed;
        for (int i = 0; i < pages.Length; i++) pages[i].Visible = signed && i == tab;
        ResumeLayout(true);
        AcceptButton = signed ? null : signInButton;
        changingStartup = true;
        using (var run = ReadSettings(RunKey))
            startup.Checked = run?.GetValue("ClipLink") is string;
        changingStartup = false;
        accountLine.Text = signed
            ? $"Аккаунт {profile!.Login} · версия {Updates.Installed.ToString(3)}"
            : $"Версия {Updates.Installed.ToString(3)}";
        RenderTabs();
        UpdateDevices();
        FitPages();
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
            journal.Changed += JournalChanged;
            journalStale = true;
            if (tab == JournalTab) RenderJournal();
            var transport = lan = new LanTransfer(current.Session.Device);
            transport.DirectReceived += item => ReceiveDirect(transport,item);
            ConnectFileReceiver(transport);
            channel = Ui.Scaled(new ChannelPanel(connection, current.Session.Device, ChannelNotice, () => working,
                current.ChannelInvites ?? [], RememberInvite, () => pages[ChannelsTab].Fit()), this);
            channel.HideText = privateText.Checked;
            channelPlaceholder.Visible = false;
            pages[ChannelsTab].Add(channel);
            pages[ChannelsTab].Fit();
            linkState = "Подключение…";
            BindKeys();
            UpdateMode();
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
                networkDelay.Stop();
                connection?.ResetNetwork();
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
                if (!connected)
                {
                    linkState = "Подключение…";
                    UpdateMode();
                }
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
                linkState = "Нет связи";
                roster = roster.Select(d => d with { Online = false }).ToArray();
                // Preserve the last verified peers for explicit LAN mode during a temporary outage.
                UpdateDevices();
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
                lastFailure = Friendly(error);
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
        if (current.Latest != ownLatest) receipt.Visible = false;
        if (current.Latest == ownLatest && ownLatest != null && current.Received > 0 && !directMode.Checked && sentCount > 0)
        {
            receipt.Text = $"Получение подтверждено · {current.Received} из {sentCount}";
            receipt.Visible = true;
        }
        if (!directMode.Checked && current.Pending && cachedId != null) ClearCache();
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
            var approved = roster.Any(d => d.Id == current.Session.Device && d.Approved && IsTrusted(d))
                ? roster.Where(d => d.Id != current.Session.Device && d.Approved && IsTrusted(d)).ToArray()
                : Array.Empty<Device>();
            if (!approved.SequenceEqual(lanPeers))
            {
                lan.SetPeers(approved.ToDictionary(d => d.Id, d => Crypto.LanKey(key, d, current.Session.Device)));
                foreach (var peer in approved.Where(d => d.Online && !lanPeers.Any(old => old.Id == d.Id && old.Online)))
                    _ = lan.Probe(peer.Id);
                lanPeers = approved;
            }
        }
        bool first = !connected;
        connected = true;
        linkState = "Подключено";
        // Full speed only while someone can receive: then a warm HTTP/2 connection waits for Alt+C.
        client.SetWarm(Recipients().Length > 0);
        UpdateDevices();
        if (first) ShowStatus("Подключено · " + profile!.Login);
    }

    private Device[] Recipients() => profile is { } current
        ? roster.Where(d => d.Id != current.Session.Device && d.Online && d.Approved && IsTrusted(d)).ToArray()
        : [];

    private async Task SyncLatest(Connection client, Guid? latest, CancellationToken ct)
    {
        if (directMode.Checked) return;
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
                ShowStatus("Не удалось получить фрагмент. " + Friendly(error));
            }
        }
    }

    // A notification can still be in flight when the user presses Alt+V.
    private async Task<byte[]?> CheckedPaste(Connection client, IntPtr target, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(6));
        using var guard = new System.Windows.Forms.Timer { Interval = 80 };
        guard.Tick += (_, _) =>
        {
            if (WindowsClipboard.GetForegroundWindow() != target) limit.Cancel();
        };
        guard.Start();
        var previous = cachedId ?? notified;
        bool waited = lastSignal?.Pending == true;
        try
        {
            while (true)
            {
                if (WindowsClipboard.GetForegroundWindow() != target)
                    throw new InvalidOperationException("Окно сменилось. Вставка отменена.");
                try
                {
                    var bytes = await ReadLatest(client, limit.Token, true, previous);
                    if (waited && previous.HasValue && previous == cachedId)
                        throw new InvalidOperationException("Передача отменена. Предыдущий фрагмент не вставлен.");
                    return bytes;
                }
                catch (PendingPaste)
                {
                    waited = true;
                    ShowStatus("Жду новый фрагмент. Оставьте нужное окно активным.");
                    await Task.Delay(350, limit.Token);
                }
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        { throw new InvalidOperationException("Смена окна или истёк срок ожидания. Повторите вставку в нужном окне."); }
    }

    private sealed class PendingPaste : Exception { }

    private async Task<byte[]?> ReadLatest(Connection client, CancellationToken ct, bool forPaste = false, Guid? previous = null)
    {
        await latestGate.WaitAsync(ct);
        try
        {
            if (deadline <= DateTimeOffset.UtcNow) ClearCache();
            var requestedAt = DateTimeOffset.UtcNow;
            var (unchanged, item, pending) = await client.Latest(cachedId, ct, forPaste, previous);
            ct.ThrowIfCancellationRequested();
            if (directMode.Checked) return null;
            if (unchanged) return deadline > DateTimeOffset.UtcNow ? cachedContent : null;
            ClearCache();
            if (pending && forPaste)
                throw new PendingPaste();
            if (item is null || profile is not { } current || key is null) return null;
            var sender = roster.FirstOrDefault(d => d.Id == item.Sender && IsTrusted(d));
            if (sender is null) return null;

            bool direct = LanTransfer.IsMarker(item.Data);
            try
            {
                if (direct)
                    item = item with { Data = lan?.Resolve(item.Data) ?? throw new IOException("Повторите отправку фрагмента.") };
                var decoded = await Task.Run(() =>
                {
                    using var local = Crypto.NewKey();
                    local.ImportPkcs8PrivateKey(current.PrivateKey, out _);
                    return Content.Unpack(Crypto.Decrypt(local, current.Session.Device, sender, item));
                }, ct);
                ct.ThrowIfCancellationRequested();
                if (directMode.Checked) return null;
                cachedContent = decoded;
            }
            catch (Exception e) when (e is CryptographicException or IOException or UnauthorizedAccessException or InvalidDataException)
            {
                journal?.Add(new(item.Id, DateTimeOffset.Now, "Получение", sender.Name, "—", null,
                    direct ? "Локальная сеть" : "VPS", "Ошибка получения"));
                throw;
            }
            cachedId = item.Id;
            deadline = requestedAt.AddSeconds(Math.Clamp(item.SecondsLeft, 0, 600));
            if (deadline <= DateTimeOffset.UtcNow) { ClearCache(); return null; }
            if (sender.Id != current.Session.Device && cachedContent.Length > 0 && deadline > DateTimeOffset.UtcNow)
            {
                if (cachedContent[0] == Content.Files && notified != item.Id && session != null)
                    _ = client.Confirm(item.Id,session.Token);
                var kind = Content.Kind(cachedContent);
                var route = direct ? "Локальная сеть" : "VPS";
                var now = DateTimeOffset.Now;
                fragment = new Fragment(item.Id, kind, sender.Name, now, route, cachedContent.Length - 1);
                RememberRecent(fragment, cachedContent);
                RenderFragment();
                journal?.Add(new(item.Id, now, "Получение", sender.Name, kind, cachedContent.Length - 1, route, cachedContent[0] == Content.Files ? "Можно сохранить" : "Готово к вставке"));
                if (notified != item.Id && !forPaste && notifyIncoming)
                    tray.ShowBalloonTip(3500, cachedContent[0] == Content.Files ? "ClipLink · Можно сохранить" : "ClipLink · Можно вставлять",
                        $"{kind} с «{sender.Name}» · {route}. Alt+{pasteKey} — {(cachedContent[0] == Content.Files ? "сохранить" : "вставить")}.", ToolTipIcon.Info);
                notified = item.Id;
            }
            return cachedContent;
        }
        finally { latestGate.Release(); }
    }

    private void ClearCache()
    {
        cachedContent = null;
        cachedId = null;
        deadline = default;
        if (fragment != null)
        {
            fragment = null;
            RenderFragment();
        }
    }

    private bool IsTrusted(Device device) => profile is { } current &&
        (device.Id == current.Session.Device
            ? key is not null && Crypto.PublicKey(key) == device.PublicKey
            : current.Trusted.GetValueOrDefault(device.Id) == device.PublicKey);

    // ───────────── «Буфер» ─────────────

    private void UpdateMode()
    {
        var peers = Recipients();
        bool signed = profile is not null;
        bool active = connected && peers.Length > 0;
        modeDot.Fill = !signed ? Theme.Offline : !connected ? Theme.Warning : active ? Theme.Live : Color.FromArgb(154, 169, 171);
        modeText.Text = !signed ? "Не в аккаунте" : !connected ? linkState : active ? "Быстрый режим" : "Ожидание";
        if (directMode.Checked) modeText.Text = "Только LAN";
        tray.Text = "ClipLink · " + modeText.Text;
        if (directMode.Checked)
        {
            banner.Recolor(Theme.Calm, Theme.Calm);
            bannerTitle.Text = "Прямой обмен · только локальная сеть";
            bannerText.Text = "Включите режим на обоих ПК и выберите адресата. Без связи с сервером отвязки не видны.";
        }
        else if (active)
        {
            banner.Recolor(Theme.AccentSoft, Theme.AccentSoft);
            bannerTitle.Text = "Быстрый режим · в сети: " + string.Join(", ", peers.Select(d => d.Name));
            bannerText.Text = "Перед вставкой проверяем актуальность фрагмента.";
        }
        else if (signed && !connected)
        {
            banner.Recolor(Theme.Warm, Theme.WarmLine);
            bannerTitle.Text = linkState == "Подключение…" ? "Подключение к серверу…" : "Нет связи с сервером";
            bannerText.Text = "ClipLink переподключится сам, как только сервер станет доступен.";
        }
        else
        {
            banner.Recolor(Theme.Calm, Theme.Calm);
            bannerTitle.Text = "Вы один в сети";
            bannerText.Text = "Соединение спит и почти не тратит трафик. Проснётся, когда включится второй компьютер.";
        }
        bannerTitle.ForeColor = bannerText.ForeColor = active ? Theme.AccentInk : Theme.CalmInk;
        string host = profile?.Address ?? "";
        try { host = new Uri(host).Authority; } catch (UriFormatException) { }
        serverLine.Text = signed ? $"{host} · {(connected ? "подключено" : linkState.ToLowerInvariant())}" : "";
    }

    private async void RenderFragment()
    {
        var shown = fragment;
        var content = cachedContent;
        bool has = shown != null && content != null && shown.Id == cachedId && deadline > DateTimeOffset.UtcNow;
        quote.Visible = has && content![0] is Content.Text or Content.Files;
        fragmentPicture.Visible = has && content![0] == Content.Png;
        copyFragment.Visible = fragmentHint.Visible = has;
        if (!has)
        {
            fragmentMeta.Text = $"Пока пусто. Выделите что-нибудь на другом компьютере и нажмите Alt+{copyKey} — фрагмент появится здесь.";
            fragmentText.Clear();
            SetPicture(null);
            return;
        }
        fragmentMeta.Text = $"{shown!.Kind} с «{shown.Sender}» · {shown.Time:HH:mm} · {shown.Route} · {Ui.Size(shown.Bytes)}";
        fragmentHint.Text = $"или Alt+{pasteKey} в нужном окне";
        copyFragment.Text = content![0] == Content.Files ? "Сохранить…" : "Скопировать в буфер";
        if (content[0] == Content.Files)
        {
            fragmentHint.Text = $"или Alt+{pasteKey} — выбрать папку";
            SetPicture(null);
            fragmentText.Text = FileBundle.Preview(content);
            return;
        }
        if (content[0] == Content.Text)
        {
            SetPicture(null);
            int length = Math.Min(content.Length - 1, 4000);
            fragmentText.Text = privateText.Checked ? "Текст скрыт · вставка доступна" : Encoding.UTF8.GetString(content, 1, length).ReplaceLineEndings("\r\n");
            return;
        }
        fragmentText.Clear();
        try
        {
            // Decoding a big screenshot takes a moment: build the preview off the UI thread.
            var preview = await Task.Run(() => Thumbnail(content));
            if (fragment?.Id != shown.Id || IsDisposed) { preview.Dispose(); return; }
            SetPicture(preview);
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException or OutOfMemoryException or ExternalException)
        {
            SetPicture(null);
        }
    }

    private static Bitmap Thumbnail(byte[] content)
    {
        using var full = WindowsClipboard.ImageFrom(content);
        double scale = Math.Min(1, Math.Min(800.0 / full.Width, 300.0 / full.Height));
        var small = new Bitmap(Math.Max(1, (int)(full.Width * scale)), Math.Max(1, (int)(full.Height * scale)));
        using var g = Graphics.FromImage(small);
        g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
        g.DrawImage(full, 0, 0, small.Width, small.Height);
        return small;
    }

    private void SetPicture(Image? image)
    {
        var old = fragmentPicture.Image;
        fragmentPicture.Image = image;
        old?.Dispose();
    }

    private async Task SaveFiles(byte[] content, IWin32Window? owner)
    {
        if (session is not { } current) return;
        var ct = current.Token;
        try
        {
            var result = await WindowsClipboard.SaveFiles(content, owner, ct);
            if (!ct.IsCancellationRequested) ShowStatus(result, owner == null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception error) { ShowStatus(Friendly(error), true); }
    }

    private async Task CopyFragment()
    {
        if (cachedContent is not { } content || deadline <= DateTimeOffset.UtcNow)
        {
            RenderFragment();
            ShowStatus("Фрагмент устарел. Отправьте его заново.");
            return;
        }
        try
        {
            if (content[0] == Content.Files) { await SaveFiles(content, this); return; }
            WindowsClipboard.Put(content);
            ShowStatus("Фрагмент в буфере Windows — вставьте его Ctrl+V.");
        }
        catch (Exception e) when (e is ExternalException or InvalidOperationException)
        {
            ShowStatus("Буфер Windows занят. Повторите.");
        }
    }

    private static string Speed(Envelope item, Stopwatch timer)
    {
        double bytesPerSecond = item.Data.Length / Math.Max(.001,timer.Elapsed.TotalSeconds);
        return Ui.Size((int)Math.Min(int.MaxValue,bytesPerSecond)) + "/с";
    }

    private void SetSendIdle()
    {
        sendIdle = true;
        sendStatus.Text = $"Перетащите файлы сюда или выделите данные и нажмите Alt+{copyKey}.";
        sendMeter.Finish(0, Theme.Accent);
    }

    private void SetSend(string text, Color? result)
    {
        sendIdle = false;
        sendStatus.Text = text;
        if (result is { } color) sendMeter.Finish(1, color);
        else sendMeter.Run();
    }

    // ───────────── «Устройства» ─────────────

    private void UpdateDevices()
    {
        UpdateMode();
        RefreshTargets();
        var me = profile?.Session.Device;
        int count = Recipients().Length;
        deviceSummary.Text = profile is null ? "" :
            !connected ? "Список обновится после подключения к серверу." :
            count == 0 ? "Нет подтверждённых получателей в сети." :
            $"Получателей в сети: {count} · адресат выбирается на вкладке «Буфер»";
        var signature = string.Join("|", roster.Select(d => $"{d.Id}:{d.Name}:{d.Online}:{d.Approved}:{IsTrusted(d)}"));
        if (signature == deviceSignature) return;
        deviceSignature = signature;
        if (pairing != null && !roster.Any(d => d.Id == pairing.Id && d.PublicKey == pairing.PublicKey)) HidePair();

        var self = roster.FirstOrDefault(d => d.Id == me);
        deviceRows.SuspendLayout();
        Ui.Clear(deviceRows);
        foreach (var device in roster.OrderBy(d => d.Id != me).ThenByDescending(d => d.Online).ThenBy(d => d.Name))
            Ui.Append(deviceRows, Ui.Scaled(DeviceCard(device, self), this));
        deviceRows.ResumeLayout(true);
        pages[DevicesTab].Fit();
    }

    private Card DeviceCard(Device device, Device? self)
    {
        bool isSelf = device.Id == self?.Id;
        bool trusted = IsTrusted(device) && device.Approved;
        bool other = !isSelf && self != null;
        bool canPair = other && (device.Approved || self!.Approved) &&
            (!IsTrusted(device) || (!device.Approved && self!.Approved));
        bool canRevoke = other && self!.Approved;
        string state = isSelf
            ? "Этот компьютер" + (device.Approved ? "" : " · ждёт подтверждения с другого ПК")
            : (device.Online ? "В сети" : "Не в сети") + (trusted ? " · код сверен" : " · ждёт сверки кода");

        var info = Ui.Stack(Ui.Text(device.Name, 10f, FontStyle.Bold), Ui.Text(state, 8.5f, FontStyle.Regular, Theme.Muted));
        if (device.Approved && self?.Approved == true && IsTrusted(device))
        {
            var rename = new LinkLabel { Text = "Переименовать", AutoSize = true,
                LinkColor = Theme.Dark ? Theme.Live : Theme.Accent, Font = Ui.Font(8.5f) };
            rename.LinkClicked += async (_,_) => await RenameDevice(device);
            Ui.Append(info,rename);
        }
        if (other && IsTrusted(device))
        {
            var code = new LinkLabel { Text = "Показать код связи", AutoSize = true, LinkColor = Theme.Dark ? Theme.Live : Theme.Accent,
                Font = Ui.Font(8.5f), Margin = new Padding(0, 2, 0, 0) };
            code.LinkClicked += (_, _) => MessageBox.Show(this, PairCode(device), $"Код связи с «{device.Name}»");
            Ui.Append(info, code);
        }
        var cells = new List<Control>
        {
            new Badge(device.Online ? Theme.Online : Theme.Offline) { AccessibleName = device.Online ? "в сети" : "не в сети" },
            info
        };
        if (canPair)
        {
            var pair = Ui.Action("Сверить код", Look.Primary);
            pair.Click += (_, _) => Pair(device);
            cells.Add(pair);
        }
        if (canRevoke)
        {
            var revoke = Ui.Action("Отвязать", Look.Danger);
            revoke.Click += async (_, _) => await Revoke(device);
            cells.Add(revoke);
        }
        for (int i = 2; i < cells.Count; i++) cells[i].Margin = new Padding(6, 2, 0, 2);
        var card = new Card { Margin = new Padding(0, 0, 0, 8) };
        card.AddItems(Ui.Row(1, cells.ToArray()));
        return card;
    }

    private string PairCode(Device peer)
    {
        var code = Crypto.PairCode(key!, peer.PublicKey, profile!.Session.Device, peer.Id);
        return string.Join(" ", Enumerable.Range(0, 6).Select(i => code.Substring(i * 4, 4)));
    }

    private void Pair(Device peer)
    {
        if (profile is null || key is null) return;
        pairing = peer;
        pairText.Text = $"На компьютере «{peer.Name}» откройте ClipLink → «Устройства» и нажмите «Сверить код» у этого ПК. " +
            "Коды должны совпасть полностью:";
        pairCode.Text = PairCode(peer);
        pairCard.Visible = true;
        pages[DevicesTab].Fit();
        pages[DevicesTab].ScrollControlIntoView(pairCard);
    }

    private void HidePair()
    {
        pairing = null;
        pairCard.Visible = false;
    }

    private async Task ConfirmPair()
    {
        if (pairing is not { } peer || profile is not { } current || connection is not { } client || session is null) return;
        HidePair();
        var token = session.Token;
        try
        {
            var trusted = new Dictionary<Guid, string>(current.Trusted) { [peer.Id] = peer.PublicKey };
            var next = current with { Trusted = trusted };
            Profiles.Save(next);
            profile = next;
            if (roster.Any(d => d.Id == current.Session.Device && d.Approved) && !peer.Approved)
                await client.Approve(peer.Id, token);
            await Refresh(client, token);
            ShowStatus($"«{peer.Name}» подтверждён.");
        }
        catch (Exception error)
        {
            if (!token.IsCancellationRequested) ShowStatus(Friendly(error), true);
        }
    }

    private async Task Revoke(Device peer)
    {
        if (connection is not { } client || session is null) return;
        var ct = session.Token;
        if (MessageBox.Show(this, $"Отвязать «{peer.Name}»?\n\nЧтобы вернуть его, придётся снова войти на нём и сверить код.",
            "Устройства", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        try
        {
            await client.Revoke(peer.Id, ct);
            ct.ThrowIfCancellationRequested();
            profile!.Trusted.Remove(peer.Id);
            Profiles.Save(profile);
            await Refresh(client, ct);
            ShowStatus($"«{peer.Name}» отвязан.");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception error) { ShowStatus(Friendly(error)); }
    }

    private async Task SignOut()
    {
        if (MessageBox.Show(this, "Выйти из аккаунта?\n\nЭтот компьютер будет отвязан. После нового входа код придётся сверить заново.",
            "ClipLink", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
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
        login.Focus();
    }

    // ───────────── «Каналы» и «Журнал» ─────────────

    private void ChannelNotice(string message)
    {
        if (tab != ChannelsTab || !Visible)
        {
            channelMark = true;
            RenderTabs();
        }
        if (notifyIncoming) tray.ShowBalloonTip(3500, "ClipLink · Канал", message, ToolTipIcon.Info);
    }

    private void RememberInvite(string code)
    {
        if (profile == null) return;
        var updated = profile with { ChannelInvites = new[] { code }.Concat(profile.ChannelInvites ?? []).Distinct().Take(32).ToArray() };
        Profiles.Save(updated);
        profile = updated;
    }

    private void JournalChanged()
    {
        journalStale = true;
        if (tab == JournalTab && pages[JournalTab].Visible) RenderJournal();
    }

    private void RenderJournal()
    {
        journalStale = false;
        var events = journal?.Events ?? [];
        journalRows.SuspendLayout();
        Ui.Clear(journalRows);
        if (events.Count == 0)
            Ui.Append(journalRows, Ui.Scaled(Ui.Text("Пока ничего не передавали.", 9.5f, FontStyle.Regular, Theme.Muted), this));
        foreach (var e in events) Ui.Append(journalRows, Ui.Scaled(JournalCard(e), this));
        journalRows.ResumeLayout(true);
        journalNote.Text = journal?.Warning ?? "Последние 30 передач на этом компьютере. Содержимое не сохраняется.";
        pages[JournalTab].Fit();
    }

    private static Card JournalCard(TransferEvent e)
    {
        bool ok = e.Result is "Сохранено" or "Отправлено" or "Готово к вставке" or "Можно сохранить";
        bool incoming = e.Direction == "Получение";
        var kind = e.Kind == "—" ? "Фрагмент" : e.Kind;
        var (arrow, fill, ink) = !ok ? ("✕", Color.FromArgb(246, 230, 216), Theme.Danger)
            : incoming ? ("↓", Theme.AccentSoft, Theme.AccentInk)
            : ("↑", Color.FromArgb(225, 232, 245), Color.FromArgb(36, 70, 122));
        var what = incoming ? $"{kind} с «{e.Devices}»" : e.Devices == "—" ? kind : $"{kind} → {e.Devices}";
        var meta = string.Join(" · ", new[] { e.Route == "—" ? null : e.Route, e.Bytes is int b ? Ui.Size(b) : null,
            ok ? null : e.Result }.Where(s => s != null));
        var local = e.Time.LocalDateTime;
        var time = local.Date == DateTime.Today ? local.ToString("HH:mm") : local.ToString("dd.MM HH:mm");
        var badge = new Badge(fill, arrow, 26) { ForeColor = ink, AccessibleName = incoming ? "получение" : "отправка" };
        var card = new Card { Margin = new Padding(0, 0, 0, 6), Padding = new Padding(10, 7, 12, 7) };
        card.AddItems(Ui.Row(1, badge,
            Ui.Stack(Ui.Text(what, 9.5f), Ui.Text(meta, 8.5f, FontStyle.Regular, Theme.Muted)),
            Ui.Text(time, 8.5f, FontStyle.Regular, Theme.Muted)));
        return card;
    }

    private void StopSession()
    {
        if (channel != null)
        {
            pages[ChannelsTab].Body.Controls.Remove(channel);
            channel.Dispose();
            channel = null;
        }
        channelPlaceholder.Visible = true;
        channelMark = false;
        receipt.Visible = false;
        diagnostics.Text = "";
        lastTransfer = "Передач за сеанс пока нет";
        lastFailure = "";
        session?.Cancel();
        session?.Dispose();
        session = null;
        connection?.Dispose();
        connection = null;
        lan?.Dispose();
        lan = null;
        directMode.Checked = false;
        lanPeers = [];
        key?.Dispose();
        key = null;
        hotkeys.Clear();
        connected = false;
        linkState = "Нет связи";
        roster = [];
        if (journal != null) journal.Changed -= JournalChanged;
        journal = null;
        journalStale = true;
        Ui.Clear(journalRows);
        history.Checked = false;
        ClearRecent();
        ownLatest = null;
        notified = null;
        lastSignal = null;
        live = false;
        HidePair();
        EndCapture();
        UpdateDevices();
        ClearCache();
        SetSendIdle();
    }

    // ───────────── Hotkeys ─────────────

    private async Task UseClipboard(int id, string[]? dropped = null)
    {
        if (working) { ShowStatus("Предыдущая операция ещё выполняется.", true); return; }
        if (profile is not { } current || connection is not { } client || key is null || session is null)
        {
            ShowStatus("Войдите в ClipLink для общего буфера.", true);
            return;
        }

        var sessionToken = session.Token;
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
        var ct = operation.Token;
        activeSend = operation;
        stopSending.Visible = sending = id is 1 or 3 or 4;
        var progress = new Progress<int>(value =>
        {
            if (activeSend != operation || ct.IsCancellationRequested) return;
            if (value < 0) SetSend("Связь прервалась. Повторное подключение…",null);
            else
            {
                sendStatus.Text = $"Передача · {value}%";
                sendMeter.Finish(value / 100f, Theme.Accent);
            }
        });
        var target = WindowsClipboard.GetForegroundWindow();
        directMode.Enabled = destination.Enabled = false;
        bool sendReported = false;
        working = true;
        try
        {
            if (id == 4)
            {
                if (channel is null) throw new InvalidOperationException("Откройте вкладку «Каналы» и выберите адресата.");
                SetSend("Подготовка сообщения для канала…",null);
                bool sent = await channel.SendSelection(target,ct,ConfirmText,progress);
                if (sent) SetSend("Сообщение передано в канал.",Theme.Accent);
                else SetSendIdle();
            }
            else if (id is 1 or 3)
            {
                // Hold the chosen audience while an image or a folder is being packed.
                var chosen = (destination.SelectedItem as Destination)?.Id;
                var direct = directMode.Checked;
                byte[]? screenshot = null;
                if (id == 3)
                {
                    using var capture = ScreenSelection.SelectArea(captureKey, ct);
                    if (capture is null) return;
                    ct.ThrowIfCancellationRequested();
                    screenshot = await WindowsClipboard.CaptureImage(capture);
                }
                sentCount = 0;
                receipt.Visible = false;
                var selected = screenshot != null || dropped != null
                    ? new WindowsClipboard.Selection(screenshot, dropped) : await WindowsClipboard.Copy(target, ct);
                if (selected.Files is { } paths)
                {
                    if (paths.Length > FileBundle.MaxEntries) throw new InvalidDataException("Выберите не больше 512 объектов.");
                    if (direct && paths.Length == 1 && File.Exists(paths[0]) && new FileInfo(paths[0]).Length >= Limits.Content - 4096)
                    {
                        await SendLarge(paths[0], chosen, progress, ct);
                        return;
                    }
                    SetSend("Упаковка файлов…",null);
                }
                var content = selected.Data ?? await Task.Run(() => FileBundle.Pack(selected.Files!,ct),ct);
                ct.ThrowIfCancellationRequested();
                if (direct != directMode.Checked || chosen != (destination.SelectedItem as Destination)?.Id)
                    throw new InvalidOperationException("Адресат изменился. Проверьте выбор и повторите отправку.");
                var clock = Stopwatch.StartNew();
                if (direct && chosen == null) throw new InvalidOperationException("Выберите один компьютер для прямой отправки.");
                if (!direct && !live)
                {
                    // Without live signals the roster may be stale: ask the server first.
                    var snapshot = await client.State(ct);
                    ct.ThrowIfCancellationRequested();
                    roster = snapshot.Devices;
                    UpdateDevices();
                }
                var kind = Content.Kind(content);
                var peers = (direct ? lanPeers : Connection.OnlineAudience(roster, current.Session.Device, IsTrusted))
                    .Where(d => chosen == null || d.Id == chosen || d.Id == current.Session.Device).ToArray();
                var recipients = peers.Where(d => d.Id != current.Session.Device).ToArray();
                if (!direct && content[0] == Content.Files && recipients.Any(d => !d.Files))
                    throw new InvalidOperationException("Выберите получателя с поддержкой файлов или обновите ClipLink и сервер.");
                if (recipients.Length == 0 || !direct && !peers.Any(d => d.Id == current.Session.Device))
                {
                    journal?.Add(new(Guid.NewGuid(), DateTimeOffset.Now, "Отправка", "—", kind, content.Length - 1, "—", "Нет получателей"));
                    SetSend("Некому отправить: подтверждённые компьютеры не в сети.", Theme.Warning);
                    sendReported = true;
                    throw new InvalidOperationException("Нет подтверждённых устройств в сети. Откройте ClipLink на другом компьютере и проверьте связь.");
                }
                var names = string.Join(", ", recipients.Select(d => d.Name));
                if (content[0] == Content.Text && !ConfirmText(names))
                {
                    ShowStatus("Отправка текста отменена.");
                    return;
                }
                ct.ThrowIfCancellationRequested();
                // Compressed text only for devices that understand it.
                var item = await Task.Run(() =>
                {
                    using var local = Crypto.NewKey();
                    local.ImportPkcs8PrivateKey(current.PrivateKey, out _);
                    var packed = Content.Pack(content, recipients.All(d => d.Protocol >= Wire.Protocol));
                    return Crypto.Encrypt(local, current.Session.Device, packed, peers);
                }, ct);
                ct.ThrowIfCancellationRequested();
                SetSend($"{kind} · {Ui.Size(content.Length - 1)} → {names}…", null);
                ShowStatus("Отправка фрагмента…");
                if (direct != directMode.Checked || recipients.Any(r => !(direct ? lanPeers : roster)
                        .Any(d => d.Id == r.Id && d.PublicKey == r.PublicKey && d.Approved && (direct || d.Online) && IsTrusted(d))))
                    throw new InvalidOperationException("Связь с адресатом изменилась. Проверьте выбор и повторите отправку.");
                if (direct)
                {
                    bool delivered = false;
                    int attempts = content[0] == Content.Files ? 3 : 1;
                    for (int i = 0; i < attempts; i++)
                    {
                        if (i > 0)
                        {
                            SetSend("Повторная отправка по LAN…",null);
                            await Task.Delay(1000 * i,ct);
                        }
                        if (lan == null || !lanPeers.Any(d => d.Id == recipients[0].Id && IsTrusted(d))) break;
                        if (await lan.SendDirect(item,recipients[0].Id,ct,progress)) { delivered = true; break; }
                    }
                    if (!delivered) throw new InvalidOperationException("Нет подтверждения от ПК. Проверьте локальный режим на обоих устройствах.");
                    ct.ThrowIfCancellationRequested();
                    journal?.Add(new(item.Id,DateTimeOffset.Now,"Отправка",names,kind,content.Length-1,"Прямая LAN","Отправлено"));
                    lastTransfer = $"Прямая LAN · {Ui.Size(content.Length - 1)} · {Speed(item,clock)}";
                    SetSend($"Отправлено → {names} · LAN · {Ui.Size(content.Length-1)} · {clock.ElapsedMilliseconds} мс · {Speed(item, clock)}",Theme.Accent);
                    receipt.Text = "Получение по LAN подтверждено";
                    receipt.Visible = true;
                    ShowStatus("Доставка по LAN подтверждена.");
                    return;
                }
                var localRecipients = new List<Guid>();
                sentCount = recipients.Length;
                ownLatest = item.Id;
                Task<Envelope>? prepared = null;
                try
                {
                    if (lan != null && lan.Eligible(item, current.Session.Device))
                    {
                        // Announce and try the local network at the same time, then upload only a link.
                        var begin = client.Begin(item.Id, ct);
                        prepared = lan.Prepare(item, current.Session.Device, ct, localRecipients,progress);
                        await Task.WhenAll(begin, prepared);
                        if (content[0] == Content.Files) await client.PublishFile(await prepared,true,ct,localRecipients,progress);
                        else await client.Publish(await prepared, true, ct, localRecipients);
                    }
                    else if (content[0] == Content.Files) await client.PublishFile(item,false,ct,null,progress);
                    else await client.Publish(item, false, ct);
                }
                catch (Exception error)
                {
                    _ = client.Abort(item.Id);
                    ct.ThrowIfCancellationRequested();
                    journal?.Add(new(item.Id, DateTimeOffset.Now, "Отправка", names, kind, content.Length - 1, "—", "Ошибка отправки"));
                    SetSend("Не отправлено. " + Friendly(error), Theme.Warning);
                    sendReported = true;
                    throw;
                }
                ct.ThrowIfCancellationRequested();
                var route = prepared != null && LanTransfer.IsMarker((await prepared).Data) ? "Локальная сеть" : localRecipients.Count > 0 ? "LAN + VPS" : "VPS";
                journal?.Add(new(item.Id, DateTimeOffset.Now, "Отправка", names, kind, content.Length - 1, route, "Отправлено"));
                var seconds = clock.Elapsed.TotalSeconds.ToString("0.00", Russian);
                lastTransfer = $"{route} · {Ui.Size(content.Length - 1)} · {Speed(item,clock)}";
                SetSend($"Отправлено → {names} · {kind.ToLowerInvariant()}, {Ui.Size(content.Length - 1)} · {seconds} с · {Speed(item,clock)} · {route.ToLowerInvariant()}", Theme.Accent);
                ShowStatus($"Отправлено · {route} → {names}");
            }
            else
            {
                ShowStatus("Получение фрагмента…");
                var content = directMode.Checked ? (deadline > DateTimeOffset.UtcNow ? cachedContent : null) : await CheckedPaste(client, target, ct);
                if (content is null) throw new InvalidOperationException("Нет доступного фрагмента. Повторите отправку с другого ПК.");
                if (content[0] == Content.Files)
                {
                    if (WindowsClipboard.GetForegroundWindow() != target)
                        throw new InvalidOperationException("Активное окно сменилось. Повторите сохранение.");
                    await SaveFiles(content, null);
                    return;
                }
                var pasted = await WindowsClipboard.Paste(target, content, ct);
                ShowStatus(pasted ? "Фрагмент вставлен." : "Фрагмент в буфере Windows. Нажмите Ctrl+V.", !pasted);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            if (!sessionToken.IsCancellationRequested)
            {
                SetSend("Передача остановлена.", Theme.Warning);
                ShowStatus("Передача остановлена.");
            }
        }
        catch (Exception error)
        {
            lastFailure = Friendly(error);
            if (id is 1 or 3 or 4 && !sendReported) SetSend(Friendly(error), Theme.Warning);
            ShowStatus(Friendly(error), true);
        }
        finally { activeSend = null; stopSending.Visible = sending = false; working = false; directMode.Enabled = destination.Enabled = true; channel?.ResumeInbox(); }
    }

    private void ShowStatus(string message, bool notify = false)
    {
        status.Text = message;
        tips.SetToolTip(status, message);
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
                updateLink.Text = manual ? $"Установлена последняя версия {Updates.Installed.ToString(3)} · проверить снова" : "Проверить обновления";
                return;
            }
            updateLink.Text = $"Обновить до {available.Version}";
            if (!manual)
            {
                if (previous != available.Version)
                    tray.ShowBalloonTip(3500, "Обновление ClipLink", $"Доступна версия {available.Version}. Откройте ClipLink → «Настройки».", ToolTipIcon.Info);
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

    private void ChangeNotifications()
    {
        notifyIncoming = notifications.Checked;
        try
        {
            using var settings = Registry.CurrentUser.CreateSubKey(SettingsKey);
            settings.SetValue("Notify", notifyIncoming ? 1 : 0);
        }
        catch (Exception error) { ShowStatus(error.Message); }
    }

    private static RegistryKey? ReadSettings(string path)
    {
        try { return Registry.CurrentUser.OpenSubKey(path); }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        { return null; }
    }

    private void BindKeys()
    {
        using (var settings = ReadSettings(SettingsKey))
        {
            copyKey = ReadKey(settings, "Copy", Keys.C);
            pasteKey = ReadKey(settings, "Paste", Keys.V);
            captureKey = ReadKey(settings, "Capture", FreeCaptureKey(copyKey, pasteKey));
        }
        ShowKeys();
        if (session is null) return;
        hotkeys.Clear();
        var copyBound = hotkeys.Bind(1, copyKey);
        var pasteBound = hotkeys.Bind(2, pasteKey);
        var captureBound = hotkeys.Bind(3, captureKey);
        bool channelBound = hotkeys.Bind(4, Keys.C);
        if (!channelBound) ShowStatus("Alt+Shift+C занято другой программой.", true);
        if (!copyBound || !pasteBound || !captureBound)
            ShowStatus("Горячая клавиша занята другой программой. Смените её в «Настройках».", true);
    }

    private void ShowKeys()
    {
        if (capturing != "Copy") keyCopy.Text = $"Alt + {copyKey}";
        if (capturing != "Paste") keyPaste.Text = $"Alt + {pasteKey}";
        if (capturing != "Capture") keyCapture.Text = $"Alt + {captureKey}";
        keycaps.Text = $"Alt+{copyKey} — отправить   ·   Alt+{pasteKey} — вставить   ·   Alt+{captureKey} — область экрана   ·   Alt+Shift+C — в канал";
        if (sendIdle) SetSendIdle();
        if (fragment is null) RenderFragment();
        else fragmentHint.Text = cachedContent?[0] == Content.Files
            ? $"или Alt+{pasteKey} — выбрать папку" : $"или Alt+{pasteKey} в нужном окне";
    }

    private void TakeKey(string setting, Keys pressed)
    {
        if (pressed is Keys.Escape or Keys.Enter or Keys.Tab) { EndCapture(); return; }
        if (pressed is < Keys.A or > Keys.Z) { ShowStatus("Подойдёт латинская буква A–Z. Esc — отмена."); return; }
        var taken = new[] { ("Copy", copyKey, "отправка"), ("Paste", pasteKey, "вставка"), ("Capture", captureKey, "снимок области") }
            .FirstOrDefault(k => k.Item1 != setting && k.Item2 == pressed);
        if (taken.Item1 != null) { ShowStatus($"Alt+{pressed} уже занята: {taken.Item3}. Выберите другую букву."); return; }
        var binding = setting switch { "Copy" => 1, "Paste" => 2, _ => 3 };
        var original = binding switch { 1 => copyKey, 2 => pasteKey, _ => captureKey };
        if (session != null && !hotkeys.Bind(binding, pressed))
        {
            hotkeys.Bind(binding, original);
            ShowStatus($"Alt+{pressed} занято другой программой. Выберите другую букву.");
            return;
        }
        try
        {
            using var settings = Registry.CurrentUser.CreateSubKey(SettingsKey);
            // Keep the other keys as they are now, even if they were defaults.
            settings.SetValue("Copy", (int)copyKey);
            settings.SetValue("Paste", (int)pasteKey);
            settings.SetValue("Capture", (int)captureKey);
            settings.SetValue(setting, (int)pressed);
        }
        catch (Exception error) { if (session != null) hotkeys.Bind(binding,original); ShowStatus(error.Message); EndCapture(); return; }
        capturing = null;
        EndCapture();
        BindKeys();
        ShowStatus($"Сохранено: Alt+{pressed}.");
    }

    private void EndCapture()
    {
        capturing = null;
        foreach (var button in new[] { keyCopy, keyPaste, keyCapture }) Ui.Style(button, Look.Key);
        ShowKeys();
    }

    private static Keys ReadKey(RegistryKey? settings, string name, Keys fallback) =>
        settings?.GetValue(name) is int key && key is >= (int)Keys.A and <= (int)Keys.Z ? (Keys)key : fallback;

    private static Keys FreeCaptureKey(Keys copy, Keys paste) =>
        new[] { Keys.X, Keys.S, Keys.Z }.First(k => k != copy && k != paste);

    protected override void Dispose(bool disposing)
    {
        if (disposing && !resourcesDisposed)
        {
            resourcesDisposed = true;
            updateTimer.Dispose();
            expiry.Dispose();
            SystemEvents.PowerModeChanged -= PowerChanged;
            System.Net.NetworkInformation.NetworkChange.NetworkAvailabilityChanged -= NetworkAvailability;
            System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged -= AddressChanged;
            networkDelay.Dispose();
            lifetime.Cancel();
            lifetime.Dispose();
            StopSession();
            hotkeys.Dispose();
            tray.Dispose();
            tips.Dispose();
        }
        base.Dispose(disposing);
    }
}
