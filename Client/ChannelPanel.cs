using System.Net;
using System.Text;

namespace ClipLink;

// The "Каналы" tab: exchange with people from other accounts through an invite-only channel.
internal sealed class ChannelPanel : TableLayoutPanel
{
    private readonly Connection connection;
    private readonly Guid device;
    private readonly Action<string> notify;
    private readonly Func<bool> busy;
    private readonly Action<string> remember;
    private readonly Action changed;
    private readonly ComboBox invite = new() { BackColor = Theme.Surface, ForeColor = Theme.Ink, FlatStyle = FlatStyle.Flat, DropDownStyle = ComboBoxStyle.DropDown, MaxLength = 106,
        AccessibleName = "Название канала или приглашение", Font = Ui.Font(10f), Margin = new Padding(0, 2, 0, 8) };
    private readonly TextBox alias = Ui.Input(Environment.MachineName, "Ваше имя в канале");
    private readonly Card joinCard = new();
    private readonly Card head = new(Theme.Header, Theme.Header);
    private readonly Label title = Ui.Text("Канал", 10.5f, FontStyle.Bold, Color.White);
    private readonly Label summary = Ui.Text("Подключение…", 9f, FontStyle.Regular, Color.FromArgb(191, 229, 220));
    private readonly TableLayoutPanel people = Ui.Stack();
    private readonly Label address = Ui.Text("Выберите адресата, затем выделите текст или файлы и нажмите Alt+Shift+C.", 9f, FontStyle.Regular, Theme.Ink, true);
    private readonly Card inbox = new();
    private readonly Label from = Ui.Text("Входящие", 8.5f, FontStyle.Regular, Theme.Muted);
    private readonly TextBox text = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
        BorderStyle = BorderStyle.None, Height = 90, BackColor = Theme.Quote, ForeColor = Theme.Ink, Font = Ui.Font(9.5f),
        Margin = new Padding(0, 6, 0, 4), AccessibleName = "Входящее сообщение" };
    private readonly PictureBox picture = new() { SizeMode = PictureBoxSizeMode.Zoom, Height = 150, Visible = false,
        Margin = new Padding(0, 6, 0, 4), AccessibleName = "Входящее изображение" };
    private readonly Card fileCard = new();
    private readonly Label filePreview = Ui.Text("", 9f, FontStyle.Regular, Theme.Ink, true);
    private readonly Button saveFiles = Ui.Action("Сохранить…", Look.Primary);
    private byte[]? incomingFiles;
    private readonly Label inboxNote = Ui.Text("", 8.5f, FontStyle.Regular, Theme.AccentInk);
    private readonly Label status = Ui.Text("", 9f, FontStyle.Regular, Theme.AccentInk, true);
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 15_000 };
    private ChannelMember[] members = [];
    private CancellationTokenSource? membership;
    private ChannelIdentity? identity;
    private ChannelMember? target;
    private string? currentInvite;
    private Guid? ack;
    private bool polling;
    private bool again;
    private readonly HashSet<Guid> seen = new();
    private readonly Queue<Guid> recent = new();

    private sealed record SavedRoom(string Code)
    {
        public override string ToString() => Code.Split('#')[0];
    }

    internal ChannelPanel(Connection connection, Guid device, Action<string> notify, Func<bool> busy,
        IEnumerable<string> saved, Action<string> remember, Action changed)
    {
        this.connection = connection;
        this.device = device;
        this.notify = notify;
        this.busy = busy;
        this.remember = remember;
        this.changed = changed;
        SuspendLayout();
        ColumnCount = 1;
        RowCount = 0;
        ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        GrowStyle = TableLayoutPanelGrowStyle.AddRows;
        Margin = Padding.Empty;
        Anchor = AnchorStyles.Left | AnchorStyles.Right;
        foreach (string code in saved) invite.Items.Add(new SavedRoom(code));
        if (invite.Items.Count > 0) invite.SelectedIndex = 0;
        invite.Anchor = AnchorStyles.Left | AnchorStyles.Right;

        var share = Ui.Action("Приглашение", Look.Ghost);
        var leave = Ui.Action("Отключиться", Look.Ghost);
        leave.Margin = new Padding(0, 2, 0, 2);
        head.AddItems(Ui.Row(0, Ui.Stack(title, summary), share, leave));

        var join = Ui.Action("Войти", Look.Primary);
        var create = Ui.Action("Создать", Look.Secondary);
        joinCard.AddItems(
            Ui.Text("Название канала или приглашение", 8.5f, FontStyle.Regular, Theme.Muted), invite,
            Ui.Text("Ваше имя в канале", 8.5f, FontStyle.Regular, Theme.Muted), alias,
            Ui.Split(join, create),
            Ui.Text("Каналы — для обмена с коллегами из других аккаунтов. «Создать» делает новый канал, " +
                "«Войти» — по приглашению. Приглашение передавайте лично.", 8.5f, FontStyle.Regular, Theme.Muted, true));

        text.Anchor = picture.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        fileCard.AddItems(filePreview, saveFiles);
        saveFiles.Click += async (_, _) =>
        {
            if (incomingFiles is not { } data || membership is not { } current) return;
            try
            {
                var result = await WindowsClipboard.SaveFiles(data, this, current.Token);
                if (membership == current) Say(result);
            }
            catch (Exception e) { if (membership == current) Say(Error(e)); }
        };
        inbox.AddItems(from, text, picture, inboxNote);

        foreach (Control item in new Control[] { status, joinCard, head, people, address, fileCard, inbox })
        {
            if (item.Tag is not "wrap") item.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            Ui.Append(this, item);
        }
        people.Margin = new Padding(0, 0, 0, 4);
        address.Margin = new Padding(2, 0, 0, 10);

        join.Click += async (_, _) => await Connect(false);
        create.Click += async (_, _) => await Connect(true);
        leave.Click += async (_, _) => await Disconnect();
        share.Click += (_, _) =>
        {
            try
            {
                if (currentInvite is null) return;
                WindowsClipboard.SetPrivateText(currentInvite);
                Say("Приглашение скопировано. Передайте его лично.");
            }
            catch (Exception) { Say("Буфер Windows занят. Повторите копирование."); }
        };
        timer.Tick += async (_, _) => await Poll();
        Say("");
        ShowState(false);
        ResumeLayout(true);
    }

    private void Say(string message)
    {
        status.Text = message;
        status.Visible = message.Length > 0;
    }

    private void ShowState(bool active)
    {
        SuspendLayout();
        joinCard.Visible = !active;
        head.Visible = people.Visible = address.Visible = active;
        fileCard.Visible = active && incomingFiles != null;
        inbox.Visible = active && from.Text != "Входящие";
        ResumeLayout(true);
        changed();
    }

    private void Choose(ChannelMember member)
    {
        target = member;
        address.Text = $"Alt+Shift+C → {member.Name}: выделите текст, картинку или файлы.";
        ShowMembers();
    }

    private void ShowMembers()
    {
        people.SuspendLayout();
        Ui.Clear(people);
        if (members.Length == 0)
            Ui.Append(people, Ui.Scaled(Ui.Text("Пока никого нет. Отправьте приглашение коллеге.", 9f, FontStyle.Regular, Theme.Muted), this));
        foreach (var member in members)
        {
            bool chosen = member == target;
            var card = new Card(Theme.Surface, chosen ? Color.FromArgb(124, 196, 179) : Theme.Line) { Margin = new Padding(0, 0, 0, 6) };
            var avatar = new Badge(Theme.AccentSoft, member.Name[..1].ToUpperInvariant(), 30) { ForeColor = Theme.AccentInk };
            var pick = Ui.Action(chosen ? "Адресат" : "Выбрать", chosen ? Look.Primary : Look.Secondary);
            pick.Margin = new Padding(6, 2, 0, 2);
            pick.AccessibleName = $"Выбрать адресатом: {member.Name}";
            pick.Click += (_, _) => Choose(member);
            card.AddItems(Ui.Row(1, avatar, Ui.Text(member.Name, 10f), pick));
            Ui.Append(people, Ui.Scaled(card, this));
        }
        people.ResumeLayout(true);
        changed();
    }

    private async Task Connect(bool creating)
    {
        if (membership != null) return;
        var session = membership = new();
        try
        {
            var code = creating ? ChannelIdentity.Invite(invite.Text) :
                invite.SelectedItem is SavedRoom saved && invite.Text == saved.ToString() ? saved.Code : invite.Text;
            var room = identity = new ChannelIdentity(code, device, alias.Text);
            currentInvite = code;
            title.Text = $"Канал «{room.Name}»";
            summary.Text = "Подключение…";
            Say("");
            members = [];
            ShowMembers();
            ShowState(true);
            await connection.ChannelPost("join", room.Join, session.Token);
            if (membership != session) return;
            var known = invite.Items.Cast<SavedRoom>().FirstOrDefault(r => r.Code == code);
            if (known is null)
            {
                known = new SavedRoom(code);
                invite.Items.Insert(0, known);
                remember(code);
            }
            invite.SelectedItem = known;
            summary.Text = "В сети";
            timer.Interval = connection.Legacy ? 1200 : 15_000;
            timer.Start();
            await Poll();
        }
        catch (Exception e) when (membership == session) { Reset(); Say(Error(e)); }
        catch (Exception) when (membership != session) { }
    }

    private async Task Disconnect()
    {
        if (identity is not { } room) return;
        var query = new ChannelPoll(room.Join.Room, room.Join.Member.PublicKey, null);
        Reset();
        try
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            await connection.ChannelPost("leave", query, limit.Token);
        }
        catch (Exception) { /* The server also expires an abandoned membership. */ }
    }

    // The server signalled a new message or a membership change.
    private bool deferred;
    internal void ResumeInbox()
    {
        if (deferred) { deferred = false; Poke(); }
    }
    internal void Poke() => _ = Poll();

    private async Task Poll()
    {
        if (polling) { again = true; return; }
        if (identity is not { } room || membership is not { } session) return;
        polling = true;
        again = false;
        int interval = connection.Legacy ? 1200 : 15_000;
        if (timer.Interval != interval) timer.Interval = interval;
        try
        {
            var state = await connection.ChannelState(new(room.Join.Room, room.Join.Member.PublicKey, ack), session.Token);
            if (membership != session) return;
            var current = state.Members.Where(m => m.Id != device && room.Valid(m)).OrderBy(m => m.Name).ToArray();
            if (!members.SequenceEqual(current))
            {
                members = current;
                if (target != null && !members.Contains(target))
                {
                    target = null;
                    address.Text = "Адресат вышел из канала. Выберите другого.";
                }
                ShowMembers();
            }
            summary.Text = $"В сети · участников: {members.Length + 1}";
            if (state.Incoming is not { } msg) return;
            if (busy()) { deferred = true; return; }
            if (!seen.Contains(msg.Item.Id))
            {
                try { Display(room.Open(msg), msg.From.Name); }
                catch (System.Runtime.InteropServices.ExternalException) { return; }
                catch (Exception) { from.Text = "Не удалось проверить или открыть сообщение"; inbox.Visible = true; }
                seen.Add(msg.Item.Id);
                recent.Enqueue(msg.Item.Id);
                if (recent.Count > 128) seen.Remove(recent.Dequeue());
            }
            ack = msg.Item.Id;
            again = true; // Acknowledge and fetch the next queued message immediately.
        }
        catch (Exception) when (membership != session) { }
        catch (HttpRequestException e) when (e.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Forbidden)
        { Reset(); Say("Канал отключён. Войдите снова."); }
        catch (Exception e) { Say(Error(e)); }
        finally
        {
            polling = false;
            if (again && membership != null && IsHandleCreated && !IsDisposed) BeginInvoke(Poke);
        }
    }

    private bool hideText;
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal bool HideText
    {
        set
        {
            hideText = value;
            if (hideText && text.TextLength > 0) text.Text = "Текст скрыт";
        }
    }

    private void Display(byte[] bytes, string sender)
    {
        if (bytes.Length < 1 || bytes.Length > Limits.Content) throw new InvalidDataException();
        if (bytes[0] == 1)
        {
            var value = new UTF8Encoding(false, true).GetString(bytes, 1, bytes.Length - 1);
            WindowsClipboard.SetPrivateText(value);
            text.MaxLength = Limits.Content;
            text.Text = hideText ? "Текст скрыт" : value;
            picture.Image?.Dispose();
            picture.Image = null;
            picture.Visible = false;
            text.Visible = true;
            inboxNote.Text = "Текст уже в буфере Windows: вставьте Ctrl+V.";
        }
        else if (bytes[0] == 2)
        {
            var next = WindowsClipboard.ImageFrom(bytes);
            picture.Image?.Dispose();
            picture.Image = next;
            text.Clear();
            text.Visible = false;
            picture.Visible = true;
            inboxNote.Text = "Изображение показано здесь.";
        }
        else if (bytes[0] == Content.Files)
        {
            filePreview.Text = $"Файлы от «{sender}» · {DateTime.Now:HH:mm}\r\n" + FileBundle.Preview(bytes);
            incomingFiles = bytes;
            fileCard.Visible = true;
            changed();
            if (!Visible || !ContainsFocus) notify($"Файлы от «{sender}» на вкладке «Каналы».");
            return;
        }
        else throw new InvalidDataException();
        from.Text = $"Входящее · от «{sender}» · {DateTime.Now:HH:mm}";
        inbox.Visible = true;
        changed();
        if (!Visible || !ContainsFocus)
            notify(bytes[0] == 1 ? $"Текст от «{sender}» в буфере Windows." : $"{Content.Kind(bytes)} от «{sender}» на вкладке «Каналы».");
    }

    internal async Task<bool> SendSelection(IntPtr window, CancellationToken operation, Func<string,bool> confirm, IProgress<int> progress)
    {
        if (identity is not { } room || membership is not { } session || target is not { } to)
            throw new InvalidOperationException("Откройте вкладку «Каналы», войдите в канал и выберите адресата.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(session.Token,operation);
        var ct = linked.Token;
        var selected = await WindowsClipboard.Copy(window, ct);
        var data = selected.Data ?? await Task.Run(() => FileBundle.Pack(selected.Files!, ct), ct);
        ct.ThrowIfCancellationRequested();
        if (data[0] == Content.Text && !confirm($"Канал «{room.Name}» · {to.Name}")) { Say("Отправка отменена."); return false; }
        ct.ThrowIfCancellationRequested();
        if (target != to) throw new InvalidOperationException("Адресат изменился. Повторите отправку.");
        if (data[0] == Content.Files && !to.Files)
            throw new InvalidOperationException("Для передачи файлов обновите ClipLink у получателя и сервер.");
        await connection.ChannelPost("send", room.Seal(to, data), ct,progress);
        ct.ThrowIfCancellationRequested();
        Say($"Отправлено для «{to.Name}» · {DateTime.Now:HH:mm}");
        return true;
    }

    private static string Error(Exception e) => e is HttpRequestException { StatusCode: HttpStatusCode.Conflict }
        ? "Это имя уже занято в канале. Выберите другое." : e is HttpRequestException
        ? "Канал недоступен. Проверьте подключение и доступ устройства." : e.Message;

    private void Reset()
    {
        timer.Stop();
        membership?.Cancel();
        membership?.Dispose();
        membership = null;
        identity?.Dispose();
        identity = null;
        currentInvite = null;
        target = null;
        ack = null;
        seen.Clear();
        recent.Clear();
        members = [];
        Ui.Clear(people);
        picture.Image?.Dispose();
        picture.Image = null;
        picture.Visible = false;
        text.Visible = true;
        text.Clear();
        from.Text = "Входящие";
        incomingFiles = null;
        filePreview.Text = "";
        inboxNote.Text = "";
        address.Text = "Выберите адресата, затем выделите текст или файлы и нажмите Alt+Shift+C.";
        Say("");
        ShowState(false);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { Reset(); timer.Dispose(); }
        base.Dispose(disposing);
    }
}
