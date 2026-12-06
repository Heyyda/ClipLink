using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace ClipLink;

internal sealed class ChannelWindow : Form
{
    private readonly Connection connection;
    private readonly Guid device;
    private readonly Action<string> notify;
    private readonly Func<bool> busy;
    private readonly ComboBox invite = new() { DropDownStyle = ComboBoxStyle.DropDown, MaxLength = 106 };
    private readonly Action<string> remember;
    private string? currentInvite;
    private sealed record SavedRoom(string Code)
    {
        public override string ToString() => Code.Split('#')[0];
    }
    private readonly TextBox alias = new() { Text = Environment.MachineName, MaxLength = 60 };
    private readonly ListBox people = new() { IntegralHeight = false, DisplayMember = nameof(ChannelMember.Name) };
    private readonly Label status = new() { Text = "Вы отключены", AutoEllipsis = true };
    private readonly Label address = new() { Text = "Адресат не выбран", AutoEllipsis = true };
    private readonly Label from = new() { Text = "Входящие", AutoEllipsis = true };
    private readonly TextBox text = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.None };
    private readonly PictureBox picture = new() { SizeMode = PictureBoxSizeMode.Zoom, Visible = false };
    private readonly Button join = new() { Text = "Войти" }, create = new() { Text = "Создать" },
        leave = new() { Text = "Отключиться" }, share = new() { Text = "Приглашение" };
    private readonly TableLayoutPanel grid = new() { Dock = DockStyle.Fill, ColumnCount = 1, Padding = new Padding(14), RowCount = 11 };
    // With server signals the timer only renews membership; older servers need fast polling.
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 15_000 };
    private CancellationTokenSource? membership;
    private ChannelIdentity? identity;
    private ChannelMember? target;
    private Guid? ack;
    private bool polling;
    private bool again;
    private readonly HashSet<Guid> seen = new();
    private readonly Queue<Guid> recent = new();

    internal ChannelWindow(Connection connection, Guid device, Action<string> notify, Func<bool> busy,
        IEnumerable<string> saved, Action<string> remember)
    {
        SuspendLayout();
        this.connection = connection;
        this.device = device;
        this.notify = notify;
        this.busy = busy;
        this.remember = remember;
        foreach (string code in saved) invite.Items.Add(new SavedRoom(code));
        if (invite.Items.Count > 0) invite.SelectedIndex = 0;
        Text = "Каналы · ClipLink";
        AutoScaleDimensions = new SizeF(96,96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = new Font("Segoe UI", 9);
        BackColor = Color.White;
        ClientSize = new Size(460,520);
        MinimumSize = new Size(400,460);
        StartPosition = FormStartPosition.CenterScreen;

        grid.ColumnStyles.Add(new(SizeType.Percent,100));
        void Add(Control c, SizeType sizing, float size)
        {
            int row = grid.RowStyles.Count;
            grid.RowStyles.Add(new(sizing,size));
            c.Dock = DockStyle.Fill;
            grid.Controls.Add(c,0,row);
        }
        status.Font = new Font(Font,FontStyle.Bold);
        status.BackColor = Color.FromArgb(21,66,71);
        status.ForeColor = Color.White;
        status.TextAlign = ContentAlignment.MiddleLeft;
        status.Padding = new Padding(8,0,0,0);
        status.Margin = new Padding(0,0,0,6);
        Add(status,SizeType.Absolute,40);
        Add(new Label { Text = "Название канала или приглашение" },SizeType.Absolute,22);
        Add(invite,SizeType.Absolute,30);
        Add(new Label { Text = "Ваше имя в канале" },SizeType.Absolute,22);
        Add(alias,SizeType.Absolute,30);
        var actions = new FlowLayoutPanel { WrapContents = false, Margin = Padding.Empty };
        foreach (var b in new[]{create,join,share,leave})
        {
            b.AutoSize = true; b.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            b.FlatStyle = FlatStyle.System; actions.Controls.Add(b);
        }
        Add(actions,SizeType.Absolute,36);

        Add(new Label {Text = "Участники · двойной щелчок для выбора"},SizeType.Absolute,22);
        Add(people,SizeType.Percent,37);
        Add(address,SizeType.Absolute,28);
        Add(from,SizeType.Absolute,23);
        var preview = new Panel { BackColor = Color.FromArgb(243,247,247), Padding = new Padding(5) };
        text.BackColor = preview.BackColor;
        text.Dock = picture.Dock = DockStyle.Fill;
        preview.Controls.Add(text); preview.Controls.Add(picture);
        Add(preview,SizeType.Percent,63);
        Controls.Add(grid);
        join.Click += async (_,_) => await Connect(false);
        create.Click += async (_,_) => await Connect(true);
        leave.Click += async (_,_) => await Disconnect();
        share.Click += (_,_) => {
            try { if(currentInvite is null) return; WindowsClipboard.SetPrivateText(currentInvite); status.Text = "Приглашение скопировано. Передайте его лично."; }
            catch (Exception) { status.Text = "Буфер Windows занят. Повторите копирование."; }
        };
        people.MouseDoubleClick += (_,e) => {
            var idx = people.IndexFromPoint(e.Location);
            if (idx >= 0) Choose((ChannelMember)people.Items[idx]);
        };
        people.KeyDown += (_,e) => {
            if(e.KeyCode == Keys.Enter && people.SelectedItem is ChannelMember m) Choose(m);
        };
        timer.Tick += async (_,_) => await Poll();
        FormClosing += (_,e) => {
            if(e.CloseReason != CloseReason.UserClosing) return;
            e.Cancel = true; Hide();
        };
        ControlsState(false);
        ResumeLayout(true);
    }

    private void Choose(ChannelMember m)
    {
        target = m;
        address.Text = $"Alt+Shift+C → {m.Name}";
    }

    private void ControlsState(bool active)
    {
        float scale = IsHandleCreated ? DeviceDpi / 96f : 1f;
        for (int i = 1; i <= 4; i++)
        {
            var field = grid.GetControlFromPosition(0,i);
            if (field != null) field.Visible = !active;
            grid.RowStyles[i].Height = active ? 0 : (i % 2 == 0 ? 30 : 22) * scale;
        }
        invite.Enabled = !active;
        alias.ReadOnly = active;
        join.Visible = create.Visible = !active;
        share.Visible = leave.Visible = active;
    }

    private async Task Connect(bool creating)
    {
        if (membership != null) return;
        var session = membership = new();
        try
        {
            var code = creating ? ChannelIdentity.Invite(invite.Text) :
                invite.SelectedItem is SavedRoom saved && invite.Text == saved.ToString() ? saved.Code : invite.Text;
            var room = identity = new ChannelIdentity(code,device,alias.Text);
            currentInvite = code;
            ControlsState(true);
            status.Text = "Подключение…";
            await connection.ChannelPost("join",room.Join,session.Token);
            if (membership != session) return;
            var known = invite.Items.Cast<SavedRoom>().FirstOrDefault(r => r.Code == code);
            if(known is null)
            {
                known = new SavedRoom(code);
                invite.Items.Insert(0,known);
                remember(code);
            }
            invite.SelectedItem = known;
            status.Text = $"В сети · {room.Name}";
            timer.Interval = connection.Legacy ? 1200 : 15_000;
            timer.Start();
            await Poll();
        }
        catch(Exception e) when (membership == session) { Reset(); status.Text = Error(e); }
        catch(Exception) when (membership != session) { }
    }

    private async Task Disconnect()
    {
        if(identity is not { } room) return;
        var query = new ChannelPoll(room.Join.Room,room.Join.Member.PublicKey,null);
        Reset();
        try { using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            await connection.ChannelPost("leave",query,limit.Token); }
        catch(Exception) { /* The server also expires an abandoned membership. */ }
    }

    // The server signalled a new message or a membership change.
    internal void Poke() => _ = Poll();

    private async Task Poll()
    {
        if(polling) { again = true; return; }
        if(identity is not { } room || membership is not { } session) return;
        polling = true;
        again = false;
        int interval = connection.Legacy ? 1200 : 15_000;
        if(timer.Interval != interval) timer.Interval = interval;
        try
        {
            var state = await connection.ChannelState(new(room.Join.Room,room.Join.Member.PublicKey,ack),session.Token);
            if(membership != session) return;
            var members = state.Members.Where(m=>m.Id != device && room.Valid(m)).OrderBy(m=>m.Name).ToArray();
            if(!people.Items.Cast<ChannelMember>().SequenceEqual(members))
            {
                people.Items.Clear(); people.Items.AddRange(members);
                if(target != null && !members.Contains(target)) { target = null; address.Text = "Адресат вышел из канала"; }
            }
            status.Text = $"В сети · {room.Name} · Участников: {members.Length + 1}";
            if(state.Incoming is not { } msg || busy()) return;
            if(!seen.Contains(msg.Item.Id))
            {
                try { Display(room.Open(msg),msg.From.Name); }
                catch(System.Runtime.InteropServices.ExternalException) { return; }
                catch(Exception) { from.Text = "Не удалось проверить или открыть сообщение"; }
                seen.Add(msg.Item.Id); recent.Enqueue(msg.Item.Id);
                if(recent.Count > 128) seen.Remove(recent.Dequeue());
            }
            ack = msg.Item.Id;
        }
        catch(Exception) when(membership != session) { }
        catch(HttpRequestException e) when(e.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Forbidden)
        { Reset(); status.Text = "Канал отключён. Войдите снова."; }
        catch(Exception e) { status.Text = Error(e); }
        finally { polling = false; }
        if(again && membership != null) await Poll();
    }

    private void Display(byte[] bytes,string sender)
    {
        if(bytes.Length < 1 || bytes.Length > Limits.Content) throw new InvalidDataException();
        if(bytes[0] == 1)
        {
            var value = new UTF8Encoding(false,true).GetString(bytes,1,bytes.Length-1);
            WindowsClipboard.SetPrivateText(value);
            text.MaxLength = Limits.Content;
            text.Text = value;
            picture.Image?.Dispose(); picture.Image = null;
            picture.Visible = false; text.Visible = true;
        }
        else if(bytes[0] == 2)
        {
            var next = WindowsClipboard.ImageFrom(bytes);
            picture.Image?.Dispose(); picture.Image = next;
            text.Clear(); text.Visible = false; picture.Visible = true;
        }
        else throw new InvalidDataException();
        from.Text = $"От «{sender}» · {DateTime.Now:HH:mm}";
        if(!Visible || !ContainsFocus) notify(bytes[0] == 1 ? $"Текст от «{sender}» в буфере Windows." : $"Изображение от «{sender}» в окне канала.");
    }

    internal async Task SendSelection(IntPtr window)
    {
        if(identity is not { } room || membership is not { } session || target is not { } to)
            throw new InvalidOperationException("Войдите в канал и выберите адресата двойным щелчком.");
        var ct = session.Token;
        var data = await WindowsClipboard.Copy(window,ct);
        ct.ThrowIfCancellationRequested();
        await connection.ChannelPost("send",room.Seal(to,data),ct);
        ct.ThrowIfCancellationRequested();
        status.Text = $"Отправлено для «{to.Name}»";
    }

    private static string Error(Exception e) => e is HttpRequestException { StatusCode: HttpStatusCode.Conflict }
        ? "Это имя уже занято в канале. Выберите другое." : e is HttpRequestException
        ? "Канал недоступен. Проверьте подключение и доступ устройства." : e.Message;

    private void Reset()
    {
        timer.Stop(); membership?.Cancel(); membership?.Dispose(); membership = null;
        identity?.Dispose(); identity = null; currentInvite = null; target = null; ack = null; seen.Clear(); recent.Clear();
        people.Items.Clear(); picture.Image?.Dispose(); picture.Image = null; picture.Visible = false;
        text.Visible = true; text.Clear(); from.Text = "Входящие"; address.Text = "Адресат не выбран";
        status.Text = "Вы отключены"; ControlsState(false);
    }

    protected override void Dispose(bool disposing)
    {
        if(disposing) { Reset(); timer.Dispose(); }
        base.Dispose(disposing);
    }
}
