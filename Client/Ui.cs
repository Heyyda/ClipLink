using System.Drawing.Drawing2D;
using System.Globalization;

namespace ClipLink;

static class Theme
{
    public static readonly bool Dark = ReadDark();
    private static bool ReadDark()
    {
        try { return Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\ClipLink","Dark",0) is 1; }
        catch { return false; }
    }
    public static readonly Color Surface = Dark ? Color.FromArgb(34,48,52) : Color.White;
    public static readonly Color Back = Dark ? Color.FromArgb(21,32,35) : Color.FromArgb(240, 245, 245);
    public static readonly Color Strip = Dark ? Color.FromArgb(30,44,48) : Color.FromArgb(227, 236, 236);
    public static readonly Color Ink = Dark ? Color.FromArgb(232,245,242) : Color.FromArgb(28, 52, 56);
    public static readonly Color Muted = Dark ? Color.FromArgb(177,201,203) : Color.FromArgb(78, 102, 105);
    public static readonly Color Header = Color.FromArgb(21, 66, 71);
    public static readonly Color Accent = Color.FromArgb(22, 103, 95);
    public static readonly Color AccentSoft = Dark ? Color.FromArgb(25,74,68) : Color.FromArgb(221, 241, 235);
    public static readonly Color AccentInk = Dark ? Color.FromArgb(166,239,216) : Color.FromArgb(15, 79, 71);
    public static readonly Color Line = Dark ? Color.FromArgb(63,85,89) : Color.FromArgb(211, 222, 222);
    public static readonly Color Calm = Dark ? Color.FromArgb(43,60,66) : Color.FromArgb(230, 235, 235);
    public static readonly Color CalmInk = Dark ? Color.FromArgb(210,226,229) : Color.FromArgb(62, 83, 85);
    public static readonly Color Warm = Dark ? Color.FromArgb(70,50,40) : Color.FromArgb(255, 248, 238);
    public static readonly Color WarmLine = Color.FromArgb(232, 207, 168);
    public static readonly Color Danger = Dark ? Color.FromArgb(255,184,141) : Color.FromArgb(138, 74, 18);
    public static readonly Color DangerLine = Color.FromArgb(217, 185, 160);
    public static readonly Color Warning = Color.FromArgb(201, 119, 46);
    public static readonly Color Online = Color.FromArgb(30, 142, 110);
    public static readonly Color Live = Color.FromArgb(95, 212, 180);
    public static readonly Color Offline = Color.FromArgb(167, 180, 181);
    public static readonly Color Quote = Dark ? Color.FromArgb(25,38,42) : Color.FromArgb(245, 248, 248);
}

enum Look { Primary, Secondary, Danger, Ghost, Key }

static class Ui
{
    private const string WrapTag = "wrap";
    private static readonly Dictionary<(float, FontStyle, string), Font> Fonts = new();
    private static readonly CultureInfo Russian = CultureInfo.GetCultureInfo("ru-RU");

    public static Font Font(float size, FontStyle style = FontStyle.Regular, string family = "Segoe UI")
    {
        if (!Fonts.TryGetValue((size, style, family), out var font))
            Fonts[(size, style, family)] = font = new Font(family, size, style);
        return font;
    }

    public static Label Text(string text, float size = 9f, FontStyle style = FontStyle.Regular, Color? color = null, bool wrap = false) => new()
    {
        Text = text, AutoSize = true, UseMnemonic = false, Font = Font(size, style), ForeColor = color ?? Theme.Ink,
        Margin = new Padding(0, 2, 0, 2), Anchor = AnchorStyles.Left, Tag = wrap ? WrapTag : null
    };

    public static TextBox Input(string text, string name) => new()
    {
        Text = text, AccessibleName = name, BackColor = Theme.Quote, ForeColor = Theme.Ink, Anchor = AnchorStyles.Left | AnchorStyles.Right,
        Font = Font(10f), Margin = new Padding(0, 2, 0, 8)
    };

    public static Button Action(string text, Look look)
    {
        var button = new Button
        {
            Text = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlatStyle = FlatStyle.Flat,
            Cursor = Cursors.Hand, Margin = new Padding(0, 2, 6, 2), Padding = new Padding(8, 2, 8, 2),
            MinimumSize = new Size(0, 32), UseVisualStyleBackColor = false, UseMnemonic = false
        };
        Style(button, look);
        return button;
    }

    public static void Style(Button button, Look look)
    {
        var (back, fore, border, hover) = look switch
        {
            Look.Primary => (Theme.Accent, Color.White, Theme.Accent, Color.FromArgb(14, 85, 78)),
            Look.Danger => (Theme.Surface, Theme.Danger, Theme.DangerLine, Theme.Warm),
            Look.Ghost => (Theme.Header, Color.White, Color.FromArgb(78, 123, 128), Color.FromArgb(32, 88, 94)),
            Look.Key => (Theme.Quote, Theme.Ink, Color.FromArgb(195, 210, 210), Theme.Calm),
            _ => (Theme.Surface, Theme.Dark ? Theme.AccentInk : Theme.Accent, Color.FromArgb(184, 207, 203), Theme.Calm)
        };
        button.BackColor = back;
        button.ForeColor = fore;
        button.FlatAppearance.BorderColor = border;
        button.FlatAppearance.BorderSize = 1;
        button.FlatAppearance.MouseOverBackColor = hover;
        button.FlatAppearance.MouseDownBackColor = hover;
    }

    // One row: the cell at fillIndex takes the spare width, the others keep their natural size.
    public static TableLayoutPanel Row(int fillIndex, params Control[] cells)
    {
        var row = Table(cells.Length);
        for (int i = 0; i < cells.Length; i++)
        {
            row.ColumnStyles.Add(i == fillIndex ? new ColumnStyle(SizeType.Percent, 100) : new ColumnStyle(SizeType.AutoSize));
            if (i == fillIndex && cells[i] is not Label) cells[i].Anchor = AnchorStyles.Left | AnchorStyles.Right;
            else if (i == fillIndex) cells[i].Anchor = AnchorStyles.Left;
            else cells[i].Anchor = AnchorStyles.None;
            row.Controls.Add(cells[i], i, 0);
        }
        return row;
    }

    // Buttons of equal width.
    public static TableLayoutPanel Split(params Control[] cells)
    {
        var row = Table(cells.Length);
        for (int i = 0; i < cells.Length; i++)
        {
            row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f / cells.Length));
            cells[i].Dock = DockStyle.Fill;
            cells[i].Margin = new Padding(0, 2, i == cells.Length - 1 ? 0 : 8, 2);
            row.Controls.Add(cells[i], i, 0);
        }
        return row;
    }

    public static TableLayoutPanel Stack(params Control[] items)
    {
        var stack = Table(1);
        stack.RowCount = 0;
        stack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (var item in items) Append(stack, item);
        return stack;
    }

    // Puts a control into the next row of a one-column table. Explicit cells keep the order
    // when rows are hidden and shown again; automatic placement may reshuffle them.
    public static T Append<T>(TableLayoutPanel table, T control) where T : Control
    {
        int row = table.Controls.Count;
        table.RowCount = row + 1;
        while (table.RowStyles.Count < table.RowCount) table.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        table.Controls.Add(control, 0, row);
        return control;
    }

    private static TableLayoutPanel Table(int columns) => new()
    {
        AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = columns, RowCount = 1,
        Margin = new Padding(0, 2, 0, 2), Padding = Padding.Empty, Anchor = AnchorStyles.Left | AnchorStyles.Right,
        GrowStyle = TableLayoutPanelGrowStyle.AddRows
    };

    // Controls made after the window has scaled itself are sized for 96 DPI.
    public static T Scaled<T>(T control, Control host) where T : Control
    {
        float factor = host.DeviceDpi / 96f;
        if (Math.Abs(factor - 1) > 0.01f) control.Scale(new SizeF(factor, factor));
        return control;
    }

    // Labels marked for wrapping get the width that their cards leave them.
    public static void FitLabels(Control root)
    {
        foreach (Control child in root.Controls) FitLabels(child, root);
    }

    private static void FitLabels(Control control, Control root)
    {
        if (control is Label { Tag: WrapTag } label)
        {
            int width = root.ClientSize.Width - root.Padding.Horizontal;
            for (Control? c = label; c != null && c != root; c = c.Parent)
                width -= c.Margin.Horizontal + (c == label ? 0 : c.Padding.Horizontal);
            label.MaximumSize = new Size(Math.Max(80, width), 0);
        }
        foreach (Control child in control.Controls) FitLabels(child, root);
    }

    public static void Clear(Control container)
    {
        container.SuspendLayout();
        while (container.Controls.Count > 0)
        {
            var child = container.Controls[0];
            container.Controls.RemoveAt(0);
            child.Dispose();
        }
        if (container is TableLayoutPanel table)
        {
            table.RowStyles.Clear();
            table.RowCount = 0;
        }
        container.ResumeLayout();
    }

    public static string Size(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} Б",
        < 1024 * 1024 => (bytes / 1024d).ToString("0.#", Russian) + " КБ",
        _ => (bytes / 1048576d).ToString("0.#", Russian) + " МБ"
    };

    public static GraphicsPath Rounded(RectangleF bounds, float radius)
    {
        var path = new GraphicsPath();
        float d = Math.Min(radius * 2, Math.Min(bounds.Width, bounds.Height));
        if (d <= 1) { path.AddRectangle(bounds); return path; }
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
}

// A scrolling tab page: cards stack from the top and stretch to the window width.
sealed class Page : Panel
{
    public readonly TableLayoutPanel Body = new()
    {
        ColumnCount = 1, Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
        Padding = new Padding(14, 12, 14, 12), GrowStyle = TableLayoutPanelGrowStyle.AddRows, RowCount = 0
    };

    public Page()
    {
        Dock = DockStyle.Fill;
        AutoScroll = true;
        Body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        Controls.Add(Body);
        ClientSizeChanged += (_, _) => Fit();
    }

    public T Add<T>(T control) where T : Control
    {
        if (control.Tag is not "wrap") control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        return Ui.Append(Body, control);
    }

    public void Fit() => Ui.FitLabels(Body);
}

// A white panel with rounded corners; children inherit its colour.
sealed class Card : TableLayoutPanel
{
    private Color border = Theme.Line;

    public Card(Color? fill = null, Color? line = null)
    {
        ColumnCount = 1;
        RowCount = 0;
        ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        GrowStyle = TableLayoutPanelGrowStyle.AddRows;
        Padding = new Padding(12, 10, 12, 10);
        Margin = new Padding(0, 0, 0, 10);
        Anchor = AnchorStyles.Left | AnchorStyles.Right;
        BackColor = fill ?? Theme.Surface;
        border = line ?? Theme.Line;
        DoubleBuffered = true;
        SetStyle(ControlStyles.ResizeRedraw, true);
    }

    public void Recolor(Color fill, Color line)
    {
        BackColor = fill;
        border = line;
        Invalidate();
    }

    public void AddItems(params Control[] items)
    {
        foreach (var item in items)
        {
            if (item.Tag is not "wrap" && item is not Label) item.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            Ui.Append(this, item);
        }
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent?.BackColor ?? Theme.Back);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        float radius = 8 * DeviceDpi / 96f;
        using var path = Ui.Rounded(new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f), radius);
        using var fill = new SolidBrush(BackColor);
        using var pen = new Pen(border);
        e.Graphics.FillPath(fill, path);
        e.Graphics.DrawPath(pen, path);
    }
}

// Coloured circle with an optional letter: device status, channel member, journal direction.
sealed class Badge : Control
{
    private Color fill;

    public Badge(Color fill, string text = "", int size = 10)
    {
        this.fill = fill;
        Text = text;
        Size = new Size(size, size);
        Margin = new Padding(0, 0, 10, 0);
        Font = Ui.Font(size > 20 ? 10f : 8f, FontStyle.Bold);
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
            ControlStyles.ResizeRedraw, true);
        TabStop = false;
    }

    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    public Color Fill { get => fill; set { fill = value; Invalidate(); } }

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent?.BackColor ?? BackColor);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var brush = new SolidBrush(fill);
        e.Graphics.FillEllipse(brush, 0, 0, Width - 1, Height - 1);
        if (Text.Length > 0)
            TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, ForeColor,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
    }
}

// On/off switch; keyboard and screen readers treat it as a check box.
sealed class Toggle : CheckBox
{
    public Toggle(string name)
    {
        AccessibleName = name;
        AutoSize = false;
        Size = new Size(44, 24);
        Cursor = Cursors.Hand;
        Margin = new Padding(8, 2, 0, 2);
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
            ControlStyles.ResizeRedraw, true);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(Parent?.BackColor ?? Color.White);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var track = new RectangleF(1, 1, Width - 3, Height - 3);
        using (var path = Ui.Rounded(track, track.Height / 2))
        using (var brush = new SolidBrush(Checked ? Theme.Accent : Color.FromArgb(183, 196, 197)))
            g.FillPath(brush, path);
        float knob = track.Height - 4;
        float x = Checked ? track.Right - knob - 2 : track.X + 2;
        g.FillEllipse(Brushes.White, x, track.Y + 2, knob, knob);
        if (Focused && ShowFocusCues)
        {
            using var pen = new Pen(Theme.Header) { DashStyle = DashStyle.Dot };
            using var outline = Ui.Rounded(new RectangleF(0, 0, Width - 1, Height - 1), Height / 2f);
            g.DrawPath(pen, outline);
        }
    }
}

// Thin progress line: a running segment while busy, then a full bar in the result colour.
sealed class Meter : Control
{
    private readonly System.Windows.Forms.Timer animation = new() { Interval = 30 };
    private bool busy;
    private float value;
    private int phase;
    private Color bar = Theme.Accent;

    public Meter()
    {
        Height = 6;
        Margin = new Padding(0, 6, 0, 6);
        TabStop = false;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
            ControlStyles.ResizeRedraw, true);
        animation.Tick += (_, _) => { phase = (phase + 3) % 130; Invalidate(); };
    }

    public void Run()
    {
        busy = true;
        bar = Theme.Accent;
        phase = 0;
        animation.Start();
        Invalidate();
    }

    public void Finish(float fraction, Color color)
    {
        busy = false;
        animation.Stop();
        value = fraction;
        bar = color;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(Parent?.BackColor ?? Color.White);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var track = new RectangleF(0, 0, Width - 1, Height - 1);
        using (var path = Ui.Rounded(track, track.Height / 2))
        using (var brush = new SolidBrush(Theme.Strip))
            g.FillPath(brush, path);
        RectangleF filled = busy
            ? new RectangleF(track.Width * (phase - 30) / 100f, 0, track.Width * 0.3f, track.Height)
            : new RectangleF(0, 0, track.Width * value, track.Height);
        filled.Intersect(track);
        if (filled.Width < 1) return;
        using var part = Ui.Rounded(filled, filled.Height / 2);
        using var fill = new SolidBrush(bar);
        g.FillPath(fill, part);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) animation.Dispose();
        base.Dispose(disposing);
    }
}
