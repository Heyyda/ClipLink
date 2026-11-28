using System.Drawing.Drawing2D;
using System.Drawing.Imaging;

namespace ClipLink;

internal sealed class ScreenSelection : Form
{
    private readonly Bitmap desktop;
    private readonly Point origin;
    private Point anchor;
    private Point end;
    private bool dragged;
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 16 };

    private ScreenSelection(Bitmap desktop, Rectangle bounds, Point start, Keys trigger, CancellationToken ct)
    {
        this.desktop = desktop;
        origin = bounds.Location;
        anchor = end = Relative(start);
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.Manual;
        AutoScaleMode = AutoScaleMode.None;
        Bounds = bounds;
        TopMost = true;
        ShowInTaskbar = false;
        DoubleBuffered = true;
        Cursor = Cursors.Cross;
        MouseDown += (_, e) =>
        {
            if (e.Button == MouseButtons.Right) DialogResult = DialogResult.Cancel;
            if (e.Button == MouseButtons.Left) { dragged = true; anchor = end = e.Location; Invalidate(); }
        };
        MouseMove += (_, e) =>
        {
            if (!dragged || e.Button.HasFlag(MouseButtons.Left)) MoveEnd(e.Location);
        };
        MouseUp += (_, e) => { if (e.Button == MouseButtons.Left) MoveEnd(e.Location); };
        Shown += (_, _) => { Bounds = bounds; timer.Start(); };
        timer.Tick += (_, _) =>
        {
            if (ct.IsCancellationRequested || WindowsClipboard.IsDown(Keys.Escape)) DialogResult = DialogResult.Cancel;
            else if (!WindowsClipboard.IsDown(Keys.Menu) || !WindowsClipboard.IsDown(trigger))
            {
                if (!dragged || MouseButtons.HasFlag(MouseButtons.Left)) MoveEnd(Relative(MousePosition));
                DialogResult = Area.Width > 0 && Area.Height > 0 ? DialogResult.OK : DialogResult.Cancel;
            }
        };
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if ((keyData & Keys.KeyCode) != Keys.Escape) return base.ProcessCmdKey(ref msg, keyData);
        DialogResult = DialogResult.Cancel;
        return true;
    }

    private Point Relative(Point screen) => new(screen.X - origin.X, screen.Y - origin.Y);
    private Rectangle Area => Rectangle.Intersect(new Rectangle(Point.Empty, desktop.Size),
        Rectangle.FromLTRB(Math.Min(anchor.X, end.X), Math.Min(anchor.Y, end.Y),
            Math.Max(anchor.X, end.X), Math.Max(anchor.Y, end.Y)));

    private void MoveEnd(Point point)
    {
        if (end == point) return;
        end = point;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.DrawImageUnscaled(desktop, 0, 0);
        using var shade = new SolidBrush(Color.FromArgb(100, Color.Black));
        var area = Area;
        using var outside = new Region(ClientRectangle);
        if (area.Width > 0 && area.Height > 0) outside.Exclude(area);
        g.FillRegion(shade, outside);
        if (area.Width > 0 && area.Height > 0)
        {
            using var border = new Pen(Color.White) { DashStyle = DashStyle.Dash };
            g.DrawRectangle(border, area.X, area.Y, area.Width - 1, area.Height - 1);
        }
    }

    internal static Bitmap? SelectArea(Keys trigger, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var start = MousePosition;
        var bounds = SystemInformation.VirtualScreen;
        using var desktop = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppRgb);
        using (var graphics = Graphics.FromImage(desktop))
            graphics.CopyFromScreen(bounds.Location, Point.Empty, bounds.Size);
        using var overlay = new ScreenSelection(desktop, bounds, start, trigger, ct);
        if (overlay.ShowDialog() != DialogResult.OK) return null;
        WindowsClipboard.ValidateDimensions(overlay.Area.Width, overlay.Area.Height);
        return desktop.Clone(overlay.Area, PixelFormat.Format32bppRgb);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) timer.Dispose();
        base.Dispose(disposing);
    }
}
