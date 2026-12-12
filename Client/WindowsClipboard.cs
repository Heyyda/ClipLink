using System.Buffers.Binary;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;

namespace ClipLink;

sealed class Hotkeys : NativeWindow, IDisposable
{
    private const int HotkeyMessage = 0x0312;
    private const uint AltWithoutRepeat = 0x4001;
    public event Action<int>? Pressed;

    public Hotkeys() => CreateHandle(new CreateParams { Parent = new IntPtr(-3) });

    public bool Bind(int id, Keys key)
    {
        UnregisterHotKey(Handle, id);
        return RegisterHotKey(Handle, id, AltWithoutRepeat | (id == 4 ? 4u : 0u), (uint)key);
    }

    public void Clear()
    {
        if (Handle == IntPtr.Zero) return;
        UnregisterHotKey(Handle, 1);
        UnregisterHotKey(Handle, 2);
        UnregisterHotKey(Handle, 3);
        UnregisterHotKey(Handle, 4);
    }

    protected override void WndProc(ref Message message)
    {
        if (message.Msg == HotkeyMessage) Pressed?.Invoke(message.WParam.ToInt32());
        else base.WndProc(ref message);
    }

    public void Dispose()
    {
        if (Handle == IntPtr.Zero) return;
        Clear();
        DestroyHandle();
    }

    [DllImport("user32.dll")] private static extern bool RegisterHotKey(IntPtr window, int id, uint mods, uint key);
    [DllImport("user32.dll")] private static extern bool UnregisterHotKey(IntPtr window, int id);
}

static class WindowsClipboard
{
    internal sealed record Selection(byte[]? Data, string[]? Files);
    public static async Task<Selection> Copy(IntPtr target, CancellationToken ct)
    {
        await WaitForAltRelease(ct);
        var sequence = GetClipboardSequenceNumber();
        if (!Shortcut(target, Keys.C)) throw new InvalidOperationException("Окно не приняло команду копирования.");
        for (var attempt = 0; attempt < 40; attempt++)
        {
            await Task.Delay(20, ct);
            if (GetForegroundWindow() != target) break;
            if (GetClipboardSequenceNumber() == sequence) continue;
            try
            {
                var copied = GetClipboardSequenceNumber();
                if (Clipboard.ContainsFileDropList())
                {
                    var paths = Clipboard.GetFileDropList().Cast<string>().Take(FileBundle.MaxEntries + 1).ToArray();
                    if (GetClipboardSequenceNumber() != copied || GetForegroundWindow() != target) break;
                    return new(null,paths);
                }
                var (result, image) = Read();
                if (GetClipboardSequenceNumber() != copied) { image?.Dispose(); break; }
                if (result is not null) return new(result,null);
                // Encoding a large bitmap takes a while; the window stays responsive meanwhile.
                using (image) return new(await Task.Run(() => EncodeImage(image!), ct),null);
            }
            catch (ExternalException) { }
        }
        throw new InvalidOperationException("Выделение не скопировалось.");
    }

    private static bool saving;
    internal static async Task<string> SaveFiles(byte[] data, IWin32Window? owner, CancellationToken ct)
    {
        if (saving) return "Сохранение уже выполняется.";
        saving = true;
        try
        {
            ct.ThrowIfCancellationRequested();
            using var dialog = new FolderBrowserDialog
            {
                Description = "Выберите папку для нового каталога ClipLink",
                UseDescriptionForTitle = true
            };
            if (dialog.ShowDialog(owner) != DialogResult.OK) return "Сохранение отменено.";
            var path = dialog.SelectedPath;
            var result = await Task.Run(() => FileBundle.Save(data, path, ct), ct);
            return "Сохранено в " + result;
        }
        finally { saving = false; }
    }

    public static async Task<bool> Paste(IntPtr target, byte[] content, CancellationToken ct)
    {
        await WaitForAltRelease(ct);
        if (target == IntPtr.Zero || GetForegroundWindow() != target)
            throw new InvalidOperationException("Активное окно сменилось. Нажмите вставку ещё раз.");
        Put(content);
        return Shortcut(target, Keys.V);
    }

    // Places a received fragment in the Windows clipboard without pasting it.
    public static void Put(byte[] content)
    {
        var data = new DataObject();
        using var image = content[0] == 2 ? ImageFrom(content) : null;
        if (image is not null) data.SetImage(image);
        else if (content[0] == 1) data.SetText(new UTF8Encoding(false, true).GetString(content.AsSpan(1)));
        else throw new InvalidOperationException("Этот формат не поддерживается.");
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[4]));
        Clipboard.SetDataObject(data, true, 5, 20);
    }

    // Returns ready bytes, or a bitmap that still needs encoding.
    private static (byte[]? Bytes, Image? Image) Read()
    {
        if (Clipboard.ContainsImage())
        {
            // Browsers, Office and the snipping tool already publish PNG: send it as is.
            if (ClipboardPng() is { } png) return (png, null);
            var image = Clipboard.GetImage();
            if (image is null) throw new InvalidOperationException("Изображение недоступно.");
            return (null, image);
        }
        if (Clipboard.ContainsText())
        {
            var text = Clipboard.GetText();
            var count = Encoding.UTF8.GetByteCount(text);
            if (count >= Limits.Content) throw new InvalidOperationException("Текст больше 8 МиБ.");
            var result = new byte[count + 1];
            result[0] = 1;
            Encoding.UTF8.GetBytes(text, result.AsSpan(1));
            return (result, null);
        }
        throw new InvalidOperationException("Можно отправить обычный текст или изображение из буфера.");
    }

    internal static async Task<byte[]> CaptureImage(Image image)
    {
        ValidateDimensions(image.Width, image.Height);
        var data = new DataObject();
        data.SetImage(image);
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[4]));
        // Copying renders the bitmap into the clipboard, so encoding may continue on another thread.
        Clipboard.SetDataObject(data, true, 5, 20);
        return await Task.Run(() => EncodeImage(image));
    }

    private static byte[]? ClipboardPng()
    {
        try
        {
            if (Clipboard.GetDataObject()?.GetData("PNG") is not MemoryStream stream ||
                stream.Length is < 33 or >= Limits.Content) return null;
            var result = new byte[stream.Length + 1];
            result[0] = 2;
            stream.Position = 0;
            stream.ReadExactly(result, 1, (int)stream.Length);
            if (!result.AsSpan(1, 8).SequenceEqual(new byte[] {137, 80, 78, 71, 13, 10, 26, 10}) ||
                !result.AsSpan(13, 4).SequenceEqual("IHDR"u8)) return null;
            ValidateDimensions(BinaryPrimitives.ReadInt32BigEndian(result.AsSpan(17)),
                BinaryPrimitives.ReadInt32BigEndian(result.AsSpan(21)));
            return result;
        }
        catch (Exception e) when (e is ExternalException or InvalidOperationException or IOException) { return null; }
    }

    private static byte[] EncodeImage(Image image)
    {
        ValidateDimensions(image.Width, image.Height);
        using var stream = new MemoryStream();
        stream.WriteByte(2);
        image.Save(stream, ImageFormat.Png);
        if (stream.Length > Limits.Content) throw new InvalidOperationException("Изображение больше 8 МиБ.");
        return stream.ToArray();
    }

    internal static bool IsDown(Keys key) => (GetAsyncKeyState((int)key) & 0x8000) != 0;

    internal static void SetPrivateText(string value)
    {
        var data = new DataObject();
        data.SetText(value);
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[4]));
        Clipboard.SetDataObject(data, true, 5, 20);
    }

    internal static Bitmap ImageFrom(byte[] content)
    {
        if (content.Length < 25 || !content.AsSpan(1, 8).SequenceEqual(new byte[] {137, 80, 78, 71, 13, 10, 26, 10}) ||
            !content.AsSpan(13, 4).SequenceEqual("IHDR"u8))
            throw new InvalidOperationException("Ожидалось изображение PNG.");
        ValidateDimensions(BinaryPrimitives.ReadInt32BigEndian(content.AsSpan(17)),
            BinaryPrimitives.ReadInt32BigEndian(content.AsSpan(21)));
        using var stream = new MemoryStream(content, 1, content.Length - 1);
        using var image = Image.FromStream(stream, false, true);
        return new Bitmap(image);
    }

    internal static void ValidateDimensions(int width, int height)
    {
        if (width <= 0 || height <= 0 || (long)width * height > 24_000_000)
            throw new InvalidOperationException("Изображение должно быть не больше 24 мегапикселей.");
    }

    private static async Task WaitForAltRelease(CancellationToken ct)
    {
        for (var attempt = 0; attempt < 100; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            if (!IsDown(Keys.Menu) && !IsDown(Keys.ShiftKey)) return;
            await Task.Delay(15, ct);
        }
        throw new InvalidOperationException("Отпустите клавишу Alt и повторите.");
    }

    private static bool Shortcut(IntPtr target, Keys key)
    {
        if (target == IntPtr.Zero || target != GetForegroundWindow() ||
            new[] {0x10, 0x11, 0x12, 0x5B, 0x5C}.Any(modifier => (GetAsyncKeyState(modifier) & 0x8000) != 0))
            return false;
        Input[] input = [Key(Keys.ControlKey, 0), Key(key, 0), Key(key, 2), Key(Keys.ControlKey, 2)];
        return SendInput((uint)input.Length, input, Marshal.SizeOf<Input>()) == input.Length;
    }

    private static Input Key(Keys key, uint flags) =>
        new() { Type = 1, Data = new() { Keyboard = new() { VirtualKey = (ushort)key, Flags = flags } } };

    [StructLayout(LayoutKind.Sequential)] private struct Input { public uint Type; public InputData Data; }
    [StructLayout(LayoutKind.Explicit)] private struct InputData
    {
        [FieldOffset(0)] public KeyboardInput Keyboard;
        [FieldOffset(0)] public MouseInput Mouse;
    }
    [StructLayout(LayoutKind.Sequential)] private struct KeyboardInput
    {
        public ushort VirtualKey, ScanCode;
        public uint Flags, Time;
        public UIntPtr Extra;
    }
    [StructLayout(LayoutKind.Sequential)] private struct MouseInput
    {
        public int X, Y;
        public uint MouseData, Flags, Time;
        public UIntPtr Extra;
    }

    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] private static extern short GetAsyncKeyState(int key);
    [DllImport("user32.dll")] private static extern uint SendInput(uint count, Input[] input, int size);
}
