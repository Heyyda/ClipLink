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
    public static async Task<byte[]> Copy(IntPtr target, CancellationToken ct)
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
                var result = Read();
                if (GetClipboardSequenceNumber() == copied) return result;
                break;
            }
            catch (ExternalException) { }
        }
        throw new InvalidOperationException("Выделение не скопировалось.");
    }

    public static async Task<bool> Paste(IntPtr target, byte[] content, CancellationToken ct)
    {
        await WaitForAltRelease(ct);
        if (target == IntPtr.Zero || GetForegroundWindow() != target)
            throw new InvalidOperationException("Активное окно сменилось. Нажмите вставку ещё раз.");
        var data = new DataObject();
        using var image = content[0] == 2 ? ImageFrom(content) : null;
        if (image is not null) data.SetImage(image);
        else if (content[0] == 1) data.SetText(new UTF8Encoding(false, true).GetString(content.AsSpan(1)));
        else throw new InvalidOperationException("Этот формат не поддерживается.");
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[4]));
        Clipboard.SetDataObject(data, true, 5, 20);
        return Shortcut(target, Keys.V);
    }

    private static byte[] Read()
    {
        if (Clipboard.ContainsImage())
        {
            using var image = Clipboard.GetImage();
            if (image is null) throw new InvalidOperationException("Изображение недоступно.");
            return EncodeImage(image);
        }
        if (Clipboard.ContainsText())
        {
            var text = Clipboard.GetText();
            var count = Encoding.UTF8.GetByteCount(text);
            if (count >= Limits.Content) throw new InvalidOperationException("Текст больше 8 МиБ.");
            var result = new byte[count + 1];
            result[0] = 1;
            Encoding.UTF8.GetBytes(text, result.AsSpan(1));
            return result;
        }
        throw new InvalidOperationException("Можно отправить обычный текст или изображение из буфера.");
    }

    internal static byte[] CaptureImage(Image image)
    {
        var bytes = EncodeImage(image);
        var data = new DataObject();
        data.SetImage(image);
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[4]));
        Clipboard.SetDataObject(data, true, 5, 20);
        return bytes;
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
