using System.IO.Compression;

namespace ClipLink;

// The first byte of decrypted content names its format. Compressed text is sent only to
// devices that announced protocol 2, and receivers turn it back into plain text at once.
static class Content
{
    public const byte Text = 1;
    public const byte Png = 2;
    public const byte CompressedText = 3;
    public const byte Files = 4;
    public static string Kind(byte[] data) => data[0] switch
    {
        Png => "Изображение", Files => "Файлы", _ => "Текст"
    };
    private const int MinimumCompressed = 1024;

    public static byte[] Pack(byte[] content, bool compress)
    {
        if (!compress || content.Length < MinimumCompressed || content[0] != Text) return content;
        var output = new byte[1 + BrotliEncoder.GetMaxCompressedLength(content.Length - 1)];
        // Quality 4 compresses text several times at hundreds of megabytes per second.
        if (!BrotliEncoder.TryCompress(content.AsSpan(1), output.AsSpan(1), out int written, 4, 22) ||
            written + 1 > content.Length * 9L / 10)
            return content;
        output[0] = CompressedText;
        return output[..(written + 1)];
    }

    public static byte[] Unpack(byte[] content)
    {
        if (content.Length == 0 || content[0] is not (Text or Png or CompressedText or Files))
            throw new InvalidDataException("Неизвестный формат фрагмента.");
        if (content[0] == Files) _ = FileBundle.Preview(content);
        if (content[0] != CompressedText) return content;
        using var input = new MemoryStream(content, 1, content.Length - 1, false);
        using var brotli = new BrotliStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream(Math.Min(Limits.Content, content.Length * 4));
        output.WriteByte(Text);
        var buffer = new byte[81920];
        int read;
        while ((read = brotli.Read(buffer)) > 0)
        {
            if (output.Length + read > Limits.Content) throw new InvalidDataException("Текст больше 8 МиБ.");
            output.Write(buffer, 0, read);
        }
        return output.ToArray();
    }
}
