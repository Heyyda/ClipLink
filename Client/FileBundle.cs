using System.IO.Compression;
using System.Text;

namespace ClipLink;

// The table contains one basename per entry and a reference to a previous directory.
// No source paths, symlinks, NTFS streams or file attributes cross the wire.
internal static class FileBundle
{
    internal const int MaxEntries = 512;
    internal const int MaxBytes = 64 * 1024 * 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private sealed record Entry(int Parent, string Name, int Size, string Path, int Depth);
    private const string TooLarge = "После упаковки фрагмент больше 8 МиБ. Выберите меньше файлов.";
    private const string Invalid = "Некорректный набор файлов.";
    private static readonly char[] InvalidChars = ['\\','/',':','*','?','"','<','>','|'];

    private static Entry Add(List<Entry> entries, HashSet<string> paths, int parent, string name, int size, ref int total)
    {
        if (entries.Count >= MaxEntries) throw new InvalidDataException("Не больше 512 файлов и папок за раз.");
        if (parent < -1 || parent >= entries.Count || parent >= 0 && entries[parent].Size != -1 ||
            size < -1 || name.Length is 0 or > 255 || name.EndsWith('.') || name.EndsWith(' ') ||
            name.IndexOfAny(InvalidChars) >= 0 || name.Any(c => char.IsControl(c) || c is >= '\u202a' and <= '\u202e' or >= '\u2066' and <= '\u2069'))
            throw new InvalidDataException(Invalid);
        string stem = name.Split('.')[0].TrimEnd().ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
            stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && "0123456789¹²³".Contains(stem[3]))
            throw new InvalidDataException("Недопустимое имя файла Windows.");
        if (size > MaxBytes - total) throw new InvalidDataException("До упаковки допускается не больше 64 МиБ.");
        total += Math.Max(size, 0);
        var path = parent < 0 ? name : Path.Combine(entries[parent].Path, name);
        int depth = parent < 0 ? 1 : entries[parent].Depth + 1;
        if (depth > 32 || path.Length > 2048) throw new InvalidDataException("Слишком глубокая вложенность папок.");
        if (!paths.Add(path)) throw new InvalidDataException("В выборе есть одинаковые имена. Отправьте их отдельно.");
        var entry = new Entry(parent, name, size, path, depth);
        entries.Add(entry);
        return entry;
    }

    internal static void ValidateName(string name)
    {
        int total = 0;
        Add([], new(StringComparer.OrdinalIgnoreCase), -1, name, 0, ref total);
    }

    internal static byte[] Pack(IEnumerable<string> selected, CancellationToken ct)
    {
        var sources = new List<string>();
        var entries = new List<Entry>();
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int total = 0;
        void Visit(string source, int parent)
        {
            ct.ThrowIfCancellationRequested();
            var attr = File.GetAttributes(source);
            if ((attr & (FileAttributes.ReparsePoint | FileAttributes.Device | FileAttributes.Offline)) != 0)
                throw new InvalidDataException("Ссылки, устройства и недоступные облачные файлы не поддерживаются.");
            bool folder = attr.HasFlag(FileAttributes.Directory);
            long length = folder ? -1 : new FileInfo(source).Length;
            if (length > MaxBytes) throw new InvalidDataException("Файл больше 64 МиБ.");
            int index = entries.Count;
            Add(entries, paths, parent, Path.GetFileName(source), (int)length, ref total);
            sources.Add(source);
            if (folder)
                foreach (var child in Directory.EnumerateFileSystemEntries(source)) Visit(child, index);
        }

        foreach (var source in selected)
        {
            if (!Path.IsPathFullyQualified(source) || source.StartsWith(@"\\", StringComparison.Ordinal))
                throw new InvalidDataException("Выберите локальные файлы в Проводнике.");
            Visit(Path.TrimEndingDirectorySeparator(source), -1);
        }
        if (entries.Count == 0) throw new InvalidDataException("Нет выбранных файлов.");
        using var output = new MemoryStream();
        using var table = new BinaryWriter(output, Utf8, true);
        table.Write(Content.Files);
        table.Write(entries.Count);
        foreach (var entry in entries)
        {
            table.Write(entry.Parent);
            table.Write(entry.Size);
            var bytes = Utf8.GetBytes(entry.Name);
            table.Write((ushort)bytes.Length);
            table.Write(bytes);
        }
        byte[] buffer = new byte[65536];
        using (var packed = new BrotliStream(output, CompressionLevel.Fastest, true))
        {
            for (int i = 0; i < entries.Count; i++)
            {
                if (entries[i].Size < 0) continue;
                ct.ThrowIfCancellationRequested();
                if (File.GetAttributes(sources[i]).HasFlag(FileAttributes.ReparsePoint))
                    throw new InvalidDataException("Файл заменён ссылкой.");
                using var input = new FileStream(sources[i], FileMode.Open, FileAccess.Read, FileShare.Read);
                if (input.Length != entries[i].Size) throw new IOException("Файл изменился во время отправки.");
                int n;
                while ((n = input.Read(buffer)) > 0)
                {
                    ct.ThrowIfCancellationRequested();
                    packed.Write(buffer, 0, n);
                    if (output.Length > Limits.Content) throw new InvalidDataException(TooLarge);
                }
            }
        }
        if (output.Length > Limits.Content) throw new InvalidDataException(TooLarge);
        return output.ToArray();
    }

    private static List<Entry> ReadTable(MemoryStream data, out int total)
    {
        total = 0;
        using var reader = new BinaryReader(data, Utf8, true);
        if (data.Length > Limits.Content || reader.ReadByte() != Content.Files) throw new InvalidDataException(Invalid);
        int count = reader.ReadInt32();
        if (count is < 1 or > MaxEntries) throw new InvalidDataException(Invalid);
        var entries = new List<Entry>();
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < count; i++)
        {
            int parent = reader.ReadInt32(), size = reader.ReadInt32(), n = reader.ReadUInt16();
            if (n is 0 or > 1020 || n > data.Length - data.Position) throw new InvalidDataException(Invalid);
            string name;
            try { name = Utf8.GetString(reader.ReadBytes(n)); }
            catch (DecoderFallbackException) { throw new InvalidDataException(Invalid); }
            Add(entries, paths, parent, name, size, ref total);
        }
        if (data.Position == data.Length) throw new InvalidDataException(Invalid);
        return entries;
    }

    internal static string Preview(byte[] bytes)
    {
        using var input = new MemoryStream(bytes, false);
        var items = ReadTable(input, out int total);
        var names = items.Where(x => x.Parent == -1).Select(x => x.Name + (x.Size < 0 ? "/" : "")).ToArray();
        return $"Объектов: {items.Count} · {total:N0} Б до упаковки\r\n" +
            string.Join("\r\n", names.Take(10)) + (names.Length > 10 ? $"\r\nЕщё {names.Length - 10}…" : "");
    }

    internal static string Save(byte[] bytes, string destination, CancellationToken ct)
    {
        using var input = new MemoryStream(bytes, false);
        var entries = ReadTable(input, out _);
        var root = Path.GetFullPath(destination);
        if (!Directory.Exists(root) || File.GetAttributes(root).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("Выберите обычную папку для сохранения.");
        string path = Path.Combine(root, $"ClipLink-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}");
        var files = new List<string>();
        var folders = new List<string>();
        byte[] buffer = new byte[65536];
        try
        {
            ct.ThrowIfCancellationRequested();
            Directory.CreateDirectory(path);
            folders.Add(path);
            using var decoder = new BrotliDecoder();
            int offset = checked((int)input.Position);
            foreach (var entry in entries)
            {
                ct.ThrowIfCancellationRequested();
                var target = Path.Combine(path, entry.Path);
                if (File.GetAttributes(Path.GetDirectoryName(target)!).HasFlag(FileAttributes.ReparsePoint))
                    throw new IOException("Нельзя сохранять через ссылку.");
                if (entry.Size < 0)
                {
                    if (Directory.Exists(target)) throw new IOException("Совпадающие имена папок.");
                    Directory.CreateDirectory(target);
                    folders.Add(target);
                    continue;
                }
                using (var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    files.Add(target);
                    int left = entry.Size;
                    while (left > 0)
                    {
                        ct.ThrowIfCancellationRequested();
                        int count = Math.Min(left, buffer.Length);
                        var status = decoder.Decompress(bytes.AsSpan(offset), buffer.AsSpan(0, count), out int used, out int written);
                        if (status == System.Buffers.OperationStatus.InvalidData || written == 0)
                            throw new InvalidDataException(Invalid);
                        offset += used;
                        output.Write(buffer, 0, written);
                        left -= written;
                    }
                }
                if (OperatingSystem.IsWindows())
                    File.WriteAllText(target + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");
            }
            var end = decoder.Decompress(bytes.AsSpan(offset), buffer, out int consumed, out int extra);
            if (end != System.Buffers.OperationStatus.Done || extra != 0 || offset + consumed != bytes.Length)
                throw new InvalidDataException(Invalid);
            ct.ThrowIfCancellationRequested();
            return path;
        }
        catch
        {
            foreach (var file in files) { try { File.Delete(file); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
            foreach (var folder in folders.AsEnumerable().Reverse())
                try { Directory.Delete(folder, false); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            throw;
        }
    }
}
