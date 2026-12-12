using ClipLink;
using System.Security.Cryptography;

internal static class FileChecks
{
    internal static byte[] Run()
    {
        var root = Directory.CreateTempSubdirectory("cliplink-files-").FullName;
        try
        {
            var folder = Directory.CreateDirectory(Path.Combine(root, "Папка")).FullName;
            Directory.CreateDirectory(Path.Combine(folder, "Пусто"));
            File.WriteAllBytes(Path.Combine(folder, "ноль.txt"), []);
            var data = RandomNumberGenerator.GetBytes(151231);
            File.WriteAllBytes(Path.Combine(folder, "данные.bin"), data);
            string note = Path.Combine(root, "ab");
            File.WriteAllText(note, "Привет");
            var bundle = FileBundle.Pack([note,folder], default);
            if (!FileBundle.Preview(Content.Unpack(bundle)).Contains("Папка")) throw new Exception("Preview");
            var first = FileBundle.Save(bundle, root, default);
            var second = FileBundle.Save(bundle, root, default);
            if (first == second || File.ReadAllText(Path.Combine(first,"ab")) != "Привет" ||
                !Directory.Exists(Path.Combine(second,"Папка","Пусто")) ||
                File.ReadAllBytes(Path.Combine(first,"Папка","ноль.txt")).Length != 0 ||
                !File.ReadAllBytes(Path.Combine(second,"Папка","данные.bin")).SequenceEqual(data))
                throw new Exception("File round trip");
            var empty = FileBundle.Pack([Path.Combine(folder,"Пусто")],default);
            FileBundle.Save(empty, root, default);
            using (var large = File.Create(note)) large.SetLength(10 * 1024 * 1024);
            var compressed = FileBundle.Pack([note], default);
            string unpacked = FileBundle.Save(compressed, root, default);
            if (new FileInfo(Path.Combine(unpacked, "ab")).Length != 10 * 1024 * 1024)
                throw new Exception("Large compressible file");
            var count = Directory.GetDirectories(root).Length;
            foreach (var name in new[] { "..", "/a", "a:", "a." })
            {
                var bad = bundle.ToArray();
                System.Text.Encoding.UTF8.GetBytes(name).CopyTo(bad, 15);
                Reject(() => FileBundle.Preview(bad));
            }
            Reject(() => FileBundle.Pack([note,note], default));
            Reject(() => FileBundle.Save(bundle[..^3],root,default));
            Reject(() => FileBundle.Save([.. bundle,1],root,default));
            var invalid = bundle.ToArray();
            BitConverter.GetBytes(FileBundle.MaxEntries+1).CopyTo(invalid,1);
            Reject(() => FileBundle.Preview(invalid));
            invalid = bundle.ToArray();
            BitConverter.GetBytes(FileBundle.MaxBytes+1).CopyTo(invalid,9);
            Reject(() => FileBundle.Preview(invalid));
            try { FileBundle.Save(bundle,root,new CancellationToken(true)); throw new Exception("Cancel"); }
            catch (OperationCanceledException) { }
            if (Directory.GetDirectories(root).Length != count) throw new Exception("Partial files left");
            File.WriteAllBytes(note, RandomNumberGenerator.GetBytes(Limits.Content + 4096));
            Reject(() => FileBundle.Pack([note], default));
            Console.WriteLine("PASS files, Unicode, empty folders, limits, malformed data, cancellation and cleanup");
            return bundle;
        }
        finally { Directory.Delete(root, true); }
    }

    private static void Reject(Action test)
    {
        try { test(); }
        catch (InvalidDataException) { return; }
        throw new Exception("Invalid bundle accepted");
    }
}
