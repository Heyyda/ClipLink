using System.Security.Cryptography;
using System.Text;
using ClipLink;
using Microsoft.Data.Sqlite;

sealed class Store
{
    private readonly object gate = new();
    private readonly SqliteConnection db;
    private readonly Dictionary<(long, Guid), (int All, int Modern, int Files)> online = new();
    private readonly Dictionary<long, uint> rosters = new();
    private readonly Dictionary<Guid, uint> channels = new();
    private readonly Dictionary<long, TaskCompletionSource> changes = new();
    private readonly Dictionary<long, (Envelope Item, DateTimeOffset Expires, HashSet<Guid>? Local, byte[]? Marker, HashSet<Guid> Received)> clipboard = new();
    private readonly Dictionary<long, (Guid Id, Guid Sender, DateTimeOffset Expires)> pending = new();
    private const int MaximumBufferedBytes = 48 * 1024 * 1024;
    private const int LifetimeSeconds = 600;

    public Store(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        db = new(new SqliteConnectionStringBuilder { DataSource = path }.ToString());
        db.Open();
        using var schema = db.CreateCommand();
        schema.CommandText = """
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS accounts(
                id INTEGER PRIMARY KEY, login TEXT UNIQUE NOT NULL, salt BLOB NOT NULL, password BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS devices(
                id TEXT PRIMARY KEY, account INTEGER NOT NULL REFERENCES accounts(id), name TEXT NOT NULL,
                public_key TEXT NOT NULL, token BLOB UNIQUE NOT NULL, approved INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS devices_account ON devices(account);
            """;
        schema.ExecuteNonQuery();
    }

    public (Session?, string?) SignIn(Credentials input, bool register)
    {
        var login = input.Login.Trim().ToLowerInvariant();
        var name = input.Name.Trim();
        if (login.Length is < 3 or > 120 || login.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) ||
            input.Password.Length is < 12 or > 256 || name.Length is < 1 or > 60 ||
            name.Any(char.IsControl) || !ValidKey(input.PublicKey))
            return (null, "Логин от 3 символов, пароль от 12 символов, имя устройства до 60 символов.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[]? expected = null;
        long account = 0;
        lock (gate)
        {
            using var lookup = Query("SELECT id, salt, password FROM accounts WHERE login=$login", ("$login", login));
            using var reader = lookup.ExecuteReader();
            if (reader.Read())
            {
                account = reader.GetInt64(0);
                salt = reader.GetFieldValue<byte[]>(1);
                expected = reader.GetFieldValue<byte[]>(2);
            }
        }

        var hash = Rfc2898DeriveBytes.Pbkdf2(input.Password, salt, 600_000, HashAlgorithmName.SHA256, 32);
        if (!register && (expected is null || !CryptographicOperations.FixedTimeEquals(hash, expected)))
            return (null, "Неверный логин или пароль.");
        if (register && expected is not null)
            return (null, "Этот логин уже занят.");

        lock (gate)
        {
            using var transaction = db.BeginTransaction();
            if (register)
            {
                using var insert = Query("""
                    INSERT OR IGNORE INTO accounts(login,salt,password) VALUES($login,$salt,$hash)
                    RETURNING id
                    """, ("$login", login), ("$salt", salt), ("$hash", hash));
                insert.Transaction = transaction;
                if (insert.ExecuteScalar() is not long id) return (null, "Этот логин уже занят.");
                account = id;
            }
            if (!register)
            {
                using var check = Query("SELECT 1 FROM accounts WHERE id=$id AND password=$hash", ("$id",account), ("$hash",hash));
                check.Transaction = transaction;
                if (check.ExecuteScalar() is null) return (null, "Повторите вход.");
            }
            using var count = Query("SELECT count(*) FROM devices WHERE account=$account", ("$account", account));
            count.Transaction = transaction;
            if ((long)count.ExecuteScalar()! >= Limits.Devices)
                return (null, "Достигнут лимит устройств. Удалите одно из списка.");
            using var active = Query("SELECT 1 FROM devices WHERE account=$account AND approved=1 LIMIT 1",
                ("$account", account));
            active.Transaction = transaction;
            var approved = active.ExecuteScalar() is null;
            var device = Guid.NewGuid();
            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            using var add = Query("""
                INSERT INTO devices VALUES($id,$account,$name,$key,$token,$approved)
                """, ("$id", device.ToString()), ("$account", account), ("$name", name),
                ("$key", input.PublicKey), ("$token", TokenHash(token)), ("$approved", approved));
            add.Transaction = transaction;
            add.ExecuteNonQuery();
            transaction.Commit();
            Roster(account);
            return (new(device, token), null);
        }
    }

    public (long Account, Guid Device)? Authenticate(string token)
    {
        lock (gate)
        {
            using var query = Query("SELECT account,id FROM devices WHERE token=$token", ("$token", TokenHash(token)));
            using var row = query.ExecuteReader();
            return row.Read() ? (row.GetInt64(0), Guid.Parse(row.GetString(1))) : null;
        }
    }

    private readonly Dictionary<Guid, (byte[] Key, DateTimeOffset Until)> challenges = new();
    public PasswordChallenge? Challenge((long Account, Guid Device) who)
    {
        lock (gate)
        {
            if (!Exists(who, true) || challenges.Count >= 256) return null;
            using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            var point = ephemeral.ExportParameters(false).Q;
            if (challenges.Remove(who.Device, out var old)) CryptographicOperations.ZeroMemory(old.Key);
            challenges[who.Device] = (ephemeral.ExportPkcs8PrivateKey(), DateTimeOffset.UtcNow.AddMinutes(1));
            return new(Convert.ToBase64String([..point.X!, ..point.Y!]));
        }
    }

    public bool ChangePassword((long Account, Guid Device) who, PasswordChange input)
    {
        if (input.Password is not { Length: >= 12 and <= 256 } || input.Proof is not { Length: 32 }) return false;
        byte[] ephemeral;
        string remote;
        lock (gate)
        {
            if (!Exists(who,true) || !challenges.Remove(who.Device, out var challenge)) return false;
            ephemeral = challenge.Key;
            if (challenge.Until <= DateTimeOffset.UtcNow) { CryptographicOperations.ZeroMemory(ephemeral); return false; }
            remote = Devices(who.Account).Single(d => d.Id == who.Device).PublicKey;
        }
        using var key = ECDiffieHellman.Create();
        try { key.ImportPkcs8PrivateKey(ephemeral, out _); }
        finally { CryptographicOperations.ZeroMemory(ephemeral); }
        if (!CryptographicOperations.FixedTimeEquals(input.Proof, PasswordProof.Make(key, remote, who.Device, input.Password)))
            return false;
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(input.Password, salt, 600_000, HashAlgorithmName.SHA256, 32);
        lock (gate)
        {
            if (!Exists(who,true)) return false;
            using var update = Query("UPDATE accounts SET salt=$salt,password=$hash WHERE id=$id",
                ("$salt", salt), ("$hash", hash), ("$id", who.Account));
            return update.ExecuteNonQuery() == 1;
        }
    }

    public bool IsApproved((long Account, Guid Device) who)
    {
        lock (gate) return Exists(who, approved: true);
    }

    private bool Waiting(long account) => pending.TryGetValue(account, out var ticket) &&
        ticket.Expires > DateTimeOffset.UtcNow;

    private Guid? Visible((long Account, Guid Device) who) =>
        !Waiting(who.Account) && Current(who.Account) is { } current && current.Item.Keys.ContainsKey(who.Device)
            ? current.Item.Id : null;

    public void Abort((long Account, Guid Device) who, Guid id)
    {
        lock (gate)
        {
            if (!pending.TryGetValue(who.Account, out var t) || t.Id != id || t.Sender != who.Device) return;
            pending.Remove(who.Account);
            Notify(who.Account);
        }
    }

    public State? Read((long Account, Guid Device) who)
    {
        lock (gate)
        {
            return Exists(who) ? new(Devices(who.Account), Visible(who)) : null;
        }
    }

    public (Guid?, Delivery?, bool Pending) Latest((long Account, Guid Device) who)
    {
        lock (gate)
        {
            if (!Exists(who, approved: true)) return (null, null, false);
            if (Waiting(who.Account)) return (null, null, true);
            if (Current(who.Account) is not { } current) return (null, null, false);
            var (item, expires, local, marker, _) = current;
            var seconds = (int)Math.Ceiling((expires - DateTimeOffset.UtcNow).TotalSeconds);
            return (item.Id, item.Keys.TryGetValue(who.Device, out var key)
                ? new(item.Id, item.Sender, local?.Contains(who.Device) == true ? marker! : item.Data, key, seconds) : null, false);
        }
    }

    public bool Begin((long Account, Guid Device) who, Guid id)
    {
        lock (gate)
        {
            if (id == Guid.Empty || !Exists(who, approved: true)) return false;
            if (Current(who.Account)?.Item.Id == id) return false;
            if (pending.Count >= 256 && !pending.ContainsKey(who.Account)) return false;
            // Keep the previous value hidden until commit or rollback.
            pending[who.Account] = (id, who.Device, DateTimeOffset.UtcNow.AddSeconds(Limits.TransferTimeoutSeconds + 15));
            Notify(who.Account);
            return true;
        }
    }

    public bool Publish((long Account, Guid Device) who, Envelope item, HashSet<Guid>? local = null)
    {
        if (item.Sender != who.Device || item.Id == Guid.Empty ||
            item.Data is null || item.Data.Length is < 29 or > Limits.Content + 29 ||
            item.Keys is null || item.Keys.Count is < 1 or > Limits.Devices ||
            item.Keys.Values.Any(key => key is null || key.Length != 60) || !item.Keys.ContainsKey(who.Device))
            return false;

        lock (gate)
        {
            var devices = Devices(who.Account);
            if (!devices.Any(d => d.Id == who.Device && d.Approved) ||
                item.Keys.Keys.Any(id => !devices.Any(d => d.Id == id && d.Approved)))
                return false;
            var now = DateTimeOffset.UtcNow;
            Sweep();
            if (clipboard.TryGetValue(who.Account, out var existing) && existing.Item.Id == item.Id)
                return true;
            if (!pending.TryGetValue(who.Account, out var ticket) || ticket.Id != item.Id || ticket.Sender != who.Device)
                return false;
            pending.Remove(who.Account);
            clipboard.Remove(who.Account);
            while (clipboard.Values.Sum(entry => entry.Item.Data.Length) + item.Data.Length > MaximumBufferedBytes)
            {
                var oldest = clipboard.MinBy(entry => entry.Value.Expires).Key;
                clipboard.Remove(oldest);
                Notify(oldest);
            }
            byte[]? marker = local?.Count > 0 ? [.."ClipLink/LAN/v1!"u8, ..SHA256.HashData(item.Data)] : null;
            clipboard[who.Account] = (item, now.AddSeconds(LifetimeSeconds), local, marker, new());
            Notify(who.Account);
            return true;
        }
    }

    public bool Revoke((long Account, Guid Device) who, Guid id)
    {
        lock (gate)
        {
            if (!Exists(who, approved: id != who.Device)) return false;
            using var delete = Query("DELETE FROM devices WHERE account=$account AND id=$id",
                ("$account", who.Account), ("$id", id.ToString()));
            if (delete.ExecuteNonQuery() == 0) return false;
            if (pending.TryGetValue(who.Account, out var ticket) && ticket.Sender == id)
                pending.Remove(who.Account);
            if (clipboard.TryGetValue(who.Account, out var current))
            {
                if (current.Item.Sender == id) clipboard.Remove(who.Account);
                else current.Item.Keys.Remove(id);
            }
            channels.Remove(id);
            Roster(who.Account);
            return true;
        }
    }

    public bool Received((long Account, Guid Device) who, Guid id)
    {
        lock (gate)
        {
            if (!Exists(who, approved:true) || Current(who.Account) is not { } entry ||
                entry.Item.Id != id || entry.Item.Sender == who.Device || !entry.Item.Keys.ContainsKey(who.Device)) return false;
            if (entry.Received.Add(who.Device)) Notify(who.Account);
            return true;
        }
    }

    public bool Rename((long Account, Guid Device) who, Guid id, string? value)
    {
        var name = value?.Trim();
        if (name is not { Length: >= 1 and <= 60 } || name.Any(char.IsControl)) return false;
        lock (gate)
        {
            if (!Exists(who,approved:true)) return false;
            using var update = Query("UPDATE devices SET name=$name WHERE account=$account AND id=$id AND approved=1",
                ("$name",name),("$account",who.Account),("$id",id.ToString()));
            if (update.ExecuteNonQuery() != 1) return false;
            Roster(who.Account);
            return true;
        }
    }

    public bool Approve((long Account, Guid Device) who, Guid id)
    {
        lock (gate)
        {
            if (!Exists(who, approved: true)) return false;
            using var update = Query("UPDATE devices SET approved=1 WHERE account=$account AND id=$id",
                ("$account", who.Account), ("$id", id.ToString()));
            if (update.ExecuteNonQuery() == 0) return false;
            Roster(who.Account);
            return true;
        }
    }

    public void Presence((long Account, Guid Device) who, int delta, bool modern, bool files)
    {
        lock (gate)
        {
            var (all, current, capable) = online.GetValueOrDefault(who);
            all += delta;
            if (modern) current += delta;
            if (files) capable += delta;
            if (all <= 0) online.Remove(who);
            else online[who] = (all, Math.Max(0, current), Math.Max(0, capable));
            Roster(who.Account);
        }
    }

    // A compact view of everything a connected client may need to refetch.
    public Signal? SignalFor((long Account, Guid Device) who)
    {
        lock (gate)
        {
            if (!Exists(who)) return null;
            var latest = Visible(who);
            bool waiting = latest is null && pending.TryGetValue(who.Account, out var transfer) &&
                transfer.Expires > DateTimeOffset.UtcNow;
            byte received = latest != null && clipboard.TryGetValue(who.Account,out var entry) && entry.Item.Sender == who.Device
                ? (byte)entry.Received.Count : (byte)0;
            return new(rosters.GetValueOrDefault(who.Account), latest, waiting, channels.GetValueOrDefault(who.Device), received);
        }
    }

    // Channel membership spans accounts, so the hub reports devices and the store finds their accounts.
    public void TouchChannels(IEnumerable<Guid> devices)
    {
        lock (gate)
        {
            foreach (var device in devices.Distinct())
            {
                using var query = Query("SELECT account FROM devices WHERE id=$id", ("$id", device.ToString()));
                if (query.ExecuteScalar() is not long account) continue;
                channels[device] = channels.GetValueOrDefault(device) + 1;
                Notify(account);
            }
        }
    }

    private void Roster(long account)
    {
        rosters[account] = rosters.GetValueOrDefault(account) + 1;
        Notify(account);
    }

    public Task Changed(long account)
    {
        lock (gate)
        {
            if (!changes.TryGetValue(account, out var signal))
                changes[account] = signal = new(TaskCreationOptions.RunContinuationsAsynchronously);
            return signal.Task;
        }
    }

    public void Sweep()
    {
        lock (gate)
        {
            foreach (var pair in challenges.Where(p => p.Value.Until <= DateTimeOffset.UtcNow).ToArray())
            {
                CryptographicOperations.ZeroMemory(pair.Value.Key);
                challenges.Remove(pair.Key);
            }
            foreach (var account in clipboard.Keys.ToArray()) Current(account);
            foreach (var account in pending.Where(p => p.Value.Expires <= DateTimeOffset.UtcNow)
                .Select(p => p.Key).ToArray())
            {
                pending.Remove(account);
                Notify(account);
            }
            foreach (var account in changes.Keys.ToArray())
                if (!online.Keys.Any(device => device.Item1 == account)) Notify(account);
        }
    }

    private (Envelope Item, DateTimeOffset Expires, HashSet<Guid>? Local, byte[]? Marker, HashSet<Guid> Received)? Current(long account)
    {
        if (!clipboard.TryGetValue(account, out var current)) return null;
        if (current.Expires > DateTimeOffset.UtcNow) return current;
        clipboard.Remove(account);
        Notify(account);
        return null;
    }

    private Device[] Devices(long account)
    {
        using var query = Query("SELECT id,name,public_key,approved FROM devices WHERE account=$account ORDER BY rowid",
            ("$account", account));
        using var rows = query.ExecuteReader();
        var result = new List<Device>();
        while (rows.Read())
        {
            var id = Guid.Parse(rows.GetString(0));
            var presence = online.GetValueOrDefault((account, id));
            result.Add(new(id, rows.GetString(1), rows.GetString(2), presence.All > 0, rows.GetBoolean(3),
                presence.Modern > 0 ? Wire.Protocol : 0, presence.All > 0 && presence.Files == presence.All));
        }
        return result.ToArray();
    }

    private bool Exists((long Account, Guid Device) who, bool approved = false)
    {
        using var query = Query("SELECT 1 FROM devices WHERE account=$account AND id=$id AND ($approved=0 OR approved=1)",
            ("$account", who.Account), ("$id", who.Device.ToString()), ("$approved", approved));
        return query.ExecuteScalar() is not null;
    }

    private void Notify(long account)
    {
        if (changes.Remove(account, out var signal)) signal.TrySetResult();
    }

    private SqliteCommand Query(string sql, params (string Name, object Value)[] parameters)
    {
        var command = db.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        return command;
    }

    private static byte[] TokenHash(string token) => SHA256.HashData(Encoding.ASCII.GetBytes(token));

    private static bool ValidKey(string key)
    {
        if (key.Length != 88) return false;
        try
        {
            var point = Convert.FromBase64String(key);
            if (point.Length != 64) return false;
            using var ecdh = ECDiffieHellman.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = point[..32], Y = point[32..] }
            });
            return true;
        }
        catch (Exception error) when (error is CryptographicException or FormatException or ArgumentException)
        {
            return false;
        }
    }
}
