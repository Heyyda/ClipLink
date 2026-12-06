using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json;

namespace ClipLink;

sealed record Profile(string Address, string Login, Session Session, byte[] PrivateKey, Dictionary<Guid, string> Trusted, string[]? ChannelInvites = null);

static class Profiles
{
    private static readonly string PathName = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClipLink", "profile.bin");

    public static Profile? Load() => !File.Exists(PathName) ? null : JsonSerializer.Deserialize<Profile>(
        ProtectedData.Unprotect(File.ReadAllBytes(PathName), null, DataProtectionScope.CurrentUser));

    public static void Save(Profile profile)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PathName)!);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(profile);
        try
        {
            File.WriteAllBytes(PathName + ".tmp", ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser));
            File.Move(PathName + ".tmp", PathName, true);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public static void Forget() => File.Delete(PathName);

    // Servers that moved keep the same accounts and devices, so a saved session can follow them.
    public const string DefaultAddress = "https://193.232.91.87:9443";
    private static readonly string[] MovedAddresses = ["https://162.248.164.225:8443"];

    public static Profile Migrate(Profile profile)
    {
        if (!MovedAddresses.Contains(profile.Address.Trim().TrimEnd('/'), StringComparer.OrdinalIgnoreCase)) return profile;
        var moved = profile with { Address = DefaultAddress };
        Save(moved);
        return moved;
    }
}

sealed class Connection : IDisposable
{
    // A lane is one HTTP handler. Warm lanes keep an HTTP/2 connection open with cheap PING frames,
    // used only while another device of the account is online. Cold lanes close idle connections quickly.
    private sealed class Lane(HttpClient http, HttpClient transfers, bool warm) : IDisposable
    {
        public HttpClient Http { get; } = http;
        public HttpClient Transfers { get; } = transfers;
        public bool Warm { get; } = warm;
        public void Dispose() { Transfers.Dispose(); Http.Dispose(); }
    }

    private readonly Uri uri;
    private readonly string? token;
    private readonly object sync = new();
    private Lane lane;
    private bool disposed;

    // Set when the server does not offer the version 2 endpoints (an older self-hosted server).
    public bool Legacy { get; private set; }

    public Connection(string address, string? token = null)
    {
        if (!Uri.TryCreate(address.Trim().TrimEnd('/') + "/", UriKind.Absolute, out var parsed) ||
            (parsed.Scheme != "https" && !(parsed.IsLoopback && parsed.Scheme == "http")) ||
            parsed.AbsolutePath != "/" || parsed.Query.Length != 0 || parsed.Fragment.Length != 0 || parsed.UserInfo.Length != 0)
            throw new InvalidOperationException("Укажите адрес сервера HTTPS. HTTP доступен для localhost.");
        uri = parsed;
        this.token = token;
        lane = CreateLane(false);
    }

    private Lane CreateLane(bool warm)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionIdleTimeout = warm ? TimeSpan.FromMinutes(30) : TimeSpan.FromSeconds(20),
            PooledConnectionLifetime = TimeSpan.FromHours(2),
            KeepAlivePingDelay = TimeSpan.FromSeconds(warm ? 30 : 60),
            KeepAlivePingTimeout = TimeSpan.FromSeconds(10),
            KeepAlivePingPolicy = warm ? HttpKeepAlivePingPolicy.Always : HttpKeepAlivePingPolicy.WithActiveRequests,
            EnableMultipleHttp2Connections = true
        };
        return new(Client(20, true), Client(Limits.TransferTimeoutSeconds, false), warm);

        HttpClient Client(int seconds, bool ownsHandler)
        {
            var client = new HttpClient(handler, ownsHandler)
            {
                BaseAddress = uri, Timeout = TimeSpan.FromSeconds(seconds),
                MaxResponseContentBufferSize = Limits.Request,
                DefaultRequestVersion = HttpVersion.Version20,
                DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower
            };
            if (token is not null) client.DefaultRequestHeaders.Authorization = new("Bearer", token);
            return client;
        }
    }

    private HttpClient http => lane.Http;
    private HttpClient transfers => lane.Transfers;

    // Switch between a kept-alive connection (two devices online) and no idle connection at all.
    public void SetWarm(bool warm)
    {
        Lane previous;
        lock (sync)
        {
            if (disposed || lane.Warm == warm) return;
            previous = lane;
            lane = CreateLane(warm);
        }
        if (warm) _ = Prewarm(lane);
        // Requests already running on the previous lane finish before it is released.
        _ = Task.Delay(TimeSpan.FromSeconds(Limits.TransferTimeoutSeconds + 5)).ContinueWith(_ => previous.Dispose(),
            TaskScheduler.Default);
    }

    // The TLS handshake happens now rather than on the next Alt+C.
    private static async Task Prewarm(Lane target)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "health");
            using var response = await target.Http.SendAsync(request);
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or ObjectDisposedException) { }
    }

    public async Task<Session> Login(Credentials credentials, bool register)
    {
        using var response = await http.PostAsJsonAsync(register ? "register" : "login", credentials);
        if (response.StatusCode == HttpStatusCode.BadRequest)
        {
            var error = await response.Content.ReadFromJsonAsync<JsonElement>();
            if (error.TryGetProperty("detail", out var detail))
                throw new InvalidOperationException(detail.GetString());
        }
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<Session>())!;
    }

    public async Task<State> State(CancellationToken ct) => (await http.GetFromJsonAsync<State>("state", ct))!;

    internal static Device[] OnlineAudience(Device[] devices, Guid self, Func<Device, bool> trusted) =>
        devices.Where(d => d.Approved && (d.Online || d.Id == self) && trusted(d)).ToArray();

    private static bool Missing(HttpResponseMessage response) =>
        response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed;

    public async Task<(bool Unchanged, Delivery? Item, bool Pending)> Latest(Guid? known, CancellationToken ct)
    {
        if (!Legacy)
        {
            using var binary = await transfers.GetAsync(known.HasValue ? $"v2/latest?known={known}" : "v2/latest", ct);
            if (!Missing(binary))
            {
                if (binary.StatusCode == HttpStatusCode.NotModified) return (true, null, false);
                if (binary.StatusCode == HttpStatusCode.NoContent) return (false, null, false);
                if (binary.StatusCode == HttpStatusCode.Accepted) return (false, null, true);
                binary.EnsureSuccessStatusCode();
                var body = await binary.Content.ReadAsByteArrayAsync(ct);
                return (false, Wire.ReadDelivery(body) ?? throw new IOException("Неверный ответ сервера."), false);
            }
            Legacy = true;
        }
        using var response = await transfers.GetAsync(known.HasValue ? $"latest?known={known}" : "latest", ct);
        if (response.StatusCode == HttpStatusCode.NotModified) return (true, null, false);
        if (response.StatusCode == HttpStatusCode.NoContent) return (false, null, false);
        if (response.StatusCode == HttpStatusCode.Accepted) return (false, null, true);
        response.EnsureSuccessStatusCode();
        return (false, await response.Content.ReadFromJsonAsync<Delivery>(cancellationToken: ct), false);
    }

    // Tells other devices that a new fragment is coming, before a slower local network attempt.
    public async Task Begin(Guid id, CancellationToken ct)
    {
        using var ticket = await http.PostAsync($"latest/{id}", null, ct);
        ticket.EnsureSuccessStatusCode();
    }

    public async Task Publish(Envelope item, bool begun, CancellationToken ct)
    {
        if (!Legacy)
        {
            using var content = new ByteArrayContent(Wire.Upload(item));
            content.Headers.ContentType = new(Wire.Binary);
            using var binary = await transfers.PostAsync($"v2/latest/{item.Id}" + (begun ? "?begun=true" : ""), content, ct);
            if (!Missing(binary))
            {
                if (binary.StatusCode == HttpStatusCode.BadRequest)
                    throw new InvalidOperationException("Фрагмент не принят. Возможно, уже отправлен более новый.");
                binary.EnsureSuccessStatusCode();
                return;
            }
            Legacy = true;
        }
        if (!begun) await Begin(item.Id, ct);
        using var response = await transfers.PostAsJsonAsync("latest", item, ct);
        if (response.StatusCode == HttpStatusCode.BadRequest)
            throw new InvalidOperationException("Фрагмент не принят. Возможно, уже отправлен более новый.");
        response.EnsureSuccessStatusCode();
    }

    internal async Task ChannelPost<T>(string action, T value, CancellationToken ct)
    {
        using var response = await transfers.PostAsJsonAsync("channel/" + action,value,ct);
        response.EnsureSuccessStatusCode();
    }

    internal async Task<ChannelSnapshot> ChannelState(ChannelPoll value, CancellationToken ct)
    {
        using var response = await transfers.PostAsJsonAsync("channel/poll", value, ct);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<ChannelSnapshot>(cancellationToken:ct))!;
    }

    public async Task Approve(Guid id, CancellationToken ct)
    {
        using var response = await http.PostAsync($"devices/{id}/approve", null, ct);
        response.EnsureSuccessStatusCode();
    }

    public async Task Revoke(Guid id, CancellationToken ct)
    {
        using var response = await http.DeleteAsync($"devices/{id}", ct);
        response.EnsureSuccessStatusCode();
    }

    // Calls changed with a decoded signal, or with null when an older server only says "something changed".
    public async Task Watch(Func<Signal?, Task> changed, CancellationToken ct)
    {
        using var socket = new ClientWebSocket();
        socket.Options.SetRequestHeader("Authorization", "Bearer " + token);
        socket.Options.CollectHttpResponseDetails = true;
        // The server sends a heartbeat; the client itself stays silent.
        socket.Options.KeepAliveInterval = TimeSpan.Zero;
        var address = new UriBuilder(new Uri(uri, "events?v=" + Wire.Protocol))
        {
            Scheme = uri.Scheme == "https" ? "wss" : "ws"
        };
        try { await socket.ConnectAsync(address.Uri, ct); }
        catch (WebSocketException error) when (socket.HttpStatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.TooManyRequests)
        {
            throw new HttpRequestException(error.Message, error, socket.HttpStatusCode);
        }
        var buffer = new byte[64];
        while (true)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(Wire.HeartbeatSeconds * 2 + 15));
            var message = await socket.ReceiveAsync(buffer.AsMemory(), deadline.Token);
            if (message.MessageType == WebSocketMessageType.Close)
                throw new IOException("Соединение закрыто.");
            if (!message.EndOfMessage) throw new IOException("Неверное сообщение сервера.");
            if (message.Count == 1)
            {
                Legacy = true;
                await changed(null);
            }
            else await changed(Wire.Decode(buffer.AsSpan(0, message.Count)) ?? throw new IOException("Неверное сообщение сервера."));
        }
    }

    public void Dispose()
    {
        lock (sync)
        {
            disposed = true;
            lane.Dispose();
        }
    }
}
