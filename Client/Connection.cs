using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json;

namespace ClipLink;

sealed record Profile(string Address, string Login, Session Session, byte[] PrivateKey, Dictionary<Guid, string> Trusted, string[]? ChannelInvites = null);

sealed class Connection : IDisposable
{
    // A lane is one HTTP handler. Warm lanes keep an HTTP/2 connection open with cheap PING frames,
    // used only while another device of the account is online. Cold lanes close idle connections quickly.
    private sealed class Lane(HttpClient http, HttpClient transfers, bool warm) : IDisposable
    {
        public HttpClient Http { get; } = http;
        public HttpClient Transfers { get; } = transfers;
        public bool Warm { get; } = warm;
        private int users = 1;
        public Lane Acquire() { Interlocked.Increment(ref users); return this; }
        public void Dispose()
        {
            if (Interlocked.Decrement(ref users) == 0) { Transfers.Dispose(); Http.Dispose(); }
        }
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

    private Lane Rent()
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return lane.Acquire();
        }
    }
    public long? ResponseMs { get; private set; }

    internal void ResetNetwork()
    {
        Lane previous;
        lock (sync)
        {
            if (disposed) return;
            previous = lane;
            lane = CreateLane(false);
        }
        previous.Dispose();
    }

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
        previous.Dispose();
        if (warm) _ = Prewarm();
    }

    private async Task Prewarm()
    {
        try
        {
            using var target = Rent();
            using var response = await target.Http.GetAsync("health");
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or ObjectDisposedException) { }
    }

    public async Task<Session> Login(Credentials credentials, bool register)
    {
        using var lease = Rent();
        using var response = await lease.Http.PostAsJsonAsync(register ? "register" : "login", credentials);
        if (response.StatusCode == HttpStatusCode.BadRequest)
        {
            var error = await response.Content.ReadFromJsonAsync<JsonElement>();
            if (error.TryGetProperty("detail", out var detail))
                throw new InvalidOperationException(detail.GetString());
        }
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<Session>())!;
    }

    public async Task<State> State(CancellationToken ct)
    {
        using var lease = Rent();
        var start = System.Diagnostics.Stopwatch.StartNew();
        var state = await lease.Http.GetFromJsonAsync<State>("state", ct);
        ResponseMs = start.ElapsedMilliseconds;
        return state!;
    }

    public async Task ChangePassword(Profile current, string password, CancellationToken ct)
    {
        using var lease = Rent();
        using var start = await lease.Http.PostAsync("password/challenge", null, ct);
        start.EnsureSuccessStatusCode();
        var challenge = await start.Content.ReadFromJsonAsync<PasswordChallenge>(cancellationToken: ct);
        using var key = Crypto.NewKey();
        key.ImportPkcs8PrivateKey(current.PrivateKey, out _);
        var proof = PasswordProof.Make(key, challenge!.PublicKey, current.Session.Device, password);
        using var result = await lease.Http.PostAsJsonAsync("password/change", new PasswordChange(password, proof), ct);
        result.EnsureSuccessStatusCode();
    }

    internal static Device[] OnlineAudience(Device[] devices, Guid self, Func<Device, bool> trusted) =>
        devices.Where(d => d.Approved && (d.Online || d.Id == self) && trusted(d)).ToArray();

    private static bool Missing(HttpResponseMessage response) =>
        response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed;

    public async Task<(bool Unchanged, Delivery? Item, bool Pending)> Latest(Guid? known, CancellationToken ct, bool wait = false, Guid? previous = null)
    {
        using var lease = Rent();
        if (!Legacy)
        {
            string path = known.HasValue ? $"v2/latest?known={known}" : "v2/latest";
            if (wait) path += known.HasValue ? "&wait=1" : "?wait=1";
            if (wait && previous.HasValue) path += $"&previous={previous}";
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(Limits.TransferTimeoutSeconds));
            using var binary = await lease.Transfers.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (binary.StatusCode == HttpStatusCode.Conflict)
                throw new InvalidOperationException("Передача отменена. Предыдущий фрагмент не вставлен.");
            if (!Missing(binary))
            {
                if (binary.StatusCode == HttpStatusCode.NotModified) return (true, null, false);
                if (binary.StatusCode == HttpStatusCode.NoContent) return (false, null, false);
                if (binary.StatusCode == HttpStatusCode.Accepted) return (false, null, true);
                binary.EnsureSuccessStatusCode();
                if (binary.Content.Headers.ContentLength is long length)
                {
                    using var stream = await binary.Content.ReadAsStreamAsync(timeout.Token);
                    return (false, await Wire.ReadDelivery(stream, length, timeout.Token), false);
                }
                // A legacy reverse proxy may drop Content-Length.
                await binary.Content.LoadIntoBufferAsync(Limits.Request, timeout.Token);
                var body = await binary.Content.ReadAsByteArrayAsync(timeout.Token);
                return (false, Wire.ReadDelivery(body) ?? throw new IOException("Неверный ответ сервера."), false);
            }
            Legacy = true;
        }
        using var response = await lease.Transfers.GetAsync(known.HasValue ? $"latest?known={known}" : "latest", ct);
        if (response.StatusCode == HttpStatusCode.NotModified) return (true, null, false);
        if (response.StatusCode == HttpStatusCode.NoContent) return (false, null, false);
        if (response.StatusCode == HttpStatusCode.Accepted) return (false, null, true);
        response.EnsureSuccessStatusCode();
        return (false, await response.Content.ReadFromJsonAsync<Delivery>(cancellationToken: ct), false);
    }

    // Tells other devices that a new fragment is coming, before a slower local network attempt.
    public async Task Begin(Guid id, CancellationToken ct)
    {
        using var lease = Rent();
        using var ticket = await lease.Http.PostAsync($"latest/{id}", null, ct);
        ticket.EnsureSuccessStatusCode();
    }

    public async Task Abort(Guid id)
    {
        try
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            using var lease = Rent();
            using var result = await lease.Http.DeleteAsync($"v2/latest/{id}", limit.Token);
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or ObjectDisposedException) { }
    }

    // A retry can only complete the original ticket. A more recent send always wins.
    internal async Task PublishFile(Envelope item, bool begun, CancellationToken ct, List<Guid>? local, IProgress<int> progress)
    {
        if (!begun) await Begin(item.Id,ct);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(Limits.TransferTimeoutSeconds));
        for (int attempt = 0; ; attempt++)
        {
            try { await Publish(item, true, deadline.Token, local, progress); return; }
            catch (HttpRequestException e) when (attempt < 4 && !Legacy && e.StatusCode == null)
            {
                progress.Report(-1);
                await Task.Delay(750 << attempt, deadline.Token);
            }
        }
    }

    public async Task Publish(Envelope item, bool begun, CancellationToken ct, List<Guid>? local = null, IProgress<int>? progress = null)
    {
        using var lease = Rent();
        if (!Legacy)
        {
            using var content = new TransferContent(Wire.UploadPrefix(item), item.Data, progress);
            content.Headers.ContentType = new(Wire.Binary);
            var path = $"v2/latest/{item.Id}?begun={begun.ToString().ToLowerInvariant()}";
            if (progress != null) path += "&recover=1";
            if (local != null && !LanTransfer.IsMarker(item.Data))
                path += string.Concat(local.Select(id => $"&lan={id}"));
            using var binary = await lease.Transfers.PostAsync(path, content, ct);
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
        using var response = await lease.Transfers.PostAsJsonAsync("latest", item, ct);
        if (response.StatusCode == HttpStatusCode.BadRequest)
            throw new InvalidOperationException("Фрагмент не принят. Возможно, уже отправлен более новый.");
        response.EnsureSuccessStatusCode();
    }

    private bool binaryChannels;

    internal async Task ChannelPost<T>(string action, T value, CancellationToken ct, IProgress<int>? progress = null)
    {
        using var lease = Rent();
        if (binaryChannels && action == "send" && value is ChannelSend send)
        {
            using var packet = ChannelWire.Upload(send,progress);
            using var upload = await lease.Transfers.PostAsync("channel/send-v2", packet, ct);
            upload.EnsureSuccessStatusCode();
            return;
        }
        using var response = await lease.Transfers.PostAsJsonAsync("channel/" + action,value,ct);
        response.EnsureSuccessStatusCode();
    }

    internal async Task<ChannelSnapshot> ChannelState(ChannelPoll value, CancellationToken ct)
    {
        using var lease = Rent();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(Limits.TransferTimeoutSeconds));
        var client = lease.Transfers;
        using var request = new HttpRequestMessage(HttpMethod.Post, "channel/poll?binary=1")
        {
            Version = client.DefaultRequestVersion, VersionPolicy = client.DefaultVersionPolicy,
            Content = JsonContent.Create(value)
        };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        response.EnsureSuccessStatusCode();
        binaryChannels = response.Headers.TryGetValues(ChannelWire.Capability, out var values) && values.Contains("2");
        if (response.Content.Headers.ContentType?.MediaType == ChannelWire.MediaType)
        {
            using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
            return await ChannelWire.ReadSnapshot(stream, response.Content.Headers.ContentLength, timeout.Token);
        }
        await response.Content.LoadIntoBufferAsync(Limits.Request, timeout.Token);
        return (await response.Content.ReadFromJsonAsync<ChannelSnapshot>(cancellationToken:timeout.Token))!;
    }

    public async Task Rename(Guid id, string name, CancellationToken ct)
    {
        using var lease = Rent();
        using var result = await lease.Http.PostAsJsonAsync($"devices/{id}/name",new DeviceName(name),ct);
        result.EnsureSuccessStatusCode();
    }

    internal async Task Confirm(Guid id, CancellationToken ct)
    {
        try
        {
            using var lease = Rent();
            using var result = await lease.Http.PostAsync($"received/{id}",null,ct);
        }
        catch (Exception e) when (e is OperationCanceledException or HttpRequestException or ObjectDisposedException) { }
    }

    internal async Task<long> Probe(CancellationToken ct)
    {
        using var lease = Rent();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        using var result = await lease.Http.GetAsync("health",ct);
        result.EnsureSuccessStatusCode();
        return clock.ElapsedMilliseconds;
    }

    public async Task Approve(Guid id, CancellationToken ct)
    {
        using var lease = Rent();
        using var response = await lease.Http.PostAsync($"devices/{id}/approve", null, ct);
        response.EnsureSuccessStatusCode();
    }

    public async Task Revoke(Guid id, CancellationToken ct)
    {
        using var lease = Rent();
        using var response = await lease.Http.DeleteAsync($"devices/{id}", ct);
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
        var address = new UriBuilder(new Uri(uri, "events?v=" + Wire.Protocol + "&files=1&receipts=1"))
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
            if (disposed) return;
            disposed = true;
            lane.Dispose();
        }
    }
}
