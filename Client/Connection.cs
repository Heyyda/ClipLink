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
}

sealed class Connection : IDisposable
{
    private readonly HttpClient http;
    private readonly HttpClient transfers;

    public Connection(string address, string? token = null)
    {
        if (!Uri.TryCreate(address.Trim().TrimEnd('/') + "/", UriKind.Absolute, out var uri) ||
            (uri.Scheme != "https" && !(uri.IsLoopback && uri.Scheme == "http")) ||
            uri.AbsolutePath != "/" || uri.Query.Length != 0 || uri.Fragment.Length != 0 || uri.UserInfo.Length != 0)
            throw new InvalidOperationException("Укажите адрес сервера HTTPS. HTTP доступен для localhost.");
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        http = CreateClient(20, ownsHandler: true);
        transfers = CreateClient(Limits.TransferTimeoutSeconds, ownsHandler: false);

        HttpClient CreateClient(int seconds, bool ownsHandler)
        {
            var client = new HttpClient(handler, ownsHandler)
            {
                BaseAddress = uri, Timeout = TimeSpan.FromSeconds(seconds),
                MaxResponseContentBufferSize = Limits.Request
            };
            if (token is not null) client.DefaultRequestHeaders.Authorization = new("Bearer", token);
            return client;
        }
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

    internal static Device[] OnlineAudience(State state, Guid self, Func<Device, bool> trusted) =>
        state.Devices.Where(d => d.Approved && (d.Online || d.Id == self) && trusted(d)).ToArray();

    public async Task<(bool Unchanged, Delivery? Item, bool Pending)> Latest(Guid? known, CancellationToken ct)
    {
        using var response = await transfers.GetAsync(known.HasValue ? $"latest?known={known}" : "latest", ct);
        if (response.StatusCode == HttpStatusCode.NotModified) return (true, null, false);
        if (response.StatusCode == HttpStatusCode.NoContent) return (false, null, false);
        if (response.StatusCode == HttpStatusCode.Accepted) return (false, null, true);
        response.EnsureSuccessStatusCode();
        return (false, await response.Content.ReadFromJsonAsync<Delivery>(cancellationToken: ct), false);
    }

    public async Task Publish(Envelope item, CancellationToken ct, Task<Envelope>? prepared = null)
    {
        var opening = http.PostAsync($"latest/{item.Id}", null, ct);
        if (prepared != null) await Task.WhenAll(opening, prepared);
        using var ticket = await opening;
        if (prepared != null) item = await prepared;
        ticket.EnsureSuccessStatusCode();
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

    public async Task Watch(Func<Task> refresh, CancellationToken ct)
    {
        using var socket = new ClientWebSocket();
        socket.Options.SetRequestHeader("Authorization", http.DefaultRequestHeaders.Authorization!.ToString());
        var address = new UriBuilder(new Uri(http.BaseAddress!, "events"))
        {
            Scheme = http.BaseAddress!.Scheme == "https" ? "wss" : "ws"
        };
        await socket.ConnectAsync(address.Uri, ct);
        var buffer = new byte[1];
        while (true)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(35));
            var message = await socket.ReceiveAsync(buffer.AsMemory(), deadline.Token);
            if (message.MessageType == WebSocketMessageType.Close)
                throw new IOException("Соединение закрыто.");
            if (!message.EndOfMessage || message.Count != 1)
                throw new IOException("Неверное сообщение сервера.");
            await refresh();
        }
    }

    public void Dispose()
    {
        transfers.Dispose();
        http.Dispose();
    }
}
