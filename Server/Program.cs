using System.Net.WebSockets;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Http.Features;
using ClipLink;

var builder = WebApplication.CreateBuilder(args);
// Per-request information logs are disk writes on a shared VPS; keep warnings and errors only.
builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
builder.Logging.AddFilter("System.Net.Http", LogLevel.Warning);
builder.WebHost.ConfigureKestrel(o =>
{
    o.Limits.MaxRequestBodySize = Limits.Request;
    o.AddServerHeader = false;
});
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = 429;
    o.AddPolicy("login", c => RateLimitPartition.GetFixedWindowLimiter(
        c.Connection.RemoteIpAddress?.ToString() ?? "-", _ => new()
        {
            PermitLimit = 12,
            Window = TimeSpan.FromMinutes(1)
        }));
    // Limits are per client: one busy or slow device cannot block the others.
    o.GlobalLimiter = PartitionedRateLimiter.CreateChained(
        PartitionedRateLimiter.Create<HttpContext, string>(c => c.Request.Path.StartsWithSegments("/events")
            ? RateLimitPartition.GetConcurrencyLimiter("events", _ => new() { PermitLimit = 512 })
            : RateLimitPartition.GetConcurrencyLimiter(Client(c), _ => new() { PermitLimit = 6, QueueLimit = 12 })),
        PartitionedRateLimiter.Create<HttpContext, string>(c => Heavy(c)
            ? RateLimitPartition.GetTokenBucketLimiter(Client(c), _ => new()
            {
                TokenLimit = 30, TokensPerPeriod = 30, ReplenishmentPeriod = TimeSpan.FromMinutes(1), QueueLimit = 0
            })
            : RateLimitPartition.GetNoLimiter("light")),
        PartitionedRateLimiter.Create<HttpContext, string>(c => Heavy(c)
            ? RateLimitPartition.GetConcurrencyLimiter("heavy", _ => new() { PermitLimit = 6, QueueLimit = 32 })
            : RateLimitPartition.GetNoLimiter("light")));
});
var app = builder.Build();
if (builder.Configuration.GetValue<bool>("CLIPLINK_TRUST_LOOPBACK_PROXY"))
{
    app.UseForwardedHeaders(new ForwardedHeadersOptions
    {
        ForwardedHeaders = ForwardedHeaders.XForwardedFor,
        ForwardLimit = 1
    });
}
app.UseRateLimiter();
app.UseWebSockets(new() { KeepAliveInterval = TimeSpan.FromSeconds(Wire.HeartbeatSeconds) });
var store = new Store(builder.Configuration["CLIPLINK_DB"] ?? "data/cliplink.db");
var channels = new ChannelHub(store.TouchChannels);
using var cleanup = new Timer(_ => { store.Sweep(); channels.Sweep(); }, null, TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(15));
app.Use(async (c, next) =>
{
    if ((c.Request.Path == "/register" || c.Request.Path == "/login") &&
        c.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
        limit.MaxRequestBodySize = 8192;
    if (c.Request.Path.StartsWithSegments("/channel"))
    {
        if (Identity(c) is not { } identity || !store.IsApproved(identity))
        {
            c.Response.StatusCode = 403;
            return;
        }
        c.Items["channelDevice"] = identity.Device;
        if (c.Request.Path != "/channel/send" && c.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } body)
            body.MaxRequestBodySize = 4096;
    }
    if (HttpMethods.IsPost(c.Request.Method) && c.Request.Path == "/latest" && Identity(c) is null)
    {
        c.Response.StatusCode = 401;
        return;
    }
    await next(c);
});

app.MapPost("/channel/join", (HttpContext c, ChannelJoin join) => channels.Join((Guid)c.Items["channelDevice"]!, join));
app.MapPost("/channel/poll", (HttpContext c, ChannelPoll query) => channels.Poll((Guid)c.Items["channelDevice"]!, query, false));
app.MapPost("/channel/leave", (HttpContext c, ChannelPoll query) => channels.Poll((Guid)c.Items["channelDevice"]!, query, true));
app.MapPost("/channel/send", (HttpContext c, ChannelSend send) => channels.Send((Guid)c.Items["channelDevice"]!, send));
app.MapGet("/health", () => Results.Ok());
app.MapPost("/register", (Credentials input) => SignIn(input, true)).RequireRateLimiting("login");
app.MapPost("/login", (Credentials input) => SignIn(input, false)).RequireRateLimiting("login");
app.MapGet("/state", (HttpContext c) =>
    Identity(c) is { } who && store.Read(who) is { } state ? Results.Ok(state) : Results.Unauthorized());

// Version 1: JSON with Base64 content. Kept for clients that have not updated yet.
app.MapGet("/latest", (HttpContext c, Guid? known) =>
{
    if (Identity(c) is not { } who) return Results.Unauthorized();
    var (id, item, pending) = store.Latest(who);
    if (pending) return Results.StatusCode(202);
    if (id is null || item is null) return Results.NoContent();
    return id == known ? Results.StatusCode(304) : Results.Ok(item);
});
app.MapPost("/latest", (HttpContext c, Envelope item) =>
{
    if (Identity(c) is not { } who) return Results.Unauthorized();
    return store.Publish(who, item) ? Results.NoContent() : Results.BadRequest();
});
app.MapPost("/latest/{id:guid}", (HttpContext c, Guid id) =>
{
    if (Identity(c) is not { } who) return Results.Unauthorized();
    return store.Begin(who, id) ? Results.NoContent() : Results.BadRequest();
});

// Version 2: raw bytes. One request both announces and uploads a fragment.
app.MapGet("/v2/latest", async (HttpContext c, Guid? known) =>
{
    if (Identity(c) is not { } who) { c.Response.StatusCode = 401; return; }
    var (id, item, pending) = store.Latest(who);
    if (pending) { c.Response.StatusCode = 202; return; }
    if (id is null || item is null) { c.Response.StatusCode = 204; return; }
    if (id == known) { c.Response.StatusCode = 304; return; }
    var prefix = Wire.DeliveryPrefix(item.Id, item.Sender, item.SecondsLeft, item.Key);
    c.Response.ContentType = Wire.Binary;
    c.Response.ContentLength = prefix.Length + item.Data.Length;
    // One flush: separate small and large writes would wait on delayed acknowledgements.
    System.Buffers.BuffersExtensions.Write(c.Response.BodyWriter, prefix);
    await c.Response.BodyWriter.WriteAsync(item.Data, c.RequestAborted);
});
app.MapPost("/v2/latest/{id:guid}", async (HttpContext c, Guid id, bool? begun) =>
{
    if (Identity(c) is not { } who) return Results.Unauthorized();
    long? length = c.Request.ContentLength;
    if (length is { } total && (total < Wire.UploadHeader(1) + 29 || total > Wire.UploadHeader(Limits.Devices) + Limits.Content + 29))
        return Results.BadRequest();
    // Announce first so receivers stop offering the previous fragment while the upload is in flight.
    if (begun != true && !store.Begin(who, id)) return Results.BadRequest();
    var body = c.Request.Body;
    var ct = c.RequestAborted;
    var count = new byte[1];
    await body.ReadExactlyAsync(count, ct);
    if (count[0] is < 1 or > Limits.Devices) return Results.BadRequest();
    var header = new byte[Wire.UploadHeader(count[0]) - 1];
    await body.ReadExactlyAsync(header, ct);
    if (Wire.ReadKeys(header, count[0]) is not { } keys) return Results.BadRequest();
    byte[] data;
    if (length is { } known)
    {
        long size = known - Wire.UploadHeader(count[0]);
        if (size is < 29 or > Limits.Content + 29) return Results.BadRequest();
        data = new byte[size];
        await body.ReadExactlyAsync(data, ct);
    }
    else
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await body.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > Limits.Content + 29) return Results.BadRequest();
            buffer.Write(chunk, 0, read);
        }
        data = buffer.ToArray();
    }
    return store.Publish(who, new Envelope(id, who.Device, data, keys)) ? Results.NoContent() : Results.BadRequest();
});

app.MapDelete("/devices/{id:guid}", (HttpContext c, Guid id) =>
{
    if (Identity(c) is not { } who) return Results.Unauthorized();
    return store.Revoke(who, id) ? Results.NoContent() : Results.NotFound();
});
app.MapPost("/devices/{id:guid}/approve", (HttpContext c, Guid id) =>
{
    if (Identity(c) is not { } who) return Results.Unauthorized();
    return store.Approve(who, id) ? Results.NoContent() : Results.StatusCode(403);
});
app.MapGet("/events", async (HttpContext c, int? v) =>
{
    if (Identity(c) is not { } who || !c.WebSockets.IsWebSocketRequest)
    {
        c.Response.StatusCode = 401;
        return;
    }

    bool modern = v >= Wire.Protocol;
    using var socket = await c.WebSockets.AcceptWebSocketAsync();
    store.Presence(who, 1, modern);
    using var disconnected = CancellationTokenSource.CreateLinkedTokenSource(c.RequestAborted);
    var receive = socket.ReceiveAsync(new byte[1].AsMemory(), disconnected.Token).AsTask();
    try
    {
        byte[]? last = null;
        long sent = 0;
        while (!receive.IsCompleted)
        {
            var changed = store.Changed(who.Account);
            int wait;
            if (modern)
            {
                // Send only real changes plus a rare heartbeat. Clients fetch only what changed.
                if (store.SignalFor(who) is not { } signal) break;
                var frame = Wire.Encode(signal);
                long now = Environment.TickCount64;
                if (last is null || !frame.AsSpan().SequenceEqual(last) || now - sent >= Wire.HeartbeatSeconds * 1000)
                {
                    await socket.SendAsync(frame.AsMemory(), WebSocketMessageType.Binary, true, disconnected.Token);
                    last = frame;
                    sent = now;
                }
                wait = (int)Math.Max(1000, Wire.HeartbeatSeconds * 1000 - (Environment.TickCount64 - sent));
            }
            else
            {
                if (Identity(c) is null) break;
                await socket.SendAsync(new byte[] { 1 }.AsMemory(), WebSocketMessageType.Binary, true, disconnected.Token);
                // Older clients refresh their state on every message and expect one within 35 seconds.
                wait = 25_000;
            }
            using var pause = CancellationTokenSource.CreateLinkedTokenSource(disconnected.Token);
            var heartbeat = Task.Delay(wait, pause.Token);
            await Task.WhenAny(receive, changed, heartbeat);
            await pause.CancelAsync();
            disconnected.Token.ThrowIfCancellationRequested();
        }
    }
    catch (OperationCanceledException) { }
    catch (WebSocketException) { }
    finally
    {
        store.Presence(who, -1, modern);
        if (receive.IsCompletedSuccessfully && socket.State == WebSocketState.CloseReceived)
        {
            // Answer a client close so it ends cleanly instead of timing out.
            try
            {
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, limit.Token);
            }
            catch (Exception e) when (e is WebSocketException or OperationCanceledException) { }
        }
        await disconnected.CancelAsync();
        try { await receive; }
        catch (OperationCanceledException) { }
        catch (WebSocketException) { }
    }
});

app.Run();

( long Account, Guid Device)? Identity(HttpContext c)
{
    var authorization = c.Request.Headers.Authorization.ToString();
    return authorization.StartsWith("Bearer ", StringComparison.Ordinal) && authorization.Length == 71
        ? store.Authenticate(authorization[7..]) : null;
}

static string Client(HttpContext c)
{
    var authorization = c.Request.Headers.Authorization.ToString();
    return authorization.Length == 71
        ? "t:" + authorization[7..]
        : "ip:" + (c.Connection.RemoteIpAddress?.ToString() ?? "-");
}

static bool Heavy(HttpContext c) => HttpMethods.IsPost(c.Request.Method) &&
    (c.Request.Path == "/latest" || c.Request.Path.StartsWithSegments("/v2/latest") || c.Request.Path == "/channel/send");

IResult SignIn(Credentials input, bool register)
{
    if (input.Login is null || input.Password is null || input.Name is null || input.PublicKey is null)
        return Results.BadRequest();
    var (session, error) = store.SignIn(input, register);
    return session is not null ? Results.Ok(session) : Results.Problem(error, statusCode: 400);
}
