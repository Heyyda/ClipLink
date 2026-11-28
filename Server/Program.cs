using System.Net.WebSockets;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Http.Features;
using ClipLink;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = Limits.Request);
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = 429;
    o.AddPolicy("login", c => RateLimitPartition.GetFixedWindowLimiter(
        c.Connection.RemoteIpAddress?.ToString() ?? "-", _ => new()
        {
            PermitLimit = 12,
            Window = TimeSpan.FromMinutes(1)
        }));
    o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(c =>
        RateLimitPartition.GetConcurrencyLimiter(c.Request.Path.StartsWithSegments("/events") ? "events" : "http",
            key => new() { PermitLimit = key == "events" ? 256 : 16 }));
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
app.UseWebSockets(new() { KeepAliveInterval = TimeSpan.FromSeconds(15) });
var store = new Store(builder.Configuration["CLIPLINK_DB"] ?? "data/cliplink.db");
var channels = new ChannelHub();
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
app.MapGet("/events", async (HttpContext c) =>
{
    if (Identity(c) is not { } who || !c.WebSockets.IsWebSocketRequest)
    {
        c.Response.StatusCode = 401;
        return;
    }

    using var socket = await c.WebSockets.AcceptWebSocketAsync();
    store.Presence(who, 1);
    using var disconnected = CancellationTokenSource.CreateLinkedTokenSource(c.RequestAborted);
    var receive = socket.ReceiveAsync(new byte[1].AsMemory(), disconnected.Token).AsTask();
    try
    {
        while (!receive.IsCompleted)
        {
            var changed = store.Changed(who.Account);
            if (Identity(c) is null) break;
            await socket.SendAsync(new byte[] { 1 }.AsMemory(), WebSocketMessageType.Binary, true, disconnected.Token);
            var heartbeat = Task.Delay(TimeSpan.FromSeconds(15), disconnected.Token);
            await Task.WhenAny(receive, changed, heartbeat);
            disconnected.Token.ThrowIfCancellationRequested();
        }
    }
    catch (OperationCanceledException) { }
    catch (WebSocketException) { }
    finally
    {
        store.Presence(who, -1);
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

IResult SignIn(Credentials input, bool register)
{
    if (input.Login is null || input.Password is null || input.Name is null || input.PublicKey is null)
        return Results.BadRequest();
    var (session, error) = store.SignIn(input, register);
    return session is not null ? Results.Ok(session) : Results.Problem(error, statusCode: 400);
}
