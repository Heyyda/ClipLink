using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using ClipLink;

if (args is ["--channel", var address]) { await ChannelChecks.Run(address); return; }

if (args is ["--lan"])
{
    await LanChecks.Run();
    return;
}

var timeout = args.Length > 3 ? int.Parse(args[3]) : 20;
using var http = new HttpClient { BaseAddress = new Uri(args[0]), Timeout = TimeSpan.FromSeconds(timeout) };
using var time = new CancellationTokenSource(TimeSpan.FromSeconds(20));
using var leftKey = Crypto.NewKey();
using var rightKey = Crypto.NewKey();
using var outsiderKey = Crypto.NewKey();
var login = args.Length > 1 ? args[1] : "test-" + Guid.NewGuid().ToString("N");
var left = await SignIn("register", login, "Laptop", leftKey);
var right = await SignIn("login", login, "Desktop", rightKey);
var outsider = await SignIn("register", login + "2", "Other account", outsiderKey);

var state = await State(left);
Require(state.Devices.Length == 2, "account isolation");
var laptop = state.Devices.Single(d => d.Id == left.Device);
var desktop = state.Devices.Single(d => d.Id == right.Device);
Require(laptop.Approved && !desktop.Approved, "pending device");
Require(Crypto.PairCode(leftKey, desktop.PublicKey, laptop.Id, desktop.Id) ==
    Crypto.PairCode(rightKey, laptop.PublicKey, desktop.Id, laptop.Id), "pair code");
Require(Crypto.PairCode(leftKey, desktop.PublicKey, laptop.Id, desktop.Id) !=
    Crypto.PairCode(leftKey, Crypto.PublicKey(outsiderKey), laptop.Id, desktop.Id), "key substitution");
await Expect(right, HttpMethod.Delete, $"devices/{left.Device}", HttpStatusCode.NotFound);
await Expect(right, HttpMethod.Post, $"devices/{right.Device}/approve", HttpStatusCode.Forbidden);
await Expect(right, HttpMethod.Post, $"latest/{Guid.NewGuid()}", HttpStatusCode.BadRequest);

using var events = new ClientWebSocket();
events.Options.SetRequestHeader("Authorization", "Bearer " + right.Token);
var ws = new UriBuilder(new Uri(http.BaseAddress, "events"))
{
    Scheme = http.BaseAddress.Scheme == "https" ? "wss" : "ws"
};
await events.ConnectAsync(ws.Uri, time.Token);
await Event();
Require((await State(left)).Devices.Single(d => d.Id == right.Device).Online, "presence");
await Expect(left, HttpMethod.Post, $"devices/{right.Device}/approve", HttpStatusCode.NoContent);
await Event();

var text = new byte[] { 1 }.Concat("Привет, ноутбук 👋"u8.ToArray()).ToArray();
var png = new byte[] { 2 }.Concat(Convert.FromBase64String(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jzXkAAAAASUVORK5CYII=")).ToArray();
await Transfer(left, leftKey, laptop, right, rightKey, desktop, text);
await Transfer(right, rightKey, desktop, left, leftKey, laptop, png);
var transferSize = args.Length > 2 ? int.Parse(args[2]) : Limits.Content;
if (transferSize is <= 0 or > Limits.Content) throw new ArgumentOutOfRangeException(nameof(transferSize));
await Transfer(left, leftKey, laptop, right, rightKey, desktop, RandomNumberGenerator.GetBytes(transferSize));

var old = Crypto.Encrypt(leftKey, left.Device, text, [laptop, desktop]);
var fresh = Crypto.Encrypt(rightKey, right.Device, png, [laptop, desktop]);
await Expect(left, HttpMethod.Post, $"latest/{old.Id}", HttpStatusCode.NoContent);
await Expect(right, HttpMethod.Post, $"latest/{fresh.Id}", HttpStatusCode.NoContent);
await Expect(left, HttpMethod.Post, "latest", HttpStatusCode.BadRequest, old);
await Expect(right, HttpMethod.Post, "latest", HttpStatusCode.NoContent, fresh);
await Expect(outsider, HttpMethod.Get, "latest", HttpStatusCode.NoContent);
await Expect(outsider, HttpMethod.Delete, $"devices/{right.Device}", HttpStatusCode.NotFound);
await Expect(left, HttpMethod.Delete, $"devices/{right.Device}", HttpStatusCode.NoContent);
await Expect(right, HttpMethod.Get, "state", HttpStatusCode.Unauthorized);
await Expect(right, HttpMethod.Get, "latest", HttpStatusCode.Unauthorized);
await Expect(left, HttpMethod.Get, "latest", HttpStatusCode.NoContent);
Console.WriteLine("PASS: registration, join, verification, WebSocket presence, isolation, ordering and revocation.");

async Task Transfer(Session from, ECDiffieHellman fromKey, Device sender,
    Session to, ECDiffieHellman toKey, Device recipient, byte[] content)
{
    var clock = Stopwatch.StartNew();
    var envelope = Crypto.Encrypt(fromKey, sender.Id, content, [sender, recipient]);
    await Expect(from, HttpMethod.Post, $"latest/{envelope.Id}", HttpStatusCode.NoContent);
    await Expect(to, HttpMethod.Get, "latest", HttpStatusCode.Accepted);
    await Expect(from, HttpMethod.Post, "latest", HttpStatusCode.NoContent, envelope);
    using var response = await Send(to, HttpMethod.Get, "latest");
    response.EnsureSuccessStatusCode();
    var delivery = (await response.Content.ReadFromJsonAsync<Delivery>())!;
    Require(delivery.Id == envelope.Id && delivery.Sender == sender.Id, "delivery metadata");
    Require(Crypto.Decrypt(toKey, to.Device, sender, delivery).SequenceEqual(content), "payload round trip");
    Console.WriteLine($"PASS: {content.Length:N0} bytes, round trip {clock.ElapsedMilliseconds} ms.");
    await Expect(to, HttpMethod.Get, $"latest?known={envelope.Id}", HttpStatusCode.NotModified);
    delivery.Data[^1] ^= 1;
    try
    {
        Crypto.Decrypt(toKey, to.Device, sender, delivery);
        throw new InvalidOperationException("Tampered payload accepted.");
    }
    catch (CryptographicException) { }
}

async Task Event()
{
    var message = await events.ReceiveAsync(new byte[1].AsMemory(), time.Token);
    Require(message is { MessageType: WebSocketMessageType.Binary, Count: 1 }, "WebSocket notification");
}

async Task<Session> SignIn(string path, string user, string name, ECDiffieHellman key)
{
    using var response = await http.PostAsJsonAsync(path,
        new Credentials(user, "local test passphrase", name, Crypto.PublicKey(key)));
    if (!response.IsSuccessStatusCode) throw new Exception(await response.Content.ReadAsStringAsync());
    return (await response.Content.ReadFromJsonAsync<Session>())!;
}

async Task<State> State(Session session)
{
    using var response = await Send(session, HttpMethod.Get, "state");
    response.EnsureSuccessStatusCode();
    return (await response.Content.ReadFromJsonAsync<State>())!;
}

async Task Expect(Session session, HttpMethod method, string path, HttpStatusCode status, Envelope? item = null)
{
    using var response = await Send(session, method, path, item);
    Require(response.StatusCode == status, $"{method} {path}: expected {status}, got {response.StatusCode}");
}

async Task<HttpResponseMessage> Send(Session session, HttpMethod method, string path, Envelope? item = null)
{
    using var request = new HttpRequestMessage(method, path);
    request.Headers.Authorization = new("Bearer", session.Token);
    if (item is not null) request.Content = JsonContent.Create(item);
    return await http.SendAsync(request);
}

static void Require(bool condition, string check)
{
    if (!condition) throw new InvalidOperationException("Failed: " + check);
}
