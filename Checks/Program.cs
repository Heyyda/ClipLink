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
using var time = new CancellationTokenSource(TimeSpan.FromSeconds(120));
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

// Version 2: binary transfer, signals, interoperability with version 1 and compression.
using var modern = new ClientWebSocket();
modern.Options.SetRequestHeader("Authorization", "Bearer " + left.Token);
await modern.ConnectAsync(new UriBuilder(new Uri(http.BaseAddress, "events?v=2")) { Scheme = ws.Scheme }.Uri, time.Token);
var first = await NextSignal();
Require((await State(right)).Devices.Single(d => d.Id == left.Device).Protocol == Wire.Protocol, "protocol announced");
await Event();
var sample = new byte[] { 1 }.Concat(System.Text.Encoding.UTF8.GetBytes(string.Concat(Enumerable.Range(0, 20000)
    .Select(i => $"Строка {i}: артикул {i * 7 % 1000}, количество {i % 13}{Environment.NewLine}")))).ToArray();
var packed = Content.Pack(sample, true);
Require(packed[0] == Content.CompressedText && Content.Unpack(packed).SequenceEqual(sample), "compression round trip");
Require(Content.Pack(sample, false) == sample && Content.Pack(png, true) == png, "compression only for capable text");
Console.WriteLine($"PASS: text {sample.Length:N0} -> {packed.Length:N0} bytes compressed ({100.0 * packed.Length / sample.Length:F1}%).");
var binaryItem = Crypto.Encrypt(leftKey, laptop.Id, packed, [laptop, desktop]);
await Upload(left, binaryItem, false, HttpStatusCode.NoContent);
var signal = await NextSignal();
while (signal.Latest != binaryItem.Id) signal = await NextSignal();
Require(!signal.Pending && signal.Roster == first.Roster, "signal carries the new fragment only");
await Event();
var viaV1 = await JsonDelivery(right);
var viaV2 = await BinaryDelivery(right, null);
Require(viaV1.Data.SequenceEqual(viaV2.Data) && viaV2.Id == binaryItem.Id && viaV2.Key.SequenceEqual(viaV1.Key), "v1/v2 interoperability");
Require(Content.Unpack(Crypto.Decrypt(rightKey, right.Device, laptop, viaV2)).SequenceEqual(sample), "binary payload");
using (var unchanged = await Send(right, HttpMethod.Get, $"v2/latest?known={binaryItem.Id}"))
    Require(unchanged.StatusCode == HttpStatusCode.NotModified, "v2 not modified");
var stranger = new Device(outsider.Device, "Other", Crypto.PublicKey(outsiderKey), true, true);
await Upload(left, Crypto.Encrypt(leftKey, laptop.Id, text, [laptop, stranger]), false, HttpStatusCode.BadRequest);
var stale = Crypto.Encrypt(leftKey, laptop.Id, text, [laptop, desktop]);
await Expect(left, HttpMethod.Post, $"latest/{stale.Id}", HttpStatusCode.NoContent);
await Expect(right, HttpMethod.Post, $"latest/{Guid.NewGuid()}", HttpStatusCode.NoContent);
await Upload(left, stale, true, HttpStatusCode.BadRequest);
foreach (var size in new[] { 64 * 1024, 1024 * 1024, Limits.Content })
{
    var payload = RandomNumberGenerator.GetBytes(size);
    long v1 = long.MaxValue, v2 = long.MaxValue;
    for (int run = 0; run < 3; run++)
    {
        var clock = Stopwatch.StartNew();
        await Transfer(left, leftKey, laptop, right, rightKey, desktop, payload, quiet: true);
        v1 = Math.Min(v1, clock.ElapsedMilliseconds);
        clock.Restart();
        var envelope = Crypto.Encrypt(leftKey, laptop.Id, payload, [laptop, desktop]);
        await Upload(left, envelope, false, HttpStatusCode.NoContent);
        var delivered = await BinaryDelivery(right, null);
        Require(Crypto.Decrypt(rightKey, right.Device, laptop, delivered).SequenceEqual(payload), "v2 payload");
        v2 = Math.Min(v2, clock.ElapsedMilliseconds);
    }
    Console.WriteLine($"SPEED {size,10:N0} bytes (best of 3): v1 JSON {v1,5} ms, v2 binary {v2,5} ms");
}
await modern.CloseAsync(WebSocketCloseStatus.NormalClosure, null, time.Token);
Console.WriteLine("PASS: v2 binary upload/download, signals, protocol flag, stale ticket rejection.");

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
    Session to, ECDiffieHellman toKey, Device recipient, byte[] content, bool quiet = false)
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
    if (!quiet) Console.WriteLine($"PASS: {content.Length:N0} bytes, round trip {clock.ElapsedMilliseconds} ms.");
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

async Task<Signal> NextSignal()
{
    var buffer = new byte[64];
    var message = await modern.ReceiveAsync(buffer.AsMemory(), time.Token);
    return Wire.Decode(buffer.AsSpan(0, message.Count)) ?? throw new InvalidOperationException("Failed: v2 signal");
}

async Task Upload(Session session, Envelope item, bool begun, HttpStatusCode status)
{
    using var request = new HttpRequestMessage(HttpMethod.Post, $"v2/latest/{item.Id}" + (begun ? "?begun=true" : ""));
    request.Headers.Authorization = new("Bearer", session.Token);
    request.Content = new ByteArrayContent(Wire.Upload(item));
    request.Content.Headers.ContentType = new(Wire.Binary);
    using var response = await http.SendAsync(request);
    Require(response.StatusCode == status, $"v2 upload: expected {status}, got {response.StatusCode}");
}

async Task<Delivery> BinaryDelivery(Session session, Guid? known)
{
    using var response = await Send(session, HttpMethod.Get, known is null ? "v2/latest" : $"v2/latest?known={known}");
    response.EnsureSuccessStatusCode();
    return Wire.ReadDelivery(await response.Content.ReadAsByteArrayAsync()) ?? throw new InvalidOperationException("Failed: v2 body");
}

async Task<Delivery> JsonDelivery(Session session)
{
    using var response = await Send(session, HttpMethod.Get, "latest");
    response.EnsureSuccessStatusCode();
    return (await response.Content.ReadFromJsonAsync<Delivery>())!;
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
