using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using ClipLink;

if (args is ["--files"]) { FileChecks.Run(); return; }
if (args is ["--channel", var address, ..]) { await ChannelChecks.Run(address, args.Contains("--expiry")); return; }

if (args is ["--lan", ..])
{
    await LanChecks.Run(args.Contains("--large"));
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

await Expect(right,HttpMethod.Post,"password/challenge",HttpStatusCode.Forbidden);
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
await modern.ConnectAsync(new UriBuilder(new Uri(http.BaseAddress, "events?v=2&files=1&receipts=1")) { Scheme = ws.Scheme }.Uri, time.Token);
var first = await NextSignal();
Require((await State(right)).Devices.Single(d => d.Id == left.Device).Protocol == Wire.Protocol, "protocol announced");
var devices = (await State(right)).Devices;
Require(devices.Single(d => d.Id == left.Device).Files && !devices.Single(d => d.Id == right.Device).Files, "file capability");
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
await Expect(outsider,HttpMethod.Post,$"received/{binaryItem.Id}",HttpStatusCode.NotFound);
await Expect(left,HttpMethod.Post,$"received/{binaryItem.Id}",HttpStatusCode.NotFound);
await Expect(right,HttpMethod.Post,$"received/{binaryItem.Id}",HttpStatusCode.NoContent);
await Expect(right,HttpMethod.Post,$"received/{binaryItem.Id}",HttpStatusCode.NoContent);
var receipt = await NextSignal();
while (receipt.Received == 0) receipt = await NextSignal();
Require(receipt.Latest == binaryItem.Id && receipt.Received == 1, "one receipt per recipient");
Require(Wire.Decode(Wire.Encode(receipt))?.Received == 0, "legacy event size");
await Expect(outsider,HttpMethod.Post,$"devices/{right.Device}/name",HttpStatusCode.BadRequest,new DeviceName("Wrong"));
using (var deviceClient = new Connection(http.BaseAddress!.ToString(),left.Token))
{
    await deviceClient.Rename(right.Device,"Кабинет",time.Token);
    Require((await deviceClient.State(time.Token)).Devices.Single(d=>d.Id == right.Device).Name == "Кабинет","rename");
    Require(await deviceClient.Probe(time.Token) >= 0,"health probe");
}
Console.WriteLine("PASS receipts, legacy signals, rename isolation and manual probe");
var stranger = new Device(outsider.Device, "Other", Crypto.PublicKey(outsiderKey), true, true);
await Upload(left, Crypto.Encrypt(leftKey, laptop.Id, text, [laptop, stranger]), false, HttpStatusCode.BadRequest);
Require((await BinaryDelivery(right,null)).Id == binaryItem.Id, "failed publish restores previous fragment");
var ticket = Guid.NewGuid();
await Expect(left,HttpMethod.Post,$"latest/{ticket}",HttpStatusCode.NoContent);
await Expect(right,HttpMethod.Delete,$"v2/latest/{ticket}",HttpStatusCode.NoContent);
await Expect(right,HttpMethod.Get,"v2/latest",HttpStatusCode.Accepted);
var waiting = Send(right,HttpMethod.Get,"v2/latest?wait=1");
await Task.Delay(80);
await Expect(left,HttpMethod.Delete,$"v2/latest/{ticket}",HttpStatusCode.NoContent);
using(var restored = await waiting) Require(restored.StatusCode == HttpStatusCode.OK, "cancel wakes waiting recipient");
var rollbackId = Guid.NewGuid();
await Expect(left,HttpMethod.Post,$"latest/{rollbackId}",HttpStatusCode.NoContent);
var waitingPaste = Send(right,HttpMethod.Get,$"v2/latest?wait=1&previous={binaryItem.Id}");
await Task.Delay(150);
await Expect(left,HttpMethod.Delete,$"v2/latest/{rollbackId}",HttpStatusCode.NoContent);
using(var cancelled = await waitingPaste) Require(cancelled.StatusCode == HttpStatusCode.Conflict,"avoid stale paste on rollback");
var privateItem = Crypto.Encrypt(leftKey,laptop.Id,text,[laptop]);
await Upload(left,privateItem,false,HttpStatusCode.NoContent);
Require((await State(right)).Latest == null, "no fragment signal without a key");
await Expect(right,HttpMethod.Get,"v2/latest",HttpStatusCode.NoContent);
var mixed = Crypto.Encrypt(leftKey,laptop.Id,text,[laptop,desktop]);
await Upload(left,mixed,false,HttpStatusCode.NoContent,desktop.Id);
var localMarker = await BinaryDelivery(right,null);
Require(LanTransfer.IsMarker(localMarker.Data) &&
    localMarker.Data.AsSpan(16).SequenceEqual(SHA256.HashData(mixed.Data)) &&
    (await BinaryDelivery(left,null)).Data.SequenceEqual(mixed.Data), "mixed LAN and relay routing");
Console.WriteLine("PASS rollback, wait, recipient isolation and mixed routes");
var bundle = FileChecks.Run();
await Upload(right, Crypto.Encrypt(rightKey,desktop.Id,bundle,[laptop,desktop]), false, HttpStatusCode.NoContent);
var receivedFiles = await BinaryDelivery(left,null);
Require(Content.Unpack(Crypto.Decrypt(leftKey,left.Device,desktop,receivedFiles)).SequenceEqual(bundle), "files via relay");
if (args.Contains("--stress") && http.BaseAddress!.IsLoopback)
{
    var blob = RandomNumberGenerator.GetBytes(Limits.Content);
    // Exercise the reverse direction so the concurrent sender keeps its production rate limit.
    using var transmitter = new Connection(http.BaseAddress.ToString(), right.Token);
    using var receiver = new Connection(http.BaseAddress.ToString(), left.Token);
    var streamed = Crypto.Encrypt(rightKey,desktop.Id,blob,[laptop,desktop]);
    int progress = 0;
    bool dropped = false, retried = false;
    await transmitter.PublishFile(streamed, false, time.Token, null, new InlineProgress(p =>
    {
        if (p >= 15 && !dropped) { dropped = true; throw new IOException("Simulated dropped HTTP upload"); }
        if (p == -1) retried = true;
        progress = p;
    }));
    Require(dropped && retried && progress == 99,"interrupted HTTP upload and progress");
    var read = await receiver.Latest(null, time.Token);
    Require(read.Item?.Id == streamed.Id && Crypto.Decrypt(leftKey,laptop.Id,desktop,read.Item).SequenceEqual(blob),
        "streaming client payload");
    Require((await receiver.Latest(streamed.Id,time.Token)).Unchanged, "streaming client cache");
    Console.WriteLine("PASS interrupted HTTP upload, streaming client 8 MiB and 304");
    var competing = Enumerable.Range(0,6).Select(_ => Crypto.Encrypt(leftKey,laptop.Id,blob,[laptop,desktop])).ToArray();
    var uploads = competing.Select(async e =>
    {
        using var r = new HttpRequestMessage(HttpMethod.Post,$"v2/latest/{e.Id}");
        r.Headers.Authorization = new("Bearer",left.Token);
        r.Content = new ByteArrayContent(Wire.Upload(e));
        using var result = await http.SendAsync(r);
        Require(result.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.NoContent,"concurrent status");
        return (e.Id,result.IsSuccessStatusCode);
    });
    var outcomes = await Task.WhenAll(uploads);
    var last = await BinaryDelivery(right,null);
    Require(outcomes.Any(r => r.Id == last.Id && r.IsSuccessStatusCode) &&
        Crypto.Decrypt(rightKey,desktop.Id,laptop,last).SequenceEqual(blob),"concurrent winner intact");
    for(int i=0;i<40;i++)
        await Upload(left,Crypto.Encrypt(leftKey,laptop.Id,text,[laptop,desktop]),false,HttpStatusCode.NoContent);
    Console.WriteLine("PASS concurrent 6 × 8 MiB, 40 small uploads");
}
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
        var original = Crypto.Encrypt(leftKey, laptop.Id, payload, [laptop, desktop]);
        await Expect(left, HttpMethod.Post, $"latest/{original.Id}", HttpStatusCode.NoContent);
        await Expect(left, HttpMethod.Post, "latest", HttpStatusCode.NoContent, original);
        var json = await JsonDelivery(right);
        Require(Crypto.Decrypt(rightKey, right.Device, laptop, json).SequenceEqual(payload), "v1 payload");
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
if (args.Contains("--cycles") && http.BaseAddress.IsLoopback)
    await Endurance.Run(http.BaseAddress.ToString(),left.Token,time.Token);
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

const string newPassword = "new local test passphrase";
async Task<PasswordChallenge> Challenge()
{
    using var r = await Send(left,HttpMethod.Post,"password/challenge");
    r.EnsureSuccessStatusCode();
    return (await r.Content.ReadFromJsonAsync<PasswordChallenge>())!;
}
async Task Change(byte[] proof, HttpStatusCode expected)
{
    using var request = new HttpRequestMessage(HttpMethod.Post,"password/change");
    request.Headers.Authorization = new("Bearer",left.Token);
    request.Content = JsonContent.Create(new PasswordChange(newPassword,proof));
    using var r = await http.SendAsync(request);
    Require(r.StatusCode == expected,"password change");
}
var nonce = await Challenge();
await Change(PasswordProof.Make(outsiderKey,nonce.PublicKey,left.Device,newPassword),HttpStatusCode.Forbidden);
nonce = await Challenge();
var valid = PasswordProof.Make(leftKey,nonce.PublicKey,left.Device,newPassword);
await Change(valid,HttpStatusCode.NoContent);
await Change(valid,HttpStatusCode.Forbidden);
using(var refused = await http.PostAsJsonAsync("login",new Credentials(login,"local test passphrase","test",Crypto.PublicKey(rightKey))))
    Require(refused.StatusCode == HttpStatusCode.BadRequest,$"old password rejected, got {refused.StatusCode}");
using(var accepted = await http.PostAsJsonAsync("login",new Credentials(login,newPassword,"test",Crypto.PublicKey(rightKey))))
    accepted.EnsureSuccessStatusCode();
await Expect(left,HttpMethod.Get,"state",HttpStatusCode.OK);
Console.WriteLine("PASS paired password reset, proof isolation, replay rejection, existing session kept");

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

async Task Upload(Session session, Envelope item, bool begun, HttpStatusCode status, Guid? local = null)
{
    using var request = new HttpRequestMessage(HttpMethod.Post, $"v2/latest/{item.Id}" + (local != null ? $"?lan={local}" : begun ? "?begun=true" : ""));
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

async Task Expect(Session session, HttpMethod method, string path, HttpStatusCode status, object? item = null)
{
    using var response = await Send(session, method, path, item);
    Require(response.StatusCode == status, $"{method} {path}: expected {status}, got {response.StatusCode}");
}

async Task<HttpResponseMessage> Send(Session session, HttpMethod method, string path, object? item = null)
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
