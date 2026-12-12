using ClipLink;

// All channel state is ephemeral. Each device has one membership and a bounded inbox.
// Touched receives devices whose channel view changed so they can refresh without fast polling.
sealed class ChannelHub(Action<IEnumerable<Guid>> touched)
{
    private sealed class Seat(ChannelJoin join)
    {
        public ChannelJoin Join { get; } = join;
        public DateTime ValidUntil = DateTime.UtcNow.AddSeconds(Lifetime);
        public Queue<(ChannelMessage Message, DateTime Expires)> Inbox { get; } = new();
    }
    // Modern clients renew every 15 seconds and also on each signal; older ones every 1.2 seconds.
    private const int Lifetime = 40;
    private const int MessageLifetime = 30;
    private readonly Dictionary<Guid, Seat> seats = new();
    private readonly object gate = new();

    private List<Guid> Prune()
    {
        var changed = new List<Guid>();
        foreach (var (id, seat) in seats.Where(p => p.Value.ValidUntil <= DateTime.UtcNow).ToArray())
        {
            seats.Remove(id);
            changed.AddRange(Room(seat.Join.Room));
        }
        foreach (var (id, seat) in seats)
        {
            bool expired = false;
            while (seat.Inbox.TryPeek(out var head) && head.Expires <= DateTime.UtcNow)
            {
                seat.Inbox.Dequeue();
                expired = true;
            }
            if (expired) changed.Add(id);
        }
        return changed;
    }

    private IEnumerable<Guid> Room(string room) =>
        seats.Where(s => s.Value.Join.Room == room).Select(s => s.Key).ToArray();

    private void Report(List<Guid> devices)
    {
        if (devices.Count > 0) touched(devices);
    }

    public void Sweep()
    {
        List<Guid> changed;
        lock (gate) changed = Prune();
        Report(changed);
    }

    private static bool Base64(string? text, int size)
    {
        if (text == null || text.Length != 4 * ((size + 2) / 3)) return false;
        Span<byte> bytes = stackalloc byte[size];
        return Convert.TryFromBase64String(text, bytes, out var count) && count == size;
    }

    public IResult Join(Guid device, ChannelJoin join)
    {
        var member = join.Member;
        if (!Base64(join.Room,32) || member is null || member.Id != device ||
            member.Name is not { Length: >= 1 and <= 60 } || member.Name.Any(char.IsControl) ||
            !Base64(member.PublicKey,64) || !Base64(member.Proof,32)) return Results.BadRequest();
        List<Guid> changed;
        lock (gate)
        {
            changed = Prune();
            if (seats.Values.Any(s => s.Join.Room == join.Room && s.Join.Member.Id != device &&
                string.Equals(s.Join.Member.Name,member.Name,StringComparison.OrdinalIgnoreCase))) return Results.Conflict();
            if (seats.Count >= 256 && !seats.ContainsKey(device)) return Results.StatusCode(429);
            if (seats.Values.Count(s => s.Join.Room == join.Room && s.Join.Member.Id != device) >= 32)
                return Results.StatusCode(429);
            if (seats.TryGetValue(device, out var previous) && previous.Join.Room != join.Room)
                changed.AddRange(Room(previous.Join.Room));
            seats[device] = new(join);
            changed.AddRange(Room(join.Room));
        }
        Report(changed);
        return Results.NoContent();
    }

    private Seat? Find(Guid id, string room, string key) =>
        seats.TryGetValue(id,out var seat) && seat.Join.Room == room && seat.Join.Member.PublicKey == key ? seat : null;

    public IResult Poll(Guid id, ChannelPoll query, bool leave, bool binary = false)
    {
        List<Guid> changed;
        IResult result;
        lock (gate)
        {
            changed = Prune();
            if (Find(id,query.Room,query.PublicKey) is not { } seat) result = Results.NotFound();
            else if (leave)
            {
                seats.Remove(id);
                changed.AddRange(Room(query.Room));
                result = Results.NoContent();
            }
            else
            {
                seat.ValidUntil = DateTime.UtcNow.AddSeconds(Lifetime);
                if (seat.Inbox.TryPeek(out var head) && head.Message.Item.Id == query.Ack) seat.Inbox.Dequeue();
                var next = seat.Inbox.TryPeek(out var queued)
                    ? queued.Message with { Item = queued.Message.Item with
                        { SecondsLeft = Math.Max(1, (int)Math.Ceiling((queued.Expires - DateTime.UtcNow).TotalSeconds)) } }
                    : null;
                var state = new ChannelSnapshot(seats.Values.Where(s => s.Join.Room == query.Room)
                    .Select(s => s.Join.Member).ToArray(), next);
                result = binary && next != null
                    ? new BinarySnapshot(state)
                    : Results.Ok(state);
            }
        }
        Report(changed);
        return result;
    }

    private sealed class BinarySnapshot(ChannelSnapshot state) : IResult
    {
        public Task ExecuteAsync(HttpContext context) => BinaryResponse.Write(context, ChannelWire.MediaType,
            ChannelWire.Prefix(state), state.Incoming!.Item.Data);
    }

    public IResult Send(Guid id, ChannelSend send)
    {
        var item = send.Item;
        if (item is null || item.Sender != id || item.Id == Guid.Empty || id == send.To ||
            item.Data is not {Length: >= 29 and <= Limits.Content + 28} ||
            item.Keys is not { Count: 1 } || !item.Keys.TryGetValue(send.To,out var key) || key is not {Length:60})
            return Results.BadRequest();
        List<Guid> changed;
        lock (gate)
        {
            changed = Prune();
            if (Find(id,send.Room,send.PublicKey) is not { } from ||
                Find(send.To,send.Room,send.ToKey) is not { } target) return Results.NotFound();
            if (target.Inbox.Any(m => m.Message.Item.Id == item.Id)) return Results.NoContent();
            if (target.Inbox.Count >= 8 || seats.Values.Sum(s => s.Inbox.Sum(m => (long)m.Message.Item.Data.Length)) +
                item.Data.Length > 48L * 1024 * 1024) return Results.StatusCode(429);
            target.Inbox.Enqueue((new(from.Join.Member,new(item.Id,id,item.Data,key,MessageLifetime)),
                DateTime.UtcNow.AddSeconds(MessageLifetime)));
            changed.Add(send.To);
        }
        Report(changed);
        return Results.NoContent();
    }
}
