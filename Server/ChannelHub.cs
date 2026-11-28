using ClipLink;

// All channel state is ephemeral. Each device has one membership and a bounded inbox.
sealed class ChannelHub
{
    private sealed class Seat(ChannelJoin join)
    {
        public ChannelJoin Join { get; } = join;
        public DateTime ValidUntil = DateTime.UtcNow.AddSeconds(30);
        public Queue<ChannelMessage> Inbox { get; } = new();
    }
    private readonly Dictionary<Guid, Seat> seats = new();
    private readonly object gate = new();

    private void Prune()
    {
        foreach (var id in seats.Where(p => p.Value.ValidUntil <= DateTime.UtcNow).Select(p => p.Key).ToArray())
            seats.Remove(id);
    }

    public void Sweep() { lock (gate) Prune(); }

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
        lock (gate)
        {
            Prune();
            if (seats.Values.Any(s => s.Join.Room == join.Room && s.Join.Member.Id != device &&
                string.Equals(s.Join.Member.Name,member.Name,StringComparison.OrdinalIgnoreCase))) return Results.Conflict();
            if (seats.Count >= 256 && !seats.ContainsKey(device)) return Results.StatusCode(429);
            if (seats.Values.Count(s => s.Join.Room == join.Room && s.Join.Member.Id != device) >= 32)
                return Results.StatusCode(429);
            seats[device] = new(join);
            return Results.NoContent();
        }
    }

    private Seat? Find(Guid id, string room, string key) =>
        seats.TryGetValue(id,out var seat) && seat.Join.Room == room && seat.Join.Member.PublicKey == key ? seat : null;

    public IResult Poll(Guid id, ChannelPoll query, bool leave)
    {
        lock (gate)
        {
            Prune();
            if (Find(id,query.Room,query.PublicKey) is not { } seat) return Results.NotFound();
            if (leave) { seats.Remove(id); return Results.NoContent(); }
            seat.ValidUntil = DateTime.UtcNow.AddSeconds(30);
            if (seat.Inbox.TryPeek(out var head) && head.Item.Id == query.Ack) seat.Inbox.Dequeue();
            seat.Inbox.TryPeek(out var next);
            return Results.Ok(new ChannelSnapshot(seats.Values.Where(s => s.Join.Room == query.Room)
                .Select(s => s.Join.Member).ToArray(), next));
        }
    }

    public IResult Send(Guid id, ChannelSend send)
    {
        var item = send.Item;
        if (item is null || item.Sender != id || item.Id == Guid.Empty || id == send.To ||
            item.Data is not {Length: >= 29 and <= Limits.Content + 28} ||
            item.Keys is not { Count: 1 } || !item.Keys.TryGetValue(send.To,out var key) || key is not {Length:60})
            return Results.BadRequest();
        lock (gate)
        {
            Prune();
            if (Find(id,send.Room,send.PublicKey) is not { } from ||
                Find(send.To,send.Room,send.ToKey) is not { } target) return Results.NotFound();
            if (target.Inbox.Any(m => m.Item.Id == item.Id)) return Results.NoContent();
            if (target.Inbox.Count >= 8 || seats.Values.Sum(s => s.Inbox.Sum(m => (long)m.Item.Data.Length)) +
                item.Data.Length > 48L * 1024 * 1024) return Results.StatusCode(429);
            target.Inbox.Enqueue(new(from.Join.Member,new(item.Id,id,item.Data,key,30)));
            return Results.NoContent();
        }
    }
}
