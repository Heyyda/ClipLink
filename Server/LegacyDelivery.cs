using System.Buffers;
using System.Buffers.Text;
using System.Text.Json;
using ClipLink;

// Avoid a contiguous Base64 response buffer (~11 MiB for an 8 MiB fragment)
// and the large arrays retained by the JSON writer's shared pool.
sealed class LegacyDelivery(Delivery item) : IResult
{
    public async Task ExecuteAsync(HttpContext context)
    {
        var metadata = JsonSerializer.SerializeToUtf8Bytes(new { item.Id, item.Sender, item.Key, item.SecondsLeft },
            JsonSerializerOptions.Web);
        var response = context.Response;
        response.ContentType = "application/json; charset=utf-8";
        var writer = response.BodyWriter;
        var ct = context.RequestAborted;
        writer.Write(metadata.AsSpan(0,metadata.Length-1));
        writer.Write(",\"data\":\""u8);
        const int block = 48 * 1024; // Multiple of three: only the last block has padding.
        for (int offset = 0; offset < item.Data.Length; offset += block)
        {
            int count = Math.Min(block,item.Data.Length-offset);
            var memory = writer.GetMemory(Base64.GetMaxEncodedToUtf8Length(count));
            var result = Base64.EncodeToUtf8(item.Data.AsSpan(offset,count),memory.Span,out _,out int written);
            if (result != OperationStatus.Done) throw new InvalidDataException();
            writer.Advance(written);
            if (offset + count < item.Data.Length)
            {
                var flush = await writer.FlushAsync(ct);
                if (flush.IsCanceled || flush.IsCompleted) return;
            }
        }
        writer.Write("\"}"u8);
        await writer.FlushAsync(ct);
    }
}
