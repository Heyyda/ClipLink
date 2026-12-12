using System.Buffers;

// Flush the prefix with the first block, then respect Kestrel backpressure.
// A slow reader should not require a second complete 8 MiB buffer.
internal static class BinaryResponse
{
    internal static async Task Write(HttpContext c, string type, byte[] prefix, byte[] data)
    {
        c.Response.ContentType = type;
        c.Response.ContentLength = prefix.Length + data.Length;
        var output = c.Response.BodyWriter;
        output.Write(prefix);
        const int block = 128 * 1024;
        for (int offset = 0; offset < data.Length; offset += block)
        {
            var result = await output.WriteAsync(data.AsMemory(offset, Math.Min(block, data.Length - offset)), c.RequestAborted);
            if (result.IsCanceled || result.IsCompleted) break;
        }
    }
}
