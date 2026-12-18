using System.Buffers;

namespace BinaryTools.Senbei;

internal static class BinaryCopy
{
    internal static void Copy(Stream input, Stream output, long length, CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(128 * 1024);
        try
        {
            while (length != 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Span<byte> block = buffer.AsSpan(0, (int)Math.Min(buffer.Length, length));
                input.ReadExactly(block);
                output.Write(block);
                length -= block.Length;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }
}
