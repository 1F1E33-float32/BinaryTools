using System.Buffers;

namespace BinaryTools.IO;

/// <summary>Coalesces small positional reads without sharing a cursor or buffer between streams.</summary>
internal sealed class BufferedSliceStreamReader(BinaryData data, int bufferSize) : ReadOnlySeekableStreamReader(data.Length)
{
    private byte[]? _buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
    private long _bufferOffset = -1;
    private int _bufferLength;

    protected override void ReadAt(long position, Span<byte> destination)
    {
        data.ThrowIfDisposed();
        while (!destination.IsEmpty)
        {
            if (position < _bufferOffset || position >= _bufferOffset + _bufferLength)
            {
                // Large reads already amortize the source call; avoid an extra copy.
                if (destination.Length >= bufferSize)
                {
                    data.ReadExactly(position, destination);
                    return;
                }
                int length = (int)Math.Min(bufferSize, data.Length - position);
                _bufferLength = 0;
                data.ReadExactly(position, _buffer.AsSpan(0, length));
                _bufferOffset = position;
                _bufferLength = length;
            }
            int start = (int)(position - _bufferOffset);
            int take = Math.Min(destination.Length, _bufferLength - start);
            _buffer.AsSpan(start, take).CopyTo(destination);
            destination = destination[take..];
            position += take;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && _buffer is not null)
        {
            ArrayPool<byte>.Shared.Return(_buffer);
            _buffer = null;
        }
        base.Dispose(disposing);
    }
}
