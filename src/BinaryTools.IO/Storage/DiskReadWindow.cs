using System.Buffers;

namespace BinaryTools.IO;

/// <summary>
/// One consumer's positional read buffer over seek-penalty disk files. Sequential refills double up to <see cref="MaxSize"/>,
/// so each disk grant moves a longer contiguous run while other workers wait; other refills restart at <see cref="InitialSize"/>.
/// Not thread-safe. Dispose it to return the pooled buffer.
/// </summary>
internal sealed class DiskReadWindow : IDisposable
{
    private const int InitialSize = 1024 * 1024;
    internal const int MaxSize = 4 * 1024 * 1024;
    private byte[]? _buffer;
    private long _owner;
    private long _offset;
    private int _length;
    private int _size = InitialSize;

    internal bool Covers(DiskFile file, long offset) => _owner == file.Id && offset >= _offset && offset - _offset < _length;

    /// <summary>A read at or shortly after the window end continues the same sequential run.</summary>
    internal bool Continues(DiskFile file, long offset) =>
        _owner == file.Id && _length > 0 && offset >= _offset + _length && offset - (_offset + _length) < _size;

    /// <summary>
    /// Copies up to <paramref name="destination"/>.Length bytes, refilling at most once; returns 0 only at end of file. Bytes a
    /// read-ahead pass holds for the current item are copied from it instead of the disk.
    /// </summary>
    internal int Read(DiskFile file, long offset, Span<byte> destination)
    {
        if (destination.IsEmpty)
        {
            return 0;
        }
        if (!Covers(file, offset))
        {
            int size = NextSize(file, offset);
            if (destination.Length >= size)
            {
                // A request this large is already one contiguous transfer; reading it in place avoids a copy.
                int direct = DiskReadScope.TryRead(file, offset, destination);
                return direct >= 0 ? direct : file.Read(offset, destination);
            }
            int length = Prepare(file, offset, size);
            int filled = length == 0 ? 0 : DiskReadScope.TryRead(file, offset, _buffer.AsSpan(0, length));
            if (filled < 0)
            {
                filled = 0;
                while (filled < length)
                {
                    int read = file.Read(offset + filled, _buffer.AsSpan(filled, length - filled));
                    if (read == 0)
                    {
                        break;
                    }
                    filled += read;
                }
            }
            _length = filled;
            if (filled == 0)
            {
                return 0;
            }
        }
        return Copy(offset, destination);
    }

    internal async ValueTask<int> ReadAsync(DiskFile file, long offset, Memory<byte> destination, CancellationToken cancellationToken)
    {
        if (destination.IsEmpty)
        {
            return 0;
        }
        if (!Covers(file, offset))
        {
            int size = NextSize(file, offset);
            if (destination.Length >= size)
            {
                int direct = await DiskReadScope.TryReadAsync(file, offset, destination).ConfigureAwait(false);
                return direct >= 0 ? direct : await file.ReadAsync(offset, destination, cancellationToken).ConfigureAwait(false);
            }
            int length = Prepare(file, offset, size);
            int filled = length == 0 ? 0 : await DiskReadScope.TryReadAsync(file, offset, _buffer.AsMemory(0, length)).ConfigureAwait(false);
            if (filled < 0)
            {
                filled = 0;
                while (filled < length)
                {
                    int read = await file.ReadAsync(offset + filled, _buffer.AsMemory(filled, length - filled), cancellationToken)
                        .ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }
                    filled += read;
                }
            }
            _length = filled;
            if (filled == 0)
            {
                return 0;
            }
        }
        return Copy(offset, destination.Span);
    }

    private int NextSize(DiskFile file, long offset) => Continues(file, offset) ? Math.Min(_size * 2, MaxSize) : InitialSize;

    /// <summary>Claims the window for a refill. It covers nothing until the refill completes, so a failed read leaves no stale range.</summary>
    private int Prepare(DiskFile file, long offset, int size)
    {
        int length = (int)Math.Min(size, Math.Max(file.Length - offset, 0));
        // A restarted run drops a grown buffer, so idle windows keep about one initial window each.
        if (length > 0 && (_buffer is null || _buffer.Length < length || _buffer.Length > Math.Max(length, InitialSize) * 2))
        {
            byte[]? previous = _buffer;
            _buffer = ArrayPool<byte>.Shared.Rent(length);
            if (previous is not null)
            {
                ArrayPool<byte>.Shared.Return(previous);
            }
        }
        _owner = file.Id;
        _offset = offset;
        _length = 0;
        _size = size;
        return length;
    }

    private int Copy(long offset, Span<byte> destination)
    {
        int start = (int)(offset - _offset);
        int take = Math.Min(destination.Length, _length - start);
        _buffer.AsSpan(start, take).CopyTo(destination);
        return take;
    }

    public void Dispose()
    {
        _owner = 0;
        _length = 0;
        if (_buffer is not null)
        {
            ArrayPool<byte>.Shared.Return(_buffer);
            _buffer = null;
        }
    }
}
