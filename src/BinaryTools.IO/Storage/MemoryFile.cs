namespace BinaryTools.IO;

/// <summary>A seekable scratch file backed only by memory. Truncation and disposal clear and release discarded pages.</summary>
public sealed class MemoryFile : Stream
{
    private const int PageSize = 64 * 1024;
    private Dictionary<long, byte[]> _pages = [];
    private long _length;
    private long _position;
    private bool _disposed;

    public override bool CanRead => !_disposed;
    public override bool CanSeek => !_disposed;
    public override bool CanWrite => !_disposed;
    public override long Length
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _length;
        }
    }

    public override long Position
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _position;
        }
        set
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            _position = value;
        }
    }

    public override long Seek(long offset, SeekOrigin origin)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        long start = origin switch
        {
            SeekOrigin.Begin => 0,
            SeekOrigin.Current => Position,
            SeekOrigin.End => Length,
            _ => throw new ArgumentOutOfRangeException(nameof(origin)),
        };
        if (offset < -start || offset > long.MaxValue - start)
        {
            throw new IOException("Seek outside the memory file address range.");
        }
        return Position = start + offset;
    }

    public override void Flush() => ObjectDisposedException.ThrowIf(_disposed, this);

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        int total = 0;
        while (!buffer.IsEmpty && _position < _length)
        {
            int offset = (int)(_position % PageSize);
            int count = (int)Math.Min(_length - _position, Math.Min(buffer.Length, PageSize - offset));
            if (_pages.TryGetValue(_position / PageSize, out byte[]? page))
            {
                page.AsSpan(offset, count).CopyTo(buffer);
            }
            else
            {
                buffer[..count].Clear();
            }
            buffer = buffer[count..];
            _position += count;
            total += count;
        }
        return total;
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        Write(buffer.AsSpan(offset, count));
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (buffer.Length > long.MaxValue - _position)
        {
            throw new IOException("Write exceeds the memory file address range.");
        }
        while (!buffer.IsEmpty)
        {
            long index = _position / PageSize;
            int offset = (int)(_position % PageSize);
            int count = Math.Min(buffer.Length, PageSize - offset);
            if (!_pages.TryGetValue(index, out byte[]? page))
            {
                page = new byte[PageSize];
                _pages.Add(index, page);
            }
            buffer[..count].CopyTo(page.AsSpan(offset));
            buffer = buffer[count..];
            _position += count;
            _length = Math.Max(_length, _position);
        }
    }

    public override void SetLength(long value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegative(value);
        if (value < _length)
        {
            foreach ((long index, byte[] page) in _pages)
            {
                long start = index * PageSize;
                if (start >= value)
                {
                    Array.Clear(page);
                    _pages.Remove(index);
                }
                else if (value - start < PageSize)
                {
                    page.AsSpan((int)(value - start)).Clear();
                }
            }
        }
        _length = value;
        _position = Math.Min(_position, value);
    }

    /// <summary>Moves the replacement's pages into this file, discarding its old contents and leaving the replacement empty.</summary>
    public void ReplaceWith(MemoryFile replacement)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ObjectDisposedException.ThrowIf(replacement._disposed, replacement);
        if (ReferenceEquals(this, replacement))
        {
            throw new ArgumentException("A memory file cannot replace itself.", nameof(replacement));
        }
        SetLength(0);
        (_pages, replacement._pages) = (replacement._pages, _pages);
        _length = replacement._length;
        replacement._length = 0;
        replacement._position = 0;
    }

    /// <summary>Publishes the completed file atomically without changing its cursor.</summary>
    public void Save(string path, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        AtomicFileWriter.Write(
            path,
            target =>
            {
                byte[]? zeros = null;
                for (long offset = 0; offset < _length; )
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    int count = (int)Math.Min(PageSize, _length - offset);
                    byte[] data = _pages.TryGetValue(offset / PageSize, out byte[]? page) ? page : zeros ??= new byte[PageSize];
                    target.Write(data.AsSpan(0, count));
                    offset += count;
                }
            },
            cancellationToken
        );
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            SetLength(0);
            _pages = [];
            _disposed = true;
        }
        base.Dispose(disposing);
    }
}
