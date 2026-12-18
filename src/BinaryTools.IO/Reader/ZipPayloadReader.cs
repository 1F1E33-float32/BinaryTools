using System.IO.Compression;
using System.IO.Hashing;

namespace BinaryTools.IO;

/// <summary>Provides bounded, seekable ZIP entry reads. Keep the compressed source owner alive; each stream owns its decoder and cursor.</summary>
public sealed class ZipPayloadReader : ReadOnlySeekableStreamReader
{
    private readonly ZipEntry _entry;
    private readonly Stream _compressed;
    private readonly CancellationToken _cancellationToken;
    private readonly Crc32 _crc = new();
    private readonly byte[] _skip = new byte[64 * 1024];
    private Stream _decoded;
    private long _decodedPosition;

    /// <summary>Opens stored or deflated data, enforcing the declared size and caller limit before decoding.</summary>
    public ZipPayloadReader(ZipEntry entry, long limit, CancellationToken cancellationToken)
        : base(entry.Size)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(limit);
        cancellationToken.ThrowIfCancellationRequested();
        if (entry.Size < 0 || entry.Size > limit)
        {
            throw new InvalidDataException($"ZIP entry '{entry.Name}' declares {entry.Size} bytes, exceeding the {limit}-byte limit.");
        }
        if (entry.Method is not (0 or 8))
        {
            throw new NotSupportedException($"ZIP entry '{entry.Name}' uses unsupported compression method {entry.Method}.");
        }
        _entry = entry;
        _cancellationToken = cancellationToken;
        _compressed = entry.Compressed.OpenRead(64 * 1024);
        _decoded = OpenDecoder();
    }

    protected override void ReadAt(long position, Span<byte> buffer)
    {
        _cancellationToken.ThrowIfCancellationRequested();
        if (position < _decodedPosition)
        {
            if (_entry.Method == 8)
            {
                _decoded.Dispose();
            }
            _compressed.Position = 0;
            _decoded = OpenDecoder();
            _decodedPosition = 0;
            _crc.Reset();
        }
        while (_decodedPosition < position)
        {
            ReadDecoded(_skip.AsSpan(0, (int)Math.Min(_skip.Length, position - _decodedPosition)));
        }
        ReadDecoded(buffer);
        if (_decodedPosition == Length)
        {
            VerifyEnd();
        }
    }

    /// <summary>Verifies a completely read entry against its declared length and CRC32, including empty entries.</summary>
    public void VerifyEnd()
    {
        _cancellationToken.ThrowIfCancellationRequested();
        if (_decodedPosition != Length || _decoded.ReadByte() != -1 || _crc.GetCurrentHashAsUInt32() != _entry.Crc)
        {
            throw new InvalidDataException($"ZIP entry '{_entry.Name}' failed decoded length or CRC32 validation.");
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            if (_entry.Method == 8)
            {
                _decoded.Dispose();
            }
            _compressed.Dispose();
        }
        base.Dispose(disposing);
    }

    private Stream OpenDecoder() => _entry.Method == 0 ? _compressed : new DeflateStream(_compressed, CompressionMode.Decompress, leaveOpen: true);

    private void ReadDecoded(Span<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            int read = _decoded.Read(buffer[..Math.Min(buffer.Length, _skip.Length)]);
            if (read == 0)
            {
                throw new InvalidDataException($"ZIP entry '{_entry.Name}' ends before its declared length.");
            }
            _crc.Append(buffer[..read]);
            _decodedPosition += read;
            buffer = buffer[read..];
        }
    }
}
