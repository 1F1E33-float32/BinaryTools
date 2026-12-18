namespace BinaryTools.IO;

/// <summary>A bounded view of a shared source. Payload bytes are read only on request.</summary>
public sealed class BinaryData
{
    private readonly BinarySourceReader _source;
    public long Offset { get; }
    public long Length { get; }

    internal BinaryData(BinarySourceReader source, long offset, long length)
    {
        _source = source;
        Offset = offset;
        Length = length;
    }

    /// <summary>A view over an in-memory buffer.</summary>
    public static BinaryData FromBytes(byte[] bytes) => new BinarySourceReader(bytes).Data;

    internal void ThrowIfDisposed() => _source.ThrowIfDisposed();

    /// <summary>The seek-penalty disk file behind this view, when reads of it are queued.</summary>
    internal DiskFile? Disk => _source.Disk;

    public BinaryData Slice(long offset, long length)
    {
        ThrowIfDisposed();
        ValidateRange(offset, length);
        return new BinaryData(_source, Offset + offset, length);
    }

    public void ReadExactly(long offset, Span<byte> destination)
    {
        ValidateRange(offset, destination.Length);
        _source.ReadExactly(Offset + offset, destination);
    }

    /// <summary>Reads a single byte at an offset relative to this view.</summary>
    public byte ReadByte(long offset)
    {
        Span<byte> raw = stackalloc byte[1];
        ReadExactly(offset, raw);
        return raw[0];
    }

    /// <summary>Reads a UInt16 at an offset relative to this view.</summary>
    public ushort ReadUInt16(long offset, ByteOrder byteOrder = ByteOrder.LittleEndian)
    {
        Span<byte> raw = stackalloc byte[sizeof(ushort)];
        ReadExactly(offset, raw);
        return Endian.ReadUInt16(raw, byteOrder);
    }

    /// <summary>Reads a UInt32 at an offset relative to this view.</summary>
    public uint ReadUInt32(long offset, ByteOrder byteOrder = ByteOrder.LittleEndian)
    {
        Span<byte> raw = stackalloc byte[sizeof(uint)];
        ReadExactly(offset, raw);
        return Endian.ReadUInt32(raw, byteOrder);
    }

    /// <summary>Reads an Int32 at an offset relative to this view.</summary>
    public int ReadInt32(long offset, ByteOrder byteOrder = ByteOrder.LittleEndian) => unchecked((int)ReadUInt32(offset, byteOrder));

    /// <summary>Reads a UInt64 at an offset relative to this view.</summary>
    public ulong ReadUInt64(long offset, ByteOrder byteOrder = ByteOrder.LittleEndian)
    {
        Span<byte> raw = stackalloc byte[sizeof(ulong)];
        ReadExactly(offset, raw);
        return Endian.ReadUInt64(raw, byteOrder);
    }

    /// <summary>Reads an Int64 at an offset relative to this view.</summary>
    public long ReadInt64(long offset, ByteOrder byteOrder = ByteOrder.LittleEndian) => unchecked((long)ReadUInt64(offset, byteOrder));

    public byte[] ReadBytes()
    {
        if (Length > Array.MaxLength)
        {
            throw new NotSupportedException("Use OpenRead for payloads larger than a managed array.");
        }
        byte[] result = new byte[Length];
        ReadExactly(0, result);
        return result;
    }

    /// <summary>Creates a seekable stream with its own cursor; disposing it does not close the source.</summary>
    public Stream OpenRead()
    {
        ThrowIfDisposed();
        return new SliceStreamReader(this);
    }

    /// <summary>Creates an independent read-ahead stream with a pooled, bounded buffer. Dispose it to return the buffer.</summary>
    public Stream OpenRead(int bufferSize)
    {
        ThrowIfDisposed();
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bufferSize);
        return new BufferedSliceStreamReader(this, bufferSize);
    }

    private void ValidateRange(long offset, long length)
    {
        if (offset < 0 || length < 0 || offset > Length || length > Length - offset)
        {
            throw new InvalidDataException($"Read outside slice at 0x{Offset:X} + 0x{offset:X}.");
        }
    }
}
