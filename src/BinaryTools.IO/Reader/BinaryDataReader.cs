using System.Text;

namespace BinaryTools.IO;

/// <summary>Reads endian-aware primitives from a bounded view using an independent cursor.</summary>
public sealed class BinaryDataReader(BinaryData data, ByteOrder byteOrder = ByteOrder.LittleEndian)
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    public ByteOrder ByteOrder { get; } = byteOrder;
    public long Position { get; private set; }
    public long Remaining => data.Length - Position;

    /// <summary>Guesses byte order by selecting the smaller interpretation of a UInt32 at the given offset.</summary>
    public static ByteOrder GuessByteOrder32(BinaryData data, long offset)
    {
        Span<byte> raw = stackalloc byte[4];
        data.ReadExactly(offset, raw);
        return Endian.ReadUInt32(raw) <= Endian.ReadUInt32(raw, ByteOrder.BigEndian) ? ByteOrder.LittleEndian : ByteOrder.BigEndian;
    }

    public byte ReadByte()
    {
        Span<byte> raw = stackalloc byte[1];
        ReadExactly(raw);
        return raw[0];
    }

    public sbyte ReadSByte() => unchecked((sbyte)ReadByte());

    public ushort ReadUInt16()
    {
        Span<byte> raw = stackalloc byte[2];
        ReadExactly(raw);
        return Endian.ReadUInt16(raw, ByteOrder);
    }

    public short ReadInt16() => unchecked((short)ReadUInt16());

    public uint ReadUInt32()
    {
        Span<byte> raw = stackalloc byte[4];
        ReadExactly(raw);
        return Endian.ReadUInt32(raw, ByteOrder);
    }

    public int ReadInt32() => unchecked((int)ReadUInt32());

    public ulong ReadUInt64()
    {
        Span<byte> raw = stackalloc byte[8];
        ReadExactly(raw);
        return Endian.ReadUInt64(raw, ByteOrder);
    }

    public long ReadInt64() => unchecked((long)ReadUInt64());

    public float ReadSingle() => BitConverter.UInt32BitsToSingle(ReadUInt32());

    public double ReadDouble() => BitConverter.UInt64BitsToDouble(ReadUInt64());

    public string ReadFourCc()
    {
        Span<byte> raw = stackalloc byte[4];
        ReadExactly(raw);
        return Encoding.ASCII.GetString(raw);
    }

    /// <summary>Reads unsigned base-128 groups most-significant first, independently of ByteOrder.</summary>
    public uint Read7BitEncodedUInt32BigEndian()
    {
        uint result = 0;
        for (int i = 0; i < 5; i++)
        {
            byte part = ReadByte();
            if (result > (uint.MaxValue >> 7))
            {
                throw new InvalidDataException("Base-128 integer overflows UInt32.");
            }
            result = (result << 7) | (uint)(part & 0x7F);
            if ((part & 0x80) == 0)
            {
                return result;
            }
        }
        throw new InvalidDataException("Unterminated base-128 integer.");
    }

    public void Skip(long length)
    {
        if (length < 0 || length > Remaining)
        {
            throw new InvalidDataException("Field exceeds its enclosing record.");
        }
        Position += length;
    }

    /// <summary>Returns a lazy view of the next bytes and advances the cursor without reading the payload.</summary>
    public BinaryData ReadData(long length)
    {
        BinaryData slice = data.Slice(Position, length);
        Position += length;
        return slice;
    }

    public string ReadUtf8(int length) => StrictUtf8.GetString(ReadData(length).ReadBytes()).TrimEnd('\0');

    public void Align(int alignment = 4)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(alignment);
        Skip((alignment - (Position % alignment)) % alignment);
    }

    /// <summary>Reads a byte-length-prefixed UTF-8 string followed by alignment padding.</summary>
    public string ReadAlignedUtf8(int alignment = 4)
    {
        string value = ReadUtf8(ReadInt32());
        Align(alignment);
        return value;
    }

    public string ReadNullTerminatedUtf8()
    {
        long start = Position;
        while (Remaining != 0)
        {
            if (ReadByte() == 0)
            {
                return StrictUtf8.GetString(data.Slice(start, Position - start - 1).ReadBytes());
            }
        }
        throw new InvalidDataException("Unterminated UTF-8 string.");
    }

    /// <summary>Rejects element counts that cannot fit in the remaining bytes.</summary>
    public int ValidateCount(uint count, int minimumSize)
    {
        if (count > int.MaxValue || count > Remaining / minimumSize)
        {
            throw new InvalidDataException($"Impossible element count {count} in {Remaining} bytes.");
        }
        return (int)count;
    }

    public void RequireEnd()
    {
        if (Remaining != 0)
        {
            throw new InvalidDataException($"Unexpected trailing bytes: {Remaining}.");
        }
    }

    public void ReadExactly(Span<byte> destination)
    {
        data.ReadExactly(Position, destination);
        Position += destination.Length;
    }
}
