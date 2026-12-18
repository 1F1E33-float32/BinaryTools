using System.Buffers.Binary;

namespace BinaryTools.IO;

/// <summary>Endian-aware primitive encoding over spans.</summary>
public static class Endian
{
    public static ushort ReadUInt16(ReadOnlySpan<byte> data, ByteOrder byteOrder = ByteOrder.LittleEndian) =>
        byteOrder == ByteOrder.BigEndian ? BinaryPrimitives.ReadUInt16BigEndian(data) : BinaryPrimitives.ReadUInt16LittleEndian(data);

    public static uint ReadUInt32(ReadOnlySpan<byte> data, ByteOrder byteOrder = ByteOrder.LittleEndian) =>
        byteOrder == ByteOrder.BigEndian ? BinaryPrimitives.ReadUInt32BigEndian(data) : BinaryPrimitives.ReadUInt32LittleEndian(data);

    public static ulong ReadUInt64(ReadOnlySpan<byte> data, ByteOrder byteOrder = ByteOrder.LittleEndian) =>
        byteOrder == ByteOrder.BigEndian ? BinaryPrimitives.ReadUInt64BigEndian(data) : BinaryPrimitives.ReadUInt64LittleEndian(data);

    public static void WriteUInt16(Span<byte> destination, ushort value, ByteOrder byteOrder = ByteOrder.LittleEndian)
    {
        if (byteOrder == ByteOrder.BigEndian)
        {
            BinaryPrimitives.WriteUInt16BigEndian(destination, value);
        }
        else
        {
            BinaryPrimitives.WriteUInt16LittleEndian(destination, value);
        }
    }

    public static void WriteUInt32(Span<byte> destination, uint value, ByteOrder byteOrder = ByteOrder.LittleEndian)
    {
        if (byteOrder == ByteOrder.BigEndian)
        {
            BinaryPrimitives.WriteUInt32BigEndian(destination, value);
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(destination, value);
        }
    }

    public static void WriteUInt64(Span<byte> destination, ulong value, ByteOrder byteOrder = ByteOrder.LittleEndian)
    {
        if (byteOrder == ByteOrder.BigEndian)
        {
            BinaryPrimitives.WriteUInt64BigEndian(destination, value);
        }
        else
        {
            BinaryPrimitives.WriteUInt64LittleEndian(destination, value);
        }
    }
}
