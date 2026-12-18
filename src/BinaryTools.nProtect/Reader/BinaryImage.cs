using System.Buffers.Binary;
using System.Text;
using BinaryTools.IO;

namespace BinaryTools.NProtect;

internal static class BinaryImage
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal static int End(int address, int size)
    {
        if (address < 0 || size < 0 || size > int.MaxValue - address)
        {
            throw new InvalidDataException($"Invalid image range at 0x{address:X} with size 0x{size:X}.");
        }
        return address + size;
    }

    internal static int Index(ulong value)
    {
        if (value > (ulong)Array.MaxLength)
        {
            throw new NotSupportedException($"Image address or size 0x{value:X} exceeds the managed buffer limit.");
        }
        return (int)value;
    }

    internal static int Align(int value, int alignment) => End(value, alignment - 1) & ~(alignment - 1);

    internal static Span<byte> Slice(byte[] data, int address, int size)
    {
        if (End(address, size) > data.Length)
        {
            throw new InvalidDataException($"Image range at 0x{address:X} with size 0x{size:X} exceeds 0x{data.Length:X} bytes.");
        }
        return data.AsSpan(address, size);
    }

    internal static ushort U16(byte[] data, int address) => BinaryPrimitives.ReadUInt16LittleEndian(Slice(data, address, 2));

    internal static uint U32(byte[] data, int address) => BinaryPrimitives.ReadUInt32LittleEndian(Slice(data, address, 4));

    internal static ulong U64(byte[] data, int address) => BinaryPrimitives.ReadUInt64LittleEndian(Slice(data, address, 8));

    internal static int I32(byte[] data, int address) => Index(U32(data, address));

    internal static int I64(byte[] data, int address) => Index(U64(data, address));

    internal static void W16(byte[] data, int address, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(Slice(data, address, 2), value);

    internal static void W32(byte[] data, int address, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(Slice(data, address, 4), value);

    internal static void W64(byte[] data, int address, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(Slice(data, address, 8), value);

    internal static byte[] Read(BinaryData data, long address, int size) => data.Slice(address, size).ReadBytes();

    internal static string Text(byte[] data, ImageRange strings, int offset)
    {
        Span<byte> tail = Slice(data, strings.Address, strings.Size);
        if ((uint)offset >= (uint)tail.Length)
        {
            throw new InvalidDataException($"Invalid string offset 0x{offset:X} in table at 0x{strings.Address:X}.");
        }
        int length = tail[offset..].IndexOf((byte)0);
        if (length < 0)
        {
            throw new InvalidDataException($"Unterminated string at 0x{strings.Address + offset:X}.");
        }
        try
        {
            return Utf8.GetString(tail.Slice(offset, length));
        }
        catch (DecoderFallbackException error)
        {
            throw new InvalidDataException($"Invalid UTF-8 string at 0x{strings.Address + offset:X}.", error);
        }
    }
}
