using System.Text;

namespace BinaryTools.IO;

/// <summary>Writes endian-aware primitives to a writable stream, mirroring <see cref="BinaryDataReader"/>.</summary>
public sealed class BinaryDataWriter(Stream stream, ByteOrder byteOrder = ByteOrder.LittleEndian, bool leaveOpen = false) : IDisposable
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    public ByteOrder ByteOrder { get; } = byteOrder;

    /// <summary>The underlying stream position; seeking requires a seekable stream.</summary>
    public long Position
    {
        get => stream.Position;
        set => stream.Position = value;
    }

    public void WriteByte(byte value) => stream.WriteByte(value);

    public void WriteUInt16(ushort value)
    {
        Span<byte> raw = stackalloc byte[2];
        Endian.WriteUInt16(raw, value, ByteOrder);
        Write(raw);
    }

    public void WriteUInt32(uint value)
    {
        Span<byte> raw = stackalloc byte[4];
        Endian.WriteUInt32(raw, value, ByteOrder);
        Write(raw);
    }

    public void WriteInt32(int value) => WriteUInt32(unchecked((uint)value));

    public void WriteUInt64(ulong value)
    {
        Span<byte> raw = stackalloc byte[8];
        Endian.WriteUInt64(raw, value, ByteOrder);
        Write(raw);
    }

    public void WriteInt64(long value) => WriteUInt64(unchecked((ulong)value));

    public void WriteSingle(float value) => WriteUInt32(BitConverter.SingleToUInt32Bits(value));

    public void WriteFourCc(string value)
    {
        if (value.Length != 4 || !Ascii.IsValid(value))
        {
            throw new ArgumentException("A FourCC must contain exactly four ASCII characters.", nameof(value));
        }
        Span<byte> raw = stackalloc byte[4];
        Encoding.ASCII.GetBytes(value, raw);
        Write(raw);
    }

    public void WriteUtf8(string value, bool nullTerminated = false)
    {
        Write(StrictUtf8.GetBytes(value));
        if (nullTerminated)
        {
            WriteByte(0);
        }
    }

    public void Align(int alignment = 4)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(alignment);
        for (long padding = (alignment - (Position % alignment)) % alignment; padding > 0; padding--)
        {
            WriteByte(0);
        }
    }

    /// <summary>Writes a byte-length-prefixed UTF-8 string followed by alignment padding.</summary>
    public void WriteAlignedUtf8(string value, int alignment = 4)
    {
        byte[] bytes = StrictUtf8.GetBytes(value);
        WriteInt32(bytes.Length);
        Write(bytes);
        Align(alignment);
    }

    public void Write(ReadOnlySpan<byte> data) => stream.Write(data);

    public void Dispose()
    {
        if (!leaveOpen)
        {
            stream.Dispose();
        }
    }
}
