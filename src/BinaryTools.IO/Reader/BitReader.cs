namespace BinaryTools.IO;

/// <summary>读取 Vorbis 使用的低位优先位流，单次最多 32 位。</summary>
public sealed class BitReader(ReadOnlyMemory<byte> data)
{
    public int Position { get; private set; }
    public int Remaining => checked(data.Length * 8) - Position;

    public uint Read(int bits)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bits);
        if (bits > 32 || bits > Remaining)
        {
            throw new InvalidDataException("Bit field exceeds its packet bounds.");
        }
        uint value = 0;
        int written = 0;
        while (written < bits)
        {
            int shift = Position & 7;
            int take = Math.Min(8 - shift, bits - written);
            uint part = (uint)(data.Span[Position >> 3] >> shift) & ((1U << take) - 1);
            value |= part << written;
            Position += take;
            written += take;
        }
        return value;
    }
}
