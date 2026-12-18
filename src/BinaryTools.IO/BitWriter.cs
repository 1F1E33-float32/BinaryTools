namespace BinaryTools.IO;

/// <summary>写入低位优先位流；结果的最后一个字节使用零补齐。</summary>
public sealed class BitWriter
{
    private byte[] _data = new byte[256];
    public int Position { get; private set; }

    public void Write(uint value, int bits)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bits);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(bits, 32);
        int length = checked((Position + bits + 7) / 8);
        if (length > _data.Length)
        {
            Array.Resize(ref _data, Math.Max(length, checked(_data.Length * 2)));
        }
        int written = 0;
        while (written < bits)
        {
            int shift = Position & 7;
            int take = Math.Min(8 - shift, bits - written);
            uint part = (value >> written) & ((1U << take) - 1);
            _data[Position >> 3] |= (byte)(part << shift);
            Position += take;
            written += take;
        }
    }

    public byte[] ToArray() => _data.AsSpan(0, (Position + 7) / 8).ToArray();
}
