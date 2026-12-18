using System.Buffers;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class WindowsHuffman
{
    internal static byte[] Snapshot(ReadOnlySpan<byte> table, CancellationToken token)
    {
        bool[] visited = new bool[32769];
        Stack<int> pending = new(256);
        for (int index = 0; index < 256; index++)
        {
            pending.Push(index);
        }
        int last = 255;
        while (pending.TryPop(out int index))
        {
            token.ThrowIfCancellationRequested();
            if (visited[index])
            {
                continue;
            }
            visited[index] = true;
            last = Math.Max(last, index);
            ushort value = Node(table, index);
            if ((value & 0x8000) == 0)
            {
                pending.Push(value);
                pending.Push(value + 1);
            }
        }
        return table[..((last + 1) * 3)].ToArray();
    }

    internal static void Decode(
        ReadOnlySpan<byte> source,
        ReadOnlySpan<byte> table,
        Span<byte> image,
        int destination,
        int size,
        CancellationToken token
    )
    {
        // The loader copies the compressed bytes before expanding a buffer that may overlap its source.
        byte[] scratch = ArrayPool<byte>.Shared.Rent(source.Length + 3);
        try
        {
            source.CopyTo(scratch);
            scratch.AsSpan(source.Length, 3).Clear();
            long bit = 0;
            int written = 0;
            int pending = 0;
            while ((bit >> 3) < source.Length && written < size)
            {
                token.ThrowIfCancellationRequested();
                uint word = Endian.ReadUInt32(scratch.AsSpan((int)(bit >> 3))) >> (int)(bit & 7);
                int index = (byte)word;
                ushort symbol = Node(table, index);
                int bits = table[index * 3 + 2];
                while ((symbol & 0x8000) == 0)
                {
                    if (bits >= 32)
                    {
                        throw new InvalidDataException("PE Huffman branch exceeds the 32-bit lookup window.");
                    }
                    index = (symbol & 0x7FFF) + (int)((word >> bits) & 1);
                    symbol = Node(table, index);
                    bits++;
                }
                if (bits > 32)
                {
                    throw new InvalidDataException($"PE Huffman leaf has invalid width {bits}.");
                }
                bit += bits;
                int payload = symbol & 0xFF;
                int step;
                int cursor = destination + written;
                switch (symbol & 0x300)
                {
                    case 0:
                        image[cursor] = (byte)payload;
                        step = 1;
                        break;
                    case 0x100:
                        if (pending > byte.MaxValue)
                        {
                            throw new InvalidDataException("PE Huffman command has a prefix larger than 16 bits.");
                        }
                        pending = (pending << 8) | payload;
                        step = 0;
                        break;
                    case 0x200:
                        step = Math.Max(1, pending) * payload;
                        if (payload is not (1 or 2 or 4) || cursor < payload || step > size - written)
                        {
                            throw new InvalidDataException($"PE Huffman run at output offset 0x{cursor:X} is outside its bounds.");
                        }
                        Span<byte> run = image.Slice(cursor, step);
                        ReadOnlySpan<byte> pattern = image.Slice(cursor - payload, payload);
                        if (payload == 1)
                        {
                            run.Fill(pattern[0]);
                        }
                        else
                        {
                            for (int offset = 0; offset < run.Length; offset += payload)
                            {
                                pattern.CopyTo(run[offset..]);
                            }
                        }
                        pending = 0;
                        break;
                    default:
                        int distance = pending + payload;
                        if (distance > written || payload > size - written)
                        {
                            throw new InvalidDataException($"PE Huffman back-reference at output offset 0x{cursor:X} is outside its bounds.");
                        }
                        image.Slice(cursor - distance, payload).CopyTo(image[cursor..]);
                        pending = 0;
                        step = payload;
                        break;
                }
                if (bits == 0 && step == 0)
                {
                    throw new InvalidDataException("PE Huffman symbol consumed no input and wrote no output.");
                }
                written += step;
            }
            if (written != size)
            {
                throw new InvalidDataException($"PE Huffman output contains {written} bytes, expected {size}.");
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(scratch, clearArray: true);
        }
    }

    private static ushort Node(ReadOnlySpan<byte> table, int index)
    {
        int offset = index * 3;
        if (offset > table.Length - 3)
        {
            throw new InvalidDataException($"PE Huffman node {index} is outside its table.");
        }
        return Endian.ReadUInt16(table[offset..]);
    }
}
