using System.Buffers;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal sealed class AndroidContainerReader(AndroidModuleCipher cipher, CancellationToken cancellationToken)
{
    internal byte[] Decode(BinaryData data, uint expectedSize, long outputLimit, long workingLimit)
    {
        if (expectedSize > outputLimit || expectedSize > Array.MaxLength)
        {
            throw new InvalidDataException($"Android container at 0x{data.Offset:X} exceeds the decoded size limit.");
        }
        Container container = Read(data, expectedSize, workingLimit);
        return Decode(container, outputLimit);
    }

    internal byte[] Decode(Container container, long outputLimit)
    {
        if (container.Size > outputLimit || container.Size > Array.MaxLength)
        {
            throw new InvalidDataException($"Android container output of {container.Size} bytes exceeds the decoded size limit.");
        }
        byte[] output = new byte[container.Size];
        Decode(container, output, null, null, outputLimit);
        return output;
    }

    internal Container Read(BinaryData data, uint expectedSize, long workingLimit)
    {
        (uint size, int segments, bool skipAes, int treeSize, uint state) = ReadHeader(data);
        if (size != expectedSize || segments == 0 || treeSize < 256 * 3 || treeSize > 0x1B00 || treeSize % 3 != 0)
        {
            throw new InvalidDataException($"Android container at 0x{data.Offset:X} has invalid output size, segment count or Huffman tree length.");
        }
        byte[] tree = data.Slice(12, treeSize).ReadBytes();
        DecodeTree(tree, state);
        int tableStart = (12 + treeSize + 3) & ~3;
        byte[] table = data.Slice(tableStart, segments * 8).ReadBytes();
        DecodeTable(table, state);
        BinaryData[] bodies = new BinaryData[segments];
        long end = 0;
        for (int segment = 0; segment < segments; segment++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            uint offset = Endian.ReadUInt32(table.AsSpan(segment * 8));
            uint length = Endian.ReadUInt32(table.AsSpan(segment * 8 + 4));
            if (
                length < 16
                || length > workingLimit
                || length > Array.MaxLength
                || offset < tableStart + table.Length
                || (long)offset + length > data.Length
            )
            {
                throw new InvalidDataException($"Android container segment {segment} at 0x{data.Offset + offset:X} has invalid stored bounds.");
            }
            bodies[segment] = data.Slice(offset, length);
            end = Math.Max(end, (long)offset + length);
        }
        return new(size, end, skipAes, tree, bodies);
    }

    internal void Write(Container container, Action<long, int> validate, ReadOnlySpanAction<byte, long> write, long workingLimit) =>
        Decode(container, [], validate, write, workingLimit);

    private void Decode(Container container, Span<byte> output, Action<long, int>? validate, ReadOnlySpanAction<byte, long>? write, long workingLimit)
    {
        HuffmanDecoder decoder = new(container.Tree, cancellationToken);
        long remaining = workingLimit;
        foreach (BinaryData segment in container.Segments)
        {
            cancellationToken.ThrowIfCancellationRequested();
            byte[] body = segment.ReadBytes();
            cipher.Transform(body, container.SkipAes, cancellationToken);
            DecodeSegment(body, output, container.Size, decoder, segment.Offset, validate, write, ref remaining, cancellationToken);
        }
    }

    private (uint Size, int Segments, bool SkipAes, int TreeSize, uint State) ReadHeader(BinaryData data)
    {
        unchecked
        {
            uint square = cipher.Seed * cipher.Seed;
            uint state = (square >> 17) ^ (square << 11);
            uint size = (0xA21DFB3AU << (int)(state & 7)) + state * 0xF87B337C + AndroidModuleCipher.Multiply(data.ReadUInt32(0));
            uint flags = AndroidModuleCipher.Multiply(data.ReadUInt32(4)) ^ (state + 0xBD19C63C + (0x416E2AF2U >> (int)(state & 0xD)));
            uint tree = (0x643A3A3BU << (int)(state & 0xB)) - (state ^ 0x3B2BF538) + AndroidModuleCipher.Multiply(data.ReadUInt32(8));
            return (size, (int)(flags & 0xFF), ((flags >> 8) & 0xFF) == 1, (int)tree, state);
        }
    }

    private static void DecodeTree(Span<byte> tree, uint state)
    {
        unchecked
        {
            for (int offset = 0; offset <= tree.Length - 4; offset += 4)
            {
                Span<byte> word = tree[offset..];
                Endian.WriteUInt32(word, AndroidModuleCipher.Multiply(Endian.ReadUInt32(word)));
            }
            uint value = (state + 0xF1CB5B81) * state;
            uint delta = value - 0x23B32203 * state;
            for (int index = 0; index < tree.Length; index++)
            {
                uint left = AndroidModuleCipher.Multiply(value << (index & 0x1B));
                uint right = delta >> (index & 0x17);
                tree[index] += (byte)((left - right) >> (index & 0x1F));
            }
        }
    }

    private static void DecodeTable(Span<byte> table, uint state)
    {
        unchecked
        {
            uint value = (state + 0xB31F451C) * state;
            uint xor = value << 3;
            uint add = value - 0x822FE82D * state;
            for (int offset = 0; offset < table.Length; offset += 4)
            {
                Span<byte> word = table[offset..];
                uint decoded = AndroidModuleCipher.Multiply(Endian.ReadUInt32(word) ^ xor) + (add >> ((offset & 7) + 5));
                Endian.WriteUInt32(word, decoded);
            }
        }
    }

    private static void DecodeSegment(
        ReadOnlySpan<byte> body,
        Span<byte> output,
        uint imageSize,
        HuffmanDecoder decoder,
        long fileOffset,
        Action<long, int>? validate,
        ReadOnlySpanAction<byte, long>? write,
        ref long remaining,
        CancellationToken cancellationToken
    )
    {
        uint baseOffset = Endian.ReadUInt32(body);
        uint writerCount = Endian.ReadUInt32(body[4..]);
        uint tableOffset = Endian.ReadUInt32(body[8..]);
        uint dataOffset = Endian.ReadUInt32(body[12..]);
        if ((long)tableOffset + writerCount * 16L > body.Length || dataOffset > body.Length)
        {
            throw new InvalidDataException($"Android segment at 0x{fileOffset:X} has invalid writer table or data bounds.");
        }

        int source = (int)dataOffset;
        for (int writer = 0; writer < writerCount; writer++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ReadOnlySpan<byte> record = body[((int)tableOffset + writer * 16)..];
            long target = (long)baseOffset + Endian.ReadUInt32(record);
            uint outputSize = Endian.ReadUInt32(record[4..]);
            uint storedSize = Endian.ReadUInt32(record[8..]);
            if (
                Endian.ReadUInt32(record[12..]) != 0
                || (long)source + storedSize > body.Length
                || target + outputSize > imageSize
                || outputSize > Array.MaxLength
            )
            {
                throw new InvalidDataException($"Android segment at 0x{fileOffset:X} writer {writer} exceeds the input or output.");
            }
            ReadOnlySpan<byte> encoded = body.Slice(source, (int)storedSize);
            validate?.Invoke(target, (int)outputSize);
            byte[]? rented = null;
            try
            {
                if (storedSize != outputSize)
                {
                    Span<byte> destination;
                    if (write is null)
                    {
                        destination = output.Slice((int)target, (int)outputSize);
                    }
                    else
                    {
                        if (outputSize > remaining)
                        {
                            throw new InvalidDataException("Android compressed writers exceed the decoded byte limit.");
                        }
                        remaining -= outputSize;
                        rented = ArrayPool<byte>.Shared.Rent((int)outputSize);
                        destination = rented.AsSpan(0, (int)outputSize);
                    }
                    decoder.Decode(encoded, destination, cancellationToken);
                    if (write is not null)
                    {
                        write(destination, target);
                    }
                }
                else if (write is not null)
                {
                    write(encoded, target);
                }
                else
                {
                    encoded.CopyTo(output[(int)target..]);
                }
            }
            catch (InvalidDataException error)
            {
                throw new InvalidDataException($"Android segment at 0x{fileOffset:X} writer {writer}. {error.Message}", error);
            }
            finally
            {
                if (rented is not null)
                {
                    ArrayPool<byte>.Shared.Return(rented, clearArray: true);
                }
            }
            source += (int)storedSize;
        }
    }

    internal sealed record Container(uint Size, long EncodedEnd, bool SkipAes, byte[] Tree, BinaryData[] Segments);

    private sealed class HuffmanDecoder
    {
        private readonly byte[] _tree;
        private readonly Code[] _lookup = new Code[ushort.MaxValue + 1];

        internal HuffmanDecoder(byte[] tree, CancellationToken cancellationToken)
        {
            _tree = tree;
            for (int prefix = 0; prefix < _lookup.Length; prefix++)
            {
                if ((prefix & 0xFF) == 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                }
                Code code = ReadCode((uint)prefix);
                if (code.Bits <= 16)
                {
                    _lookup[prefix] = code;
                }
            }
        }

        internal void Decode(ReadOnlySpan<byte> source, Span<byte> output, CancellationToken cancellationToken)
        {
            ulong bits = 0;
            int available = 0;
            int position = 0;
            int target = 0;
            int prefix = 0;
            long consumed = 0;
            while (target < output.Length)
            {
                cancellationToken.ThrowIfCancellationRequested();
                while (available < 32 && position < source.Length)
                {
                    bits |= (ulong)source[position++] << available;
                    available += 8;
                }
                Code code = _lookup[(ushort)bits];
                if (code.Bits == 0)
                {
                    code = ReadCode((uint)bits);
                }
                if (code.Bits > available)
                {
                    throw new InvalidDataException("Android compressed data ends inside a Huffman code.");
                }
                available -= code.Bits;
                consumed += code.Bits;
                bits >>= code.Bits;
                int value = code.Symbol & 0xFF;

                switch (code.Symbol & 0x300)
                {
                    case 0:
                        output[target++] = (byte)value;
                        break;
                    case 0x100:
                        if (prefix > byte.MaxValue)
                        {
                            throw new InvalidDataException("Android compressed command has an overlong prefix.");
                        }
                        prefix = (prefix << 8) | value;
                        break;
                    case 0x200:
                        int length = value * Math.Max(1, prefix);
                        if (value is not (1 or 2 or 4) || value > target || length > output.Length - target)
                        {
                            throw new InvalidDataException("Android compressed pattern is outside the writer output.");
                        }
                        int end = target + length;
                        while (target < end)
                        {
                            output.Slice(target - value, value).CopyTo(output[target..]);
                            target += value;
                        }
                        prefix = 0;
                        break;
                    case 0x300:
                        int distance = prefix + value;
                        if (distance > target || value > output.Length - target)
                        {
                            throw new InvalidDataException("Android compressed back-reference is outside the writer output.");
                        }
                        output.Slice(target - distance, value).CopyTo(output[target..]);
                        target += value;
                        prefix = 0;
                        break;
                }
            }
            if ((consumed + 7) / 8 != source.Length)
            {
                throw new InvalidDataException("Android compressed writer has trailing bytes.");
            }
        }

        private Code ReadCode(uint prefix)
        {
            int index = (byte)prefix;
            int bits = 0;
            while (true)
            {
                int offset = index * 3;
                if (offset > _tree.Length - 3)
                {
                    throw new InvalidDataException($"Android Huffman node {index} is outside the tree.");
                }
                ushort word = Endian.ReadUInt16(_tree.AsSpan(offset));
                int value = word & 0x7FFF;
                if ((word & 0x8000) != 0)
                {
                    int width = bits == 0 ? _tree[offset + 2] : bits;
                    if (width is < 1 or > 32)
                    {
                        throw new InvalidDataException($"Android Huffman node {index} has an invalid width.");
                    }
                    return new((ushort)value, (byte)width);
                }
                if (bits == 0)
                {
                    bits = _tree[offset + 2];
                }
                if (bits >= 31)
                {
                    throw new InvalidDataException("Android Huffman branch exceeds the native bit window.");
                }
                index = value + (int)((prefix >> bits) & 1);
                bits++;
            }
        }

        private readonly record struct Code(ushort Symbol, byte Bits);
    }
}
