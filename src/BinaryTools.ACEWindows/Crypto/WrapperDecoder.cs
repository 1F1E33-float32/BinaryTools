using BinaryTools.IO;
using SharpCompress.Compressors.LZMA;

namespace BinaryTools.ACEWindows;

internal static class WrapperDecoder
{
    internal static ReadOnlySpan<byte> Magic => [0xf8, 0x57, 0x57, 0x57, 0x54];

    internal static long DecodeBlock(BinaryData data, long offset, byte[] properties, Stream output, long capacity, CancellationToken token)
    {
        byte[] boundedProperties = (byte[])properties.Clone();
        Endian.WriteUInt32(boundedProperties.AsSpan(1), (uint)Math.Min(Math.Min(Endian.ReadUInt32(properties.AsSpan(1)), capacity), 64L << 20));
        using Stream source = data.Slice(offset, data.Length - offset).OpenRead();
        try
        {
            using LzmaStream decoder = new(boundedProperties, source);
            byte[] buffer = new byte[0x10000];
            long written = 0;
            while (written < capacity)
            {
                token.ThrowIfCancellationRequested();
                int read = decoder.Read(buffer, 0, (int)Math.Min(buffer.Length, capacity - written));
                if (read == 0)
                {
                    break;
                }
                output.Write(buffer, 0, read);
                written += read;
            }
            return written;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException || ex.GetType().Namespace == typeof(LzmaStream).Namespace)
        {
            throw new InvalidDataException($"ACE VMP block at 0x{offset:X} failed LZMA decoding.", ex);
        }
    }

    internal static (uint Output, uint Input)? Sizes(BinaryData data, long offset)
    {
        if (offset < 0 || offset > data.Length - 16)
        {
            return null;
        }
        Span<byte> magic = stackalloc byte[5];
        data.ReadExactly(offset, magic);
        if (!magic.SequenceEqual(Magic))
        {
            return null;
        }
        uint output = unchecked((data.ReadUInt32(offset + 8) ^ 0x8a0568c1) + 0x387c84a4);
        uint input = unchecked((data.ReadUInt32(offset + 12) ^ 0x91b06540) - 0x41cf9040);
        return input < 5 ? null : (output, input);
    }

    internal static byte[] Decode(BinaryData data, long offset, uint dictionary, CancellationToken token)
    {
        (uint size, uint inputSize) =
            Sizes(data, offset) ?? throw new InvalidDataException($"ACE WWWT wrapper at 0x{offset:X} has an invalid header.");
        if (size == 0 || size > Array.MaxLength)
        {
            throw new InvalidDataException($"ACE WWWT wrapper at 0x{offset:X} has invalid output size 0x{size:X}.");
        }
        using Stream source = data.Slice(offset + 16, inputSize).OpenRead();
        byte[] properties = new byte[5];
        properties[0] = 0x5d;
        Endian.WriteUInt32(properties.AsSpan(1), dictionary);
        try
        {
            using LzmaStream decoder = new(properties, source, inputSize, size);
            byte[] output = new byte[size];
            for (int at = 0; at < output.Length; at += 0x10000)
            {
                token.ThrowIfCancellationRequested();
                decoder.ReadExactly(output.AsSpan(at, Math.Min(0x10000, output.Length - at)));
            }
            if (decoder.ReadByte() != -1)
            {
                throw new InvalidDataException("Decoded bytes exceed the declared output size.");
            }
            return output;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException || ex.GetType().Namespace == typeof(LzmaStream).Namespace)
        {
            throw new InvalidDataException($"ACE WWWT wrapper at 0x{offset:X} failed LZMA decoding: {ErrorMessage.DescribeCauses(ex)}", ex);
        }
    }
}
