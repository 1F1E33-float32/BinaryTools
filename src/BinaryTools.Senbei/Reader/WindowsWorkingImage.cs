using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal sealed class WindowsWorkingImage
{
    private readonly CancellationToken _token;

    private WindowsWorkingImage(BinaryData input, long peOffset, PeProtectedPayload payload, uint seed, byte[] bytes, CancellationToken token)
    {
        Input = input;
        PeOffset = peOffset;
        Payload = payload;
        Seed = seed;
        Bytes = bytes;
        _token = token;
    }

    internal BinaryData Input { get; }
    internal long PeOffset { get; }
    internal PeProtectedPayload Payload { get; }
    internal uint Seed { get; }
    internal byte[] Bytes { get; private set; }

    internal void Grow(int size)
    {
        if (size > WindowsPayloadCipher.MaximumImageSize)
        {
            throw new InvalidDataException("PE reconstructed image would exceed its size limit.");
        }
        if (size > Bytes.Length)
        {
            byte[] bytes = Bytes;
            Array.Resize(ref bytes, size);
            Bytes = bytes;
        }
    }

    internal static (PeProtectedPayload Payload, uint Seed) ReadPayload(BinaryData source, CancellationToken token)
    {
        PeInspection info = PeInspector.Inspect(source, token);
        if (!info.HasProtectionHeader)
        {
            throw new InvalidDataException("PE image is missing the supported protection header.");
        }
        Span<uint> words = stackalloc uint[8];
        WindowsPayloadCipher.ReadHeader(source, words);
        uint imageLength = source.ReadUInt32(source.ReadUInt32(0x3C) + 80L);
        long offset = words[4] + (long)WindowsPayloadCipher.HeaderOffset;
        uint start = words[3];
        uint total = words[5];
        uint anchor = words[6];
        long prefix = (long)anchor - start + 8192;
        if (
            imageLength < WindowsPayloadCipher.HeaderOffset
            || imageLength > WindowsPayloadCipher.MaximumImageSize
            || start < WindowsPayloadCipher.HeaderOffset
            || anchor < start
            || prefix > total
            || start + (long)total > imageLength
            || offset + total > source.Length
        )
        {
            throw new InvalidDataException($"PE protected payload at file offset 0x{offset:X} has invalid source, prefix or working-image bounds.");
        }
        return (new(offset, start, total, (uint)prefix, anchor, imageLength), words[0]);
    }

    internal static WindowsWorkingImage Load(BinaryData input, CancellationToken token)
    {
        (PeProtectedPayload payload, uint seed) = ReadPayload(input, token);
        byte[] bytes = new byte[payload.ImageLength];
        WindowsWorkingImage image = new(input, input.ReadUInt32(0x3C), payload, seed, bytes, token);
        input.ReadExactly(0, bytes.AsSpan(0, WindowsPayloadCipher.HeaderOffset));
        uint prefix = payload.EncryptedPrefixLength;
        WindowsPayloadCipher.DecodePrefix(input, payload.FileOffset, image.Slice(payload.DestinationRva, prefix), seed, prefix, token);
        int remaining = (int)(payload.Length - prefix);
        input.ReadExactly(payload.FileOffset + prefix, image.Slice(payload.DestinationRva + prefix, remaining));
        image.Write32(payload.DestinationRva, WindowsPayloadCipher.HeaderOffset);
        return image;
    }

    internal void ReloadPrefix(uint length)
    {
        WindowsPayloadCipher.DecodePrefix(Input, Payload.FileOffset, Slice(Payload.DestinationRva, length), Seed, length, _token);
        Write32(Payload.DestinationRva, WindowsPayloadCipher.HeaderOffset);
    }

    internal byte Read8(long address) => Slice(address, 1)[0];

    internal ushort Read16(long address) => Endian.ReadUInt16(Slice(address, 2));

    internal uint Read32(long address) => Endian.ReadUInt32(Slice(address, 4));

    internal ulong Read64(long address) => Endian.ReadUInt64(Slice(address, 8));

    internal void Write16(long address, ushort value) => Endian.WriteUInt16(Slice(address, 2), value);

    internal void Write32(long address, uint value) => Endian.WriteUInt32(Slice(address, 4), value);

    internal void Write64(long address, ulong value) => Endian.WriteUInt64(Slice(address, 8), value);

    internal Span<byte> Slice(long address, long length)
    {
        if (address < 0 || length < 0 || address > Bytes.LongLength || length > Bytes.LongLength - address)
        {
            throw new InvalidDataException($"PE working-image range at 0x{address:X} with length 0x{length:X} is outside the image.");
        }
        return Bytes.AsSpan((int)address, (int)length);
    }

    internal Span<byte> Tail(long address) => Slice(address, Bytes.LongLength - address);

    internal uint Checksum(long descriptor)
    {
        uint length = Read32(descriptor + 4);
        return WindowsPayloadCipher.AppendCrc(0, Slice(Read32(descriptor), length)) ^ length;
    }

    internal void DecodeWords(long descriptor, uint key, int rotation) =>
        WindowsPayloadCipher.DecodeWords(Slice(Read32(descriptor), Read32(descriptor + 4)), key, rotation, _token);

    internal byte[] ReadBytecode(long address, bool decode, int lengthOffset = 95)
    {
        if (decode)
        {
            WindowsPayloadCipher.DecodeBytecode(Slice(address, Read8(address + lengthOffset)));
        }
        byte[] table = new byte[256];
        Span<byte> bytes = Tail(address);
        if (!WindowsBytecode.TryCompile(bytes[..Math.Min(bytes.Length, 256)], table, out _))
        {
            throw new InvalidDataException($"PE loader bytecode at 0x{address:X} is incomplete or contains an unsupported instruction.");
        }
        return table;
    }

    internal void DecodeBlock(long descriptor, uint key, uint symbolTable, uint schedule, ReadOnlySpan<byte> bytecode)
    {
        uint source = Read32(descriptor);
        uint storedSize = Read32(descriptor + 4);
        Span<byte> encoded = Slice(source, storedSize);
        WindowsAes.Decode(encoded, Tail(schedule), _token);
        WindowsPayloadCipher.DecodeWords(encoded, key, 19, _token);
        if (!bytecode.IsEmpty)
        {
            WindowsBytecode.Apply(encoded, bytecode, _token);
        }
        uint destination = Read32(descriptor + 8);
        uint size = Read32(descriptor + 12);
        if (storedSize != size)
        {
            _ = Slice(destination, size);
            WindowsHuffman.Decode(encoded, Tail(symbolTable), Bytes, (int)destination, (int)size, _token);
        }
    }
}
