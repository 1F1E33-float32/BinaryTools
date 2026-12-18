using BinaryTools.IO;

namespace BinaryTools.Senbei;

public static partial class PeRestorer
{
    private static WindowsWorkingImage RestoreDedicatedDll(
        BinaryData input,
        PeInspection pe,
        Action<StageProgress>? progress,
        CancellationToken token
    )
    {
        const string stage = "Restore Senbei PE32+ DLL";
        WindowsWorkingImage image = WindowsWorkingImage.Load(input, token);
        long peOffset = image.PeOffset;
        long anchor = image.Payload.AnchorRva;
        image.Write32(peOffset + 144, image.Read32(anchor + 5600));
        image.Write32(peOffset + 148, image.Read32(anchor + 5596));
        image.Write32(peOffset + 152, image.Read32(anchor + 5632));
        image.Write32(peOffset + 156, image.Read32(anchor + 5636));
        image.Write32(peOffset + 176, 0);
        image.Write32(peOffset + 180, 0);

        uint checksum = 0;
        for (long descriptor = anchor + 5776; image.Read32(descriptor + 4) != 0; descriptor += 8)
        {
            token.ThrowIfCancellationRequested();
            checksum ^= image.Checksum(descriptor);
        }
        long primaryField = anchor + 5712;
        image.DecodeWords(primaryField, checksum ^ image.Checksum(anchor + 5648) ^ image.Read32(anchor + 5612), 21);
        uint primary = image.Read32(primaryField);
        if (primary < image.Payload.DestinationRva)
        {
            throw new InvalidDataException($"PE DLL primary descriptor points below the payload at 0x{primary:X}.");
        }
        _ = image.Slice(primary, 3856);
        uint secondary = image.Read32(primary + 3632);
        image.DecodeWords(primary + 3632, image.Read32(primary + 3444), 19);
        RestoreDllRelocations(image, secondary + 9248, token);
        RestoreDllRelocations(image, secondary + 9264, token);
        long parameters = secondary + 9160;
        DecodeDllParameters(image, parameters, token);
        DecodeDllParameters(image, parameters + 8, token);
        DecodeDllParameters(image, parameters + 32, token);
        DecodeDllParameters(image, parameters + 40, token);
        uint codeHuffman = image.Read32(parameters + 8);
        uint codeAes = image.Read32(parameters + 40);
        // Report only after confirming the dedicated DLL descriptor layout so PE32+ executable-layout DLLs do not leave an unfinished stage.
        using ProgressScope restore = ProgressTracker.Begin(stage, progress, 4);

        // The primary descriptor keys include the loader's triangular additions and CRC32 ranges.
        const uint blockOneIncrement = 5050 + 20100 + 45150 + 80200;
        uint tableKey = unchecked(image.Read32(primary + 3448) + blockOneIncrement);
        image.DecodeBlock(primary + 3712, tableKey ^ image.Checksum(anchor + 5640) ^ checksum, codeHuffman, codeAes, []);
        uint blockTwo = image.Read32(primary + 3728);
        long crcSource = image.Read32(primary + 3488);
        uint crcLength = image.Read32(primary + 3492);
        if (crcLength < 4)
        {
            throw new InvalidDataException("PE DLL block two checksum range is too short.");
        }
        uint crc = WindowsPayloadCipher.AppendCrc(0, image.Slice(crcSource, crcLength));
        image.DecodeBlock(primary + 3728, crcLength ^ crc ^ checksum ^ image.Read32(crcSource + crcLength - 4), codeHuffman, codeAes, []);
        uint xorKey = checksum ^ image.Checksum(primary + 3480);
        image.DecodeBlock(primary + 3760, ~image.Read32(blockTwo + 1968) ^ xorKey, codeHuffman, codeAes, []);
        uint blockThree = image.Read32(primary + 3760);
        byte[] loaderBytecode = image.ReadBytecode(blockThree + 3200, decode: true);
        const uint blockFourIncrement = 5050 + 20100 + 45150;
        uint blockFourKey = unchecked(image.Read32(blockThree + 3160) + blockFourIncrement) ^ xorKey ^ image.Checksum(primary + 3472);
        uint blockFour = image.Read32(primary + 3840);
        image.DecodeBlock(primary + 3840, blockFourKey, codeHuffman, codeAes, loaderBytecode);
        restore.Report(1);

        long metadataField = blockFour + 12312L;
        for (long descriptor = image.Read32(metadataField); image.Read32(descriptor + 4) != 0; descriptor += 16)
        {
            token.ThrowIfCancellationRequested();
            DecodeDllRow(image, descriptor, token);
        }
        byte[] sectionBytecode = image.ReadBytecode(metadataField + 88, decode: true);
        uint clrRva = pe.IsManaged ? input.ReadUInt32(peOffset + 248) : 0;
        if (clrRva != 0)
        {
            foreach (PeSection section in pe.Sections)
            {
                token.ThrowIfCancellationRequested();
                if (clrRva >= section.VirtualAddress && clrRva < section.VirtualAddress + (long)section.VirtualSize)
                {
                    long size = Math.Min(
                        section.FileSize,
                        Math.Min(input.Length - section.FileOffset, image.Bytes.LongLength - section.VirtualAddress)
                    );
                    if (size > 0)
                    {
                        input.ReadExactly(section.FileOffset, image.Slice(section.VirtualAddress, size));
                    }
                    break;
                }
            }
        }
        long sectionBase = 4095L - input.ReadInt32(4224);
        RestoreWindowsSections(
            image,
            image.Read32(blockFour + 11976L),
            address => address + sectionBase,
            image.Read32(parameters),
            image.Read32(parameters + 32),
            sectionBytecode,
            token
        );
        uint imports = image.Read32(blockFour + 12016L);
        if (imports != 0)
        {
            RestoreDllImports(image, imports, token);
        }
        restore.Report(2);

        input.ReadExactly(0, image.Slice(0, WindowsPayloadCipher.HeaderOffset));
        long sections = peOffset + 24 + input.ReadUInt16(peOffset + 20);
        uint fileData = input.ReadUInt32(sections - 128);
        uint fileDataSize = input.ReadUInt32(sections - 124);
        long fileOffset = 0;
        for (int index = 0; index < Math.Min(pe.Sections.Count, 96); index++)
        {
            token.ThrowIfCancellationRequested();
            long sectionOffset = sections + index * 40L;
            if (image.Slice(sectionOffset, 8).IndexOfAnyExcept((byte)0) < 0)
            {
                break;
            }
            PeSection section = pe.Sections[index];
            if (ContainsRva(section, fileData, fileDataSize))
            {
                fileOffset = section.FileOffset + (long)fileData - section.VirtualAddress;
            }
            image.Write32(sectionOffset + 16, section.VirtualSize);
            image.Write32(sectionOffset + 20, section.VirtualAddress);
        }
        if (fileDataSize != 0)
        {
            input.ReadExactly(fileOffset, image.Slice(fileData, fileDataSize));
        }
        uint clrSize = clrRva != 0 ? input.ReadUInt32(peOffset + 252) : 0;
        if (clrSize != 0)
        {
            foreach (PeSection section in pe.Sections)
            {
                if (ContainsRva(section, clrRva, clrSize))
                {
                    input.ReadExactly(section.FileOffset + (long)clrRva - section.VirtualAddress, image.Slice(clrRva, clrSize));
                    break;
                }
            }
        }
        restore.Report(3);

        long payload = image.Payload.DestinationRva;
        WindowsPayloadCipher.DecodeBytes(image.Slice(payload + 16, 656), (byte)(payload + 16), 2, token);
        long finalPe = image.Read32(60);
        image.Write32(finalPe + 40, image.Read32(payload + 32));
        image.Slice(payload + 48, 128).CopyTo(image.Slice(finalPe + 136, 128));
        restore.Complete();
        return image;
    }

    private static bool ContainsRva(PeSection section, uint rva, uint size) =>
        rva >= section.VirtualAddress && rva + (long)size <= section.VirtualAddress + (long)section.VirtualSize;

    private static void RestoreDllRelocations(WindowsWorkingImage image, long descriptor, CancellationToken token)
    {
        uint type = image.Read32(descriptor);
        if ((type & 15) == 1)
        {
            DecodeDllParameters(image, descriptor + 4, token);
        }
        else if (type == 2)
        {
            for (long row = image.Read32(descriptor + 4); ; row += 16)
            {
                token.ThrowIfCancellationRequested();
                DecodeDllRow(image, row, token);
                uint source = image.Read32(row);
                uint size = image.Read32(row + 4);
                uint target = image.Read32(row + 8);
                if (size == 0)
                {
                    break;
                }
                if (source != 0 && target != 0 && size == image.Read32(row + 12))
                {
                    image.Slice(source, size).CopyTo(image.Slice(target, size));
                }
            }
        }
    }

    private static void DecodeDllParameters(WindowsWorkingImage image, long descriptor, CancellationToken token)
    {
        uint start = image.Read32(descriptor);
        WindowsPayloadCipher.DecodeBytes(image.Slice(start, image.Read32(descriptor + 4)), (byte)(start + (start >> 8)), 3, token);
    }

    private static void DecodeDllRow(WindowsWorkingImage image, long address, CancellationToken token) =>
        WindowsPayloadCipher.DecodeBytes(image.Slice(address, 16), (byte)address, 2, token);

    private static void RestoreWindowsSections(
        WindowsWorkingImage image,
        long table,
        Func<uint, long> fileOffset,
        uint symbolTable,
        uint aesSchedule,
        ReadOnlySpan<byte> bytecode,
        CancellationToken token,
        bool trailingZeroList = true
    )
    {
        List<DllSectionBlock> blocks = [];
        long row = table;
        for (; ; row += 16)
        {
            token.ThrowIfCancellationRequested();
            DecodeDllRow(image, row, token);
            uint size = image.Read32(row + 4);
            if (size == 0)
            {
                row += 16;
                break;
            }
            blocks.Add(new(fileOffset(image.Read32(row)), image.Read32(row + 8), size, image.Read32(row + 12)));
        }
        ReadOnlySpan<byte> keys = image.Tail(aesSchedule);
        byte[] schedule = keys[..WindowsAes.ScheduleSize(keys)].ToArray();
        byte[] huffman = WindowsHuffman.Snapshot(image.Tail(symbolTable), token);
        foreach (DllSectionBlock block in blocks)
        {
            token.ThrowIfCancellationRequested();
            Span<byte> encoded = image.Slice(block.Destination, block.StoredSize);
            image.Input.ReadExactly(block.FileOffset, encoded);
            WindowsAes.Decode(encoded, schedule, token);
            WindowsBytecode.Apply(encoded, bytecode, token);
            if (block.StoredSize != block.DecodedSize)
            {
                _ = image.Slice(block.Destination, block.DecodedSize);
                WindowsHuffman.Decode(encoded, huffman, image.Bytes, (int)block.Destination, (int)block.DecodedSize, token);
            }
        }
        if (trailingZeroList)
        {
            RestoreZeroList(image, row, token);
        }
    }

    private static void RestoreZeroList(WindowsWorkingImage image, long row, CancellationToken token)
    {
        for (; ; row += 16)
        {
            token.ThrowIfCancellationRequested();
            DecodeDllRow(image, row, token);
            uint size = image.Read32(row + 4);
            if (size == 0)
            {
                return;
            }
            image.Slice(image.Read32(row), size).Clear();
        }
    }

    private static void RestoreDllImports(WindowsWorkingImage image, uint imports, CancellationToken token, bool normalizeNames = false)
    {
        for (long descriptor = imports; ; descriptor += 20)
        {
            token.ThrowIfCancellationRequested();
            uint name = image.Read32(descriptor + 12);
            if (name == 0)
            {
                return;
            }
            Span<byte> nameBytes = image.Tail(name);
            WindowsPayloadCipher.DecodeName(nameBytes, (byte)name);
            if (normalizeNames)
            {
                int end = nameBytes.IndexOf((byte)0);
                if (end >= 0 && nameBytes[..end].IndexOfAnyExceptInRange((byte)0x20, (byte)0x7E) < 0)
                {
                    foreach (ref byte letter in nameBytes[..end])
                    {
                        if (letter is >= (byte)'A' and <= (byte)'Z')
                        {
                            letter += 32;
                        }
                    }
                }
            }
            uint table = image.Read32(descriptor);
            for (long thunk = table != 0 ? table : image.Read32(descriptor + 16); ; thunk += 8)
            {
                token.ThrowIfCancellationRequested();
                ulong value = image.Read64(thunk);
                if (value == 0)
                {
                    break;
                }
                if ((value & (1UL << 63)) == 0)
                {
                    if (value >= uint.MaxValue)
                    {
                        throw new InvalidDataException($"PE DLL import thunk at 0x{thunk:X} has an invalid name RVA.");
                    }
                    WindowsPayloadCipher.DecodeName(image.Tail((long)value + 2), (byte)value);
                    image.Write16((long)value, 0);
                }
            }
        }
    }

    private readonly record struct DllSectionBlock(long FileOffset, uint Destination, uint StoredSize, uint DecodedSize);
}
