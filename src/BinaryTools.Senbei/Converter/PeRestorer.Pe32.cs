using BinaryTools.IO;

namespace BinaryTools.Senbei;

public static partial class PeRestorer
{
    private static byte[] RestorePe32(BinaryData source, PeInspection pe, Action<StageProgress>? progress, CancellationToken token)
    {
        WindowsWorkingImage image = WindowsWorkingImage.Load(source, token);
        WindowsPe32Stages.Stages stages = WindowsPe32Stages.Decode(image, progress, token);
        using ProgressScope restore = ProgressTracker.Begin("Restore Senbei PE32 sections", progress, 3);
        long cluster = LocatePe32Cluster(image, stages, token);
        long importField = cluster + 0x18;
        long checksumField = cluster + 0x30;
        long blocksField = cluster + 0x40;
        long zeroField = cluster + 0x48;
        uint checksumStart = image.Read32(checksumField);
        uint checksumSize = image.Read32(checksumField + 4);
        for (long row = checksumStart; checksumSize != 0 ? row < checksumStart + (long)checksumSize : image.Read32(row + 4) != 0; row += 16)
        {
            token.ThrowIfCancellationRequested();
            DecodeDllRow(image, row, token);
        }

        uint rebase = unchecked(~source.ReadUInt32(4224) + 4096);
        uint blocks = image.Read32(blocksField);
        long fileBytecode = LocatePe32FileBytecode(image, stages, cluster, rebase, blocks, token);
        byte[] lookup = image.ReadBytecode(fileBytecode, decode: true);
        Span<byte> metadata = stackalloc byte[128];
        uint entry = ReadPe32Metadata(image, stages.Compact, metadata, token);

        RestoreZeroList(image, image.Read32(zeroField), token);
        RestoreWindowsSections(
            image,
            blocks,
            address => unchecked(address + rebase),
            stages.SectionHuffman,
            stages.SectionAes,
            lookup,
            token,
            trailingZeroList: false
        );
        restore.Report(1);

        long peOffset = image.PeOffset;
        source.ReadExactly(0, image.Slice(0, WindowsPayloadCipher.HeaderOffset));
        long sectionTable = peOffset + 24 + source.ReadUInt16(peOffset + 20);
        uint export = source.ReadUInt32(sectionTable - 128);
        uint exportSize = source.ReadUInt32(sectionTable - 124);
        PeSection? text = null;
        for (int index = 0; index < Math.Min(pe.Sections.Count, 96); index++)
        {
            token.ThrowIfCancellationRequested();
            PeSection section = pe.Sections[index];
            if (section.Name.Length == 0)
            {
                break;
            }
            long row = sectionTable + index * 40L;
            image.Write32(row + 16, section.VirtualSize);
            image.Write32(row + 20, section.VirtualAddress);
            if (section.Name.StartsWith(".text", StringComparison.Ordinal))
            {
                text = section;
            }
            if (section.Name.StartsWith(".idata", StringComparison.Ordinal))
            {
                image.Write32(row + 36, 0xC0000040);
            }
            if (exportSize != 0 && ContainsRva(section, export, exportSize))
            {
                long offset = section.FileOffset + (long)export - section.VirtualAddress;
                if (offset != 0 && offset + exportSize <= source.Length && export + (long)exportSize <= image.Bytes.Length)
                {
                    source.ReadExactly(offset, image.Slice(export, exportSize));
                }
            }
        }
        if (text is not null && text.VirtualAddress != 0 && text.VirtualSize != 0)
        {
            RestorePe32Text(image, text, token);
        }
        metadata.CopyTo(image.Slice(peOffset + 0x78, metadata.Length));
        if (!pe.IsDll)
        {
            image.Write64(peOffset + 0xA0, 0);
            image.Write16(peOffset + 0x5E, 0);
        }
        else if (image.Read16(peOffset + 0x5E) == 0)
        {
            image.Write16(peOffset + 0x5E, 0x40);
        }
        RestorePe32Tls(image, pe, token);
        restore.Report(2);

        uint imports = image.Read32(importField);
        uint importSize = image.Read32(importField + 4);
        uint alternate = Endian.ReadUInt32(metadata[8..]);
        if (
            Pe32Imports.ValidDescriptor(image, alternate)
            && (!Pe32Imports.ValidDescriptor(image, imports) || imports != alternate || importSize is 0 or >= 0x10000)
        )
        {
            imports = alternate;
            importSize = Endian.ReadUInt32(metadata[12..]);
        }
        Pe32Imports.Decode(image, imports, importSize, token);
        image.Write32(peOffset + 0x80, imports);
        image.Write32(peOffset + 0x84, importSize);
        image.Write64(peOffset + 0xD8, 0);
        image.Write32(peOffset + 40, entry != 0 ? entry : source.ReadUInt32(peOffset + 40));
        if (!pe.IsDll)
        {
            Pe32Imports.RestoreLayout(image, pe, imports, importSize, token);
        }
        byte[] compact = Pe32FileLayout.Compact(image, token);
        restore.Complete();
        return compact;
    }

    private static long LocatePe32Cluster(WindowsWorkingImage image, WindowsPe32Stages.Stages stages, CancellationToken token)
    {
        long start = stages.Start;
        long end = start + stages.Length;
        uint basis = image.Payload.DestinationRva;
        _ = image.Slice(start, stages.Length);
        for (long offset = start; offset < end - 0x4C; offset += 4)
        {
            token.ThrowIfCancellationRequested();
            if (image.Read32(offset) == 0x7679)
            {
                uint pointer = image.Read32(offset + 0x30);
                if (pointer > basis && pointer < image.Bytes.Length)
                {
                    return offset;
                }
            }
        }
        long nearest = long.MaxValue;
        long selected = start + 0x3C38 + stages.Shift;
        for (long offset = start + 0x30; offset <= end - 0x1C; offset += 4)
        {
            token.ThrowIfCancellationRequested();
            long delta = image.Read32(offset) - (long)basis;
            uint size = image.Read32(offset + 4);
            if (
                delta > 0
                && delta <= 0x2000
                && delta < nearest
                && basis + delta < image.Bytes.Length
                && size is >= 0x10 and <= 0x200
                && (size & 15) == 0
            )
            {
                nearest = delta;
                selected = offset - 0x30;
            }
        }
        return selected;
    }

    private static long LocatePe32FileBytecode(
        WindowsWorkingImage image,
        WindowsPe32Stages.Stages stages,
        long cluster,
        uint rebase,
        uint blocks,
        CancellationToken token
    )
    {
        long start = stages.Start;
        long end = start + stages.Length;
        long expected = cluster + 0x4B4;
        Span<byte> buffer = stackalloc byte[95];
        Span<byte> lookup = stackalloc byte[256];
        if (
            expected >= start
            && expected + 96 <= end
            && WindowsPe32Stages.CompileLfsr(image, expected, buffer, lookup)
            && WindowsSectionLocator.Validate(image, blocks, rebase, stages.SectionAes, stages.SectionHuffman, lookup, token)
        )
        {
            return expected;
        }
        long scan = Math.Max(start, cluster + (expected + 96 <= end ? 0x48 : 0x50));
        for (long offset = scan; offset <= end - 96; offset++)
        {
            token.ThrowIfCancellationRequested();
            if (
                WindowsPe32Stages.CompileLfsr(image, offset, buffer, lookup)
                && WindowsSectionLocator.Validate(image, blocks, rebase, stages.SectionAes, stages.SectionHuffman, lookup, token)
            )
            {
                return offset;
            }
        }
        throw new InvalidDataException("PE32 eighth stage has no validated file decryptor.");
    }

    private static uint ReadPe32Metadata(WindowsWorkingImage image, bool compact, Span<byte> directories, CancellationToken token)
    {
        long basis = image.Payload.DestinationRva;
        bool shifted = image.Read32(basis + 0x10) > 0x10000;
        int start = shifted ? 0x10 : 0x40;
        int entry = shifted ? (compact ? 0x20 : 0x10) : 0;
        Span<byte> metadata = stackalloc byte[0x290];
        Span<byte> actual = metadata[..(shifted ? 0x290 : 144)];
        image.Slice(basis + start, actual.Length).CopyTo(actual);
        WindowsPayloadCipher.DecodeBytes(actual, (byte)(basis + start), 2, token);
        actual.Slice(entry + 16, directories.Length).CopyTo(directories);
        return Endian.ReadUInt32(actual[entry..]);
    }

    private static void RestorePe32Text(WindowsWorkingImage image, PeSection text, CancellationToken token)
    {
        uint pages = text.VirtualSize / 4096;
        Span<byte> scratch = stackalloc byte[4096];
        int small = 0;
        int big = 0;
        int baseline = 0;
        int sampled = 0;
        for (uint sample = 1; sample <= 3; sample++)
        {
            uint page = pages * sample / 4;
            if (page == 0 || page >= pages || text.VirtualAddress + (page + 1L) * 4096 > image.Bytes.Length)
            {
                continue;
            }
            sampled++;
            Span<byte> bytes = image.Slice(text.VirtualAddress + page * 4096L, 4096);
            baseline += bytes.Count((byte)0xCC);
            bytes.CopyTo(scratch);
            WindowsPayloadCipher.DecodePages(scratch, page + 1, 15, token);
            small += scratch.Count((byte)0xCC);
            bytes.CopyTo(scratch);
            WindowsPayloadCipher.DecodePages(scratch, (page + 1) * 0x8000, 15, token);
            big += scratch.Count((byte)0xCC);
        }
        if (sampled != 0 && Math.Max(small, big) - baseline < 32)
        {
            return;
        }
        for (uint page = 0; page < pages; page++)
        {
            token.ThrowIfCancellationRequested();
            uint key = (page + 1) * (big > small ? 0x8000U : 1U);
            WindowsPayloadCipher.DecodePages(image.Slice(text.VirtualAddress + page * 4096L, 4096), key, 15, token);
        }
    }

    private static void RestorePe32Tls(WindowsWorkingImage image, PeInspection pe, CancellationToken token)
    {
        long directory = image.PeOffset + 0xC0;
        uint address = image.Read32(directory);
        uint size = image.Read32(directory + 4);
        if (
            address != 0
            && size >= 24
            && address + 24L <= image.Bytes.Length
            && !image.Slice(address, 24).ContainsAnyExcept((byte)0)
            && !RestorePe32TlsFromStub(image, pe, address)
        )
        {
            PeSection? tls = null;
            PeSection? data = null;
            foreach (PeSection section in pe.Sections)
            {
                token.ThrowIfCancellationRequested();
                if (section.Name.StartsWith(".tls", StringComparison.Ordinal))
                {
                    tls = section;
                }
                else if (section.Name.StartsWith(".data", StringComparison.Ordinal))
                {
                    data = section;
                }
            }
            if (tls is not null && tls.VirtualAddress != 0 && data is not null && data.VirtualAddress != 0 && data.VirtualSize >= 16)
            {
                uint basis = (uint)pe.ImageBase;
                long scratch = data.VirtualAddress + (long)data.VirtualSize - 16;
                image.Slice(scratch, 16).Clear();
                uint start = unchecked(basis + tls.VirtualAddress);
                image.Write32(address, start);
                image.Write32(address + 4L, start);
                image.Write32(address + 8L, unchecked(basis + (uint)scratch));
                image.Write32(address + 12L, unchecked(basis + (uint)scratch + 8));
                image.Write32(address + 20L, 0x300000);
            }
            else
            {
                image.Write64(directory, 0);
            }
        }

        if (!pe.IsDll || address == 0)
        {
            return;
        }
        uint reloc = image.Read32(image.PeOffset + 0xA0);
        uint length = image.Read32(image.PeOffset + 0xA4);
        long end = reloc + (long)length;
        if (reloc == 0 || length < 8 || end > image.Bytes.Length)
        {
            return;
        }
        for (long block = reloc; block + 8 <= end; )
        {
            token.ThrowIfCancellationRequested();
            uint page = image.Read32(block);
            uint blockSize = image.Read32(block + 4);
            if (blockSize < 8 || (blockSize & 1) != 0 || block + blockSize > end)
            {
                break;
            }
            for (long row = block + 8; row < block + blockSize; row += 2)
            {
                token.ThrowIfCancellationRequested();
                ushort value = image.Read16(row);
                long entry = page + (long)value;
                if (value is > 0 and < 0x1000 && entry >= address && entry < address + 16L)
                {
                    image.Write16(row, (ushort)(value | 0x3000));
                }
            }
            block += blockSize;
        }
    }

    private static bool RestorePe32TlsFromStub(WindowsWorkingImage image, PeInspection pe, uint address)
    {
        if (FindFileOffset(pe, image.Input, address, 24) is not long offset)
        {
            return false;
        }
        uint start = image.Input.ReadUInt32(offset);
        uint end = image.Input.ReadUInt32(offset + 4);
        uint index = image.Input.ReadUInt32(offset + 8);
        uint callbacks = image.Input.ReadUInt32(offset + 12);
        uint basis = (uint)pe.ImageBase;
        if (!InImage(start) || !InImage(index) || !InImage(callbacks) || end < start || end - start > 0x100000)
        {
            return false;
        }
        uint length = end - start;
        if (length != 0)
        {
            uint rva = start - basis;
            if (rva + (long)length > image.Bytes.Length || FindFileOffset(pe, image.Input, rva, length) is not long template)
            {
                return false;
            }
            image.Input.ReadExactly(template, image.Slice(rva, length));
        }
        image.Input.ReadExactly(offset, image.Slice(address, 24));
        return true;

        bool InImage(uint pointer) => pointer > basis && pointer - basis < image.Bytes.Length;
    }
}
