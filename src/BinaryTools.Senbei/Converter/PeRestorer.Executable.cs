using BinaryTools.IO;

namespace BinaryTools.Senbei;

public static partial class PeRestorer
{
    private static void RestoreExecutableSections(
        WindowsWorkingImage image,
        WindowsExecutableStages.Stages stages,
        PeInspection pe,
        Action<StageProgress>? progress,
        CancellationToken token
    )
    {
        using ProgressScope restore = ProgressTracker.Begin("Restore Senbei PE32+ sections", progress, 2);
        long fifthEnd = stages.Layout.FifthStageRva + (long)stages.FifthSize;
        uint rebase = unchecked(~image.Input.ReadUInt32(4224) + 4096);
        bool hasMarker = stages.SectionMarker is long;
        (long fileBytecode, long table) = stages.SectionMarker is long marker
            ? (
                WindowsExecutableStages.FindBytecode(image, stages.FifthSearch, fifthEnd - stages.FifthSearch, token) ?? stages.FifthSearch + 960,
                image.Read32(marker - 0x20)
            )
            : WindowsSectionLocator.Find(image, stages, rebase, token);
        for (long offset = image.Read32(fileBytecode - 0x58); image.Read32(offset + 4) != 0; offset += 16)
        {
            token.ThrowIfCancellationRequested();
            DecodeDllRow(image, offset, token);
        }
        byte[] lookup = image.ReadBytecode(fileBytecode, decode: true);
        RestoreWindowsSections(image, table, address => unchecked(address + rebase), stages.SectionHuffman, stages.SectionAes, lookup, token);
        restore.Report(1);

        if (stages.SectionMarker is long legacy)
        {
            uint imports = image.Read32(legacy + 8);
            if (imports != 0)
            {
                RestoreDllImports(image, imports, token, normalizeNames: true);
            }
        }
        RestoreExecutableHeaders(image, pe, stages, hasMarker, token);
        restore.Complete();
    }

    private static void RestoreExecutableHeaders(
        WindowsWorkingImage image,
        PeInspection pe,
        WindowsExecutableStages.Stages stages,
        bool hasMarker,
        CancellationToken token
    )
    {
        long offset = image.PeOffset;
        image.Input.ReadExactly(0, image.Slice(0, WindowsPayloadCipher.HeaderOffset));
        long sectionTable = offset + 24 + image.Input.ReadUInt16(offset + 20);
        uint export = image.Input.ReadUInt32(sectionTable - 128);
        uint exportSize = image.Input.ReadUInt32(sectionTable - 124);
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
            if (section.Name == ".text")
            {
                text = section;
            }
            if (exportSize != 0 && ContainsRva(section, export, exportSize))
            {
                long source = section.FileOffset + (long)export - section.VirtualAddress;
                if (source != 0)
                {
                    image.Input.ReadExactly(source, image.Slice(export, exportSize));
                }
            }
        }
        if (hasMarker && text is not null)
        {
            Pe64TextTransform.Restore(image, text.VirtualAddress, text.VirtualSize, token);
        }
        long basis = image.Payload.DestinationRva;
        long start = !hasMarker || Pe64TextTransform.DecodeWord(image, basis + 36, token) == basis ? basis + 32 : basis + 64;
        Span<byte> metadata = stackalloc byte[144];
        image.Slice(start, metadata.Length).CopyTo(metadata);
        WindowsPayloadCipher.DecodeBytes(metadata, (byte)start, 2, token);
        uint entry = Endian.ReadUInt32(metadata);
        if (entry != 0 || !hasMarker)
        {
            image.Write32(offset + 40, entry);
        }
        metadata[16..].CopyTo(image.Slice(offset + 136, 128));
        if (!hasMarker)
        {
            uint importRva = image.Read32(offset + 144);
            uint importSize = image.Read32(offset + 148);
            if (
                stages.ImportRva != 0
                && (
                    importRva <= 0x1000
                    || importRva + 16L > image.Bytes.Length
                    || importSize == 0
                    || importSize >= 0x10000
                    || image.Read32(importRva + 12L) == 0
                )
            )
            {
                importRva = stages.ImportRva;
                importSize = stages.ImportSize;
                image.Write32(offset + 144, importRva);
                image.Write32(offset + 148, importSize);
            }
            if (text is not null && ContainsRva(text, entry, 1))
            {
                Pe64TextTransform.Restore(image, text.VirtualAddress, text.VirtualSize, token);
            }
            if (importRva != 0)
            {
                RestoreNewImports(image, importRva, importSize, token);
            }
        }
        RestoreClr(image, pe, offset + 248, restoreResources: hasMarker);
        RestoreExecutableTls(image, pe, offset + 208, allowStub: hasMarker);
        if (hasMarker && !pe.IsDll)
        {
            image.Write16(offset + 94, 0);
            image.Write64(offset + 176, 0);
        }
        else if (hasMarker && image.Read16(offset + 94) == 0)
        {
            image.Write16(offset + 94, 0x40);
        }
    }

    private static void RestoreNewImports(WindowsWorkingImage image, uint imports, uint size, CancellationToken token)
    {
        uint firstIat = uint.MaxValue;
        long lastIat = 0;
        int descriptors = 0;
        for (long row = imports; row + 20 <= image.Bytes.Length; row += 20)
        {
            token.ThrowIfCancellationRequested();
            uint name = image.Read32(row + 12);
            if (name == 0 || name >= image.Bytes.Length)
            {
                break;
            }
            Span<byte> dll = image.Tail(name);
            int end = dll[..Math.Min(64, dll.Length)].IndexOf((byte)0);
            if (end is < 1 or > 60 || dll[..end].IndexOfAnyExceptInRange((byte)0x20, (byte)0x7E) >= 0 || !AsciiLibrarySuffix(dll[..end]))
            {
                WindowsPayloadCipher.DecodeName(dll, (byte)name);
                end = dll[..Math.Min(64, dll.Length)].IndexOf((byte)0);
            }
            if (end > 0 && dll[..end].IndexOfAnyExceptInRange((byte)0x20, (byte)0x7E) < 0)
            {
                foreach (ref byte letter in dll[..end])
                {
                    letter = Lower(letter);
                }
            }
            uint firstThunk = image.Read32(row + 16);
            long thunk = image.Read32(row);
            if (thunk == 0)
            {
                thunk = firstThunk;
            }
            for (; thunk != 0 && thunk + 8 <= image.Bytes.Length; thunk += 8)
            {
                token.ThrowIfCancellationRequested();
                ulong value = image.Read64(thunk);
                if (value == 0)
                {
                    break;
                }
                uint hint = (uint)value;
                if ((value & (1UL << 63)) == 0 && hint + 2L < image.Bytes.Length)
                {
                    Span<byte> symbol = image.Tail(hint + 2L);
                    int length = symbol[..Math.Min(256, symbol.Length)].IndexOf((byte)0);
                    if (length is < 1 or > 250 || symbol[..length].IndexOfAnyExceptInRange((byte)0x20, (byte)0x7E) >= 0)
                    {
                        WindowsPayloadCipher.DecodeName(symbol, (byte)hint);
                        image.Write16(hint, 0);
                    }
                }
            }
            if (firstThunk > 0 && firstThunk < image.Bytes.Length)
            {
                firstIat = Math.Min(firstIat, firstThunk);
                long endIat = firstThunk;
                while (endIat + 8 <= image.Bytes.Length)
                {
                    token.ThrowIfCancellationRequested();
                    ulong value = image.Read64(endIat);
                    endIat += 8;
                    if (value == 0)
                    {
                        break;
                    }
                }
                lastIat = Math.Max(lastIat, endIat);
            }
            descriptors++;
        }
        if (size == 0)
        {
            image.Write32(image.PeOffset + 148, (uint)(descriptors + 1) * 20);
        }
        if (firstIat < lastIat)
        {
            image.Write32(image.PeOffset + 232, firstIat);
            image.Write32(image.PeOffset + 236, (uint)(lastIat - firstIat));
        }

        static byte Lower(byte value) => value is >= (byte)'A' and <= (byte)'Z' ? (byte)(value + 32) : value;

        static bool AsciiLibrarySuffix(ReadOnlySpan<byte> value)
        {
            if (value.Length < 4 || value[^4] != '.')
            {
                return false;
            }
            byte a = Lower(value[^3]);
            byte b = Lower(value[^2]);
            byte c = Lower(value[^1]);
            return (a == 'd' && b == 'l' && c == 'l') || (a == 'e' && b == 'x' && c == 'e');
        }
    }

    private static void RestoreClr(WindowsWorkingImage image, PeInspection pe, long directory, bool restoreResources)
    {
        uint clr = image.Read32(directory);
        uint size = image.Read32(directory + 4);
        if (clr == 0 || clr + 4L > image.Bytes.LongLength)
        {
            return;
        }
        if (
            size != 0
            && clr + (long)size <= image.Bytes.LongLength
            && clr + 0x48L <= image.Bytes.LongLength
            && FindFileOffset(pe, image.Input, clr, 0x48) is long offset
            && image.Input.ReadUInt32(offset) == 0x48
        )
        {
            image.Input.ReadExactly(offset, image.Slice(clr, 0x48));
            CopyFromStub(image.Read32(clr + 8L), image.Read32(clr + 12L), signature: 0x424A5342);
            if (restoreResources)
            {
                CopyFromStub(image.Read32(clr + 24L), image.Read32(clr + 28L), signature: null);
            }
        }
        else if (image.Read32(clr) == 0)
        {
            image.Write64(directory, 0);
        }

        void CopyFromStub(uint address, uint length, uint? signature)
        {
            if (
                address != 0
                && length != 0
                && address + (long)length <= image.Bytes.LongLength
                && FindFileOffset(pe, image.Input, address, length) is long from
                && (signature is not uint magic || (length >= 4 && image.Input.ReadUInt32(from) == magic))
            )
            {
                image.Input.ReadExactly(from, image.Slice(address, length));
            }
        }
    }

    private static void RestoreExecutableTls(WindowsWorkingImage image, PeInspection pe, long directory, bool allowStub)
    {
        uint tls = image.Read32(directory);
        if (tls == 0 || tls + 40L > image.Bytes.LongLength || image.Slice(tls, 40).ContainsAnyExcept((byte)0))
        {
            return;
        }
        if (allowStub && FindFileOffset(pe, image.Input, tls, 40) is long offset)
        {
            ulong start = image.Input.ReadUInt64(offset);
            ulong end = image.Input.ReadUInt64(offset + 8);
            ulong index = image.Input.ReadUInt64(offset + 16);
            ulong callbacks = image.Input.ReadUInt64(offset + 24);
            ulong basis = pe.ImageBase;
            if (InImage(start) && InImage(index) && InImage(callbacks) && end >= start && end - start <= 0x100000)
            {
                uint address = (uint)(start - basis);
                uint size = (uint)(end - start);
                if (size == 0)
                {
                    image.Input.ReadExactly(offset, image.Slice(tls, 40));
                    return;
                }
                if (address + (long)size <= image.Bytes.LongLength && FindFileOffset(pe, image.Input, address, size) is long template)
                {
                    image.Input.ReadExactly(template, image.Slice(address, size));
                    image.Input.ReadExactly(offset, image.Slice(tls, 40));
                    return;
                }
            }
        }
        image.Write64(directory, 0);

        bool InImage(ulong va) => va > pe.ImageBase && va - pe.ImageBase < (ulong)image.Bytes.LongLength;
    }

    private static long? FindFileOffset(PeInspection pe, BinaryData source, uint address, uint length)
    {
        foreach (PeSection section in pe.Sections)
        {
            long relative = (long)address - section.VirtualAddress;
            long offset = section.FileOffset + relative;
            if (relative >= 0 && relative + length <= section.FileSize && offset + length <= source.Length)
            {
                return offset;
            }
        }
        return null;
    }
}
