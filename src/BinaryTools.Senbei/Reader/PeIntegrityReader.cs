using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static partial class PeIntegrityReader
{
    internal static BinaryIntegrityReport Check(BinaryData data, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        List<BinaryFinding> findings = [];
        PeInspection pe;
        try
        {
            pe = PeInspector.Inspect(data, token);
        }
        catch (Exception error) when (error is InvalidDataException or NotSupportedException)
        {
            return new([new(BinaryFindingSeverity.Fatal, error.Message)]);
        }
        View image = new(data, pe, findings, token);
        if (pe.Sections.Count is < 1 or > 96)
        {
            image.Fatal($"PE has {pe.Sections.Count} sections, expected 1 through 96.");
        }
        if (image.ImageSize == 0)
        {
            image.Fatal("PE SizeOfImage is zero.");
        }
        foreach (PeSection section in pe.Sections)
        {
            token.ThrowIfCancellationRequested();
            if (section.FileSize != 0 && section.FileOffset + (long)section.FileSize > data.Length)
            {
                image.Fatal($"PE section '{section.Name}' at file offset 0x{section.FileOffset:X} extends beyond the input.");
            }
        }
        if (pe.EntryPoint == 0 && !pe.IsDll)
        {
            image.Fatal("PE executable entry point is zero.");
        }
        if (pe.IsManaged)
        {
            CheckClr(image);
        }
        else
        {
            if (pe.IsDll && image.Directory(5).Address == 0)
            {
                image.Warn("PE native DLL has no base relocation directory.");
            }
            if (pe.EntryPoint != 0)
            {
                CheckEntry(image, pe.EntryPoint);
            }
            CheckImports(image);
            CheckDirectories(image);
        }
        return new(findings.AsReadOnly());
    }

    private static void CheckEntry(View image, uint entry)
    {
        if (image.Offset(entry, 16) is not long start)
        {
            image.Fatal($"PE entry point RVA 0x{entry:X} is outside file-backed sections.");
            return;
        }
        Span<byte> stub = stackalloc byte[18];
        int size = image.Offset(entry, 18) is not null ? 18 : 16;
        image.Data.ReadExactly(start, stub[..size]);
        if (!stub[..16].ContainsAnyExcept((byte)0) || !stub[..16].ContainsAnyExcept((byte)0xCC))
        {
            image.Warn($"PE entry point RVA 0x{entry:X} contains only 0x{stub[0]:X2} bytes.");
        }
        if (!image.IsMapped(entry, 1, executable: true))
        {
            image.Fatal($"PE entry point RVA 0x{entry:X} is outside executable sections.");
        }
        if (
            size == 18
            && stub[0] == 0x48
            && stub[1] == 0x83
            && stub[2] == 0xEC
            && stub[4] == 0xE8
            && stub[9] == 0x48
            && stub[10] == 0x83
            && stub[11] == 0xC4
            && stub[12] == stub[3]
            && stub[13] == 0xE9
        )
        {
            CheckBranch(entry + 9L + unchecked((int)Endian.ReadUInt32(stub[5..])), "call");
            CheckBranch(entry + 18L + unchecked((int)Endian.ReadUInt32(stub[14..])), "jump");
        }

        void CheckBranch(long target, string label)
        {
            if (target < 0 || target > uint.MaxValue || !image.IsMapped((uint)target, 1, executable: true))
            {
                image.Fatal($"PE entry-point {label} target 0x{target:X} is outside executable sections.");
            }
        }
    }

    private static void CheckClr(View image)
    {
        uint clr = image.Directory(14).Address;
        if (image.Offset(clr, 0x48) is not long header)
        {
            image.Fatal($"PE CLR directory RVA 0x{clr:X} is outside file-backed sections.");
            return;
        }
        if (image.Data.ReadUInt32(header) != 0x48)
        {
            image.Fatal($"PE COR20 header at RVA 0x{clr:X} does not declare 72 bytes.");
            return;
        }
        uint rva = image.Data.ReadUInt32(header + 8);
        uint size = image.Data.ReadUInt32(header + 12);
        if (rva == 0)
        {
            image.Warn("PE COR20 header has no metadata RVA.");
            return;
        }
        if (image.Offset(rva, 4) is not long signature || image.Data.ReadUInt32(signature) != 0x424A5342)
        {
            image.Fatal($"PE CLR metadata RVA 0x{rva:X} has no file-backed BSJB signature.");
            return;
        }
        const int metadataLimit = 128 * 1024 * 1024;
        if (size < 4 || size > metadataLimit || image.Offset(rva, size) is not long full)
        {
            image.Warn($"PE CLR metadata RVA 0x{rva:X} has an invalid or oversized byte range.");
            return;
        }
        try
        {
            using Stream stream = image.Data.Slice(full, size).OpenRead();
            using MetadataReaderProvider provider = MetadataReaderProvider.FromMetadataStream(stream, MetadataStreamOptions.LeaveOpen, (int)size);
            MetadataReader metadata = provider.GetMetadataReader(MetadataReaderOptions.None);
            if (metadata.GetTableRowCount(TableIndex.Module) != 1)
            {
                image.Warn("PE CLR metadata must contain exactly one Module row.");
            }
            foreach (MethodDefinitionHandle handle in metadata.MethodDefinitions)
            {
                image.Token.ThrowIfCancellationRequested();
                if (!image.WantsWarnings)
                {
                    break;
                }
                MethodDefinition method = metadata.GetMethodDefinition(handle);
                _ = metadata.GetString(method.Name);
                _ = metadata.GetBlobReader(method.Signature);
                int address = method.RelativeVirtualAddress;
                if (address != 0 && (address < 0 || image.Offset((uint)address, 1) is null))
                {
                    image.Warn($"PE CLR method row {MetadataTokens.GetRowNumber(handle)} RVA 0x{address:X} is outside file-backed sections.");
                }
            }
        }
        catch (Exception error) when (error is BadImageFormatException or ArgumentException or InvalidOperationException)
        {
            image.Warn($"PE CLR metadata at RVA 0x{rva:X} cannot be read. {error.Message}");
        }
    }

    private sealed class View(BinaryData data, PeInspection pe, List<BinaryFinding> findings, CancellationToken token)
    {
        internal BinaryData Data { get; } = data;
        internal PeInspection Pe { get; } = pe;
        internal uint ImageSize { get; } = data.ReadUInt32(data.ReadUInt32(0x3C) + 80L);
        internal CancellationToken Token { get; } = token;
        internal bool WantsWarnings => findings.Count < 64;
        internal uint PointerWidth => Pe.IsPe32Plus ? 8U : 4U;
        internal ulong OrdinalMask => Pe.IsPe32Plus ? 1UL << 63 : 1UL << 31;

        internal long? Offset(ulong address, uint length) =>
            address <= uint.MaxValue ? PeAddressMap.FileOffset(Pe, Data, (uint)address, length) : null;

        internal bool IsMapped(uint address, uint size, bool executable = false)
        {
            long end = address + (long)size;
            if (end > ImageSize)
            {
                return false;
            }
            if (!executable && Pe.Sections.All(section => end <= section.VirtualAddress))
            {
                return true;
            }
            return Pe.Sections.Any(section =>
                (!executable || (section.Characteristics & 0x20000000) != 0)
                && address >= section.VirtualAddress
                && end <= section.VirtualAddress + (long)Math.Max(section.VirtualSize, section.FileSize)
            );
        }

        internal (uint Address, uint Size) Directory(int index)
        {
            return PeAddressMap.DirectoryOffset(Data, Pe, index) is long offset ? (Data.ReadUInt32(offset), Data.ReadUInt32(offset + 4)) : (0, 0);
        }

        internal ulong ReadPointer(long offset) => Pe.IsPe32Plus ? Data.ReadUInt64(offset) : Data.ReadUInt32(offset);

        internal uint? ToRva(ulong pointer) =>
            pointer >= Pe.ImageBase && pointer - Pe.ImageBase <= uint.MaxValue ? (uint)(pointer - Pe.ImageBase) : null;

        internal bool? Printable(ulong address)
        {
            if (Offset(address, 1) is not long offset)
            {
                return null;
            }
            Span<byte> name = stackalloc byte[(int)Math.Min(Data.Length - offset, 512)];
            Data.ReadExactly(offset, name);
            int end = name.IndexOf((byte)0);
            return end > 0 && name[..end].IndexOfAnyExceptInRange((byte)0x20, (byte)0x7E) < 0;
        }

        internal void Warn(string message)
        {
            if (WantsWarnings)
            {
                findings.Add(new(BinaryFindingSeverity.Warning, message));
            }
        }

        internal void Fatal(string message) => findings.Add(new(BinaryFindingSeverity.Fatal, message));
    }
}
