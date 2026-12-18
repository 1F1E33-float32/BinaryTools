using BinaryTools.IO;
using Iced.Intel;

namespace BinaryTools.Senbei;

public static partial class MetadataRestorer
{
    /// <summary>Runs the Windows x64 metadata loader with the supplied external file mounted in memory. Borrows both inputs.</summary>
    public static bool TryRestoreWindowsMetadata(
        BinaryData image,
        BinaryData metadata,
        Stream output,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (metadata.Length < 0xB0 || metadata.Length > 256 * 1024 * 1024)
        {
            throw new InvalidDataException($"Windows metadata length {metadata.Length} is outside the supported range.");
        }
        PeInspection pe = PeInspector.Inspect(image, cancellationToken);
        if (!pe.IsPe32Plus || pe.Machine != 0x8664)
        {
            return false;
        }
        Dictionary<ulong, string> imports = WindowsMetadataRuntime.ReadImports(image, pe, cancellationToken);
        long? directory = PeAddressMap.DirectoryOffset(image, pe, 3);
        if (directory is null)
        {
            return false;
        }
        uint rva = image.ReadUInt32(directory.Value);
        uint size = image.ReadUInt32(directory.Value + 4);
        if (rva == 0 || size == 0)
        {
            return false;
        }
        if (size % 12 != 0)
        {
            throw new InvalidDataException("Windows metadata loader has an invalid runtime function table.");
        }
        long table =
            PeAddressMap.FileOffset(pe, image, rva, size) ?? throw new InvalidDataException("Windows runtime function table exceeds the PE image.");
        using ProgressScope outer = ProgressTracker.Begin("Restore Senbei Windows metadata", progress);
        List<uint> candidates = [];
        using (ProgressScope find = ProgressTracker.Begin("Find Senbei metadata loader", progress, size / 12))
        {
            for (uint index = 0; index < size; index += 12)
            {
                cancellationToken.ThrowIfCancellationRequested();
                uint begin = image.ReadUInt32(table + index);
                uint end = image.ReadUInt32(table + index + 4);
                if (end <= begin || end - begin > 65536)
                {
                    continue;
                }
                long offset =
                    PeAddressMap.FileOffset(pe, image, begin, end - begin)
                    ?? throw new InvalidDataException($"Windows runtime function 0x{begin:X} exceeds the PE image.");
                bool opensFile = false;
                bool mapsFile = false;
                bool readsFile = false;
                bool metadataPath = false;
                foreach (Instruction instruction in X64ValueReader.Decode(image.Slice(offset, end - begin).ReadBytes(), pe.ImageBase + begin))
                {
                    if (!instruction.IsIPRelativeMemoryOperand)
                    {
                        continue;
                    }
                    if (instruction.Mnemonic == Mnemonic.Lea && instruction.IPRelativeMemoryAddress >= pe.ImageBase)
                    {
                        ulong relative = instruction.IPRelativeMemoryAddress - pe.ImageBase;
                        long? text = relative <= uint.MaxValue ? PeAddressMap.FileOffset(pe, image, (uint)relative, 9) : null;
                        metadataPath |= text is not null && image.Slice(text.Value, 9).ReadBytes().AsSpan().SequenceEqual("Metadata\0"u8);
                    }
                    if (instruction.Mnemonic is not (Mnemonic.Call or Mnemonic.Jmp))
                    {
                        continue;
                    }
                    if (imports.TryGetValue(instruction.IPRelativeMemoryAddress, out string? name))
                    {
                        opensFile |= name is "CreateFileW" or "CreateFileA";
                        mapsFile |= name == "MapViewOfFile";
                        readsFile |= name == "ReadFile";
                    }
                }
                if (opensFile && (mapsFile || readsFile) && metadataPath)
                {
                    candidates.Add(begin);
                }
                if (index % 12000 == 0)
                {
                    find.Report(index / 12);
                }
            }
            find.Complete();
        }
        // MetadataLoader::LoadMetadataFile builds the Metadata path and opens/reads the file in the same native function.
        foreach (uint candidate in candidates)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using ProgressScope stageScope = ProgressTracker.Begin("Map Senbei metadata loader", progress);
            using WindowsMetadataRuntime runtime = new(image, pe, metadata, imports, cancellationToken);
            stageScope.Complete();
            byte[]? decoded = runtime.Run(pe.ImageBase + candidate, progress);
            if (decoded is null)
            {
                continue;
            }
            uint version = BinaryData.FromBytes(decoded).ReadUInt32(4);
            _ = MetadataLayout.Read(BinaryData.FromBytes(decoded), version);
            cancellationToken.ThrowIfCancellationRequested();
            output.Write(decoded);
            outer.Complete();
            return true;
        }
        outer.Complete();
        return false;
    }
}
