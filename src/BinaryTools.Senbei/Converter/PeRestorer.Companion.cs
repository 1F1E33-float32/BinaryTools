using BinaryTools.IO;

namespace BinaryTools.Senbei;

public static partial class PeRestorer
{
    private static void RestoreCompanionRegions(BinaryData stub, PeInspection original, byte[] output, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        BinaryData result = BinaryData.FromBytes(output);
        PeInspection pe = PeInspector.Inspect(result, token);
        if (PeAddressMap.DirectoryOffset(result, pe, 0) is long export)
        {
            uint address = result.ReadUInt32(export);
            uint length = result.ReadUInt32(export + 4);
            if (length != 0)
            {
                _ = TryOverlay(address, length);
            }
        }

        if (
            pe.IsPe32Plus
            && original.IsPe32Plus
            && PeAddressMap.DirectoryOffset(stub, original, 9) is long stubTls
            && PeAddressMap.DirectoryOffset(result, pe, 9) is long outputTls
        )
        {
            uint rva = stub.ReadUInt32(stubTls);
            uint size = stub.ReadUInt32(stubTls + 4);
            if (rva != 0 && size >= 40 && TryOverlay(rva, size) is long offset)
            {
                WriteDirectory(outputTls, rva, size);
                ulong start = result.ReadUInt64(offset);
                ulong end = result.ReadUInt64(offset + 8);
                if (end > start && start >= pe.ImageBase && start - pe.ImageBase <= uint.MaxValue && end - start <= uint.MaxValue)
                {
                    _ = TryOverlay((uint)(start - pe.ImageBase), (uint)(end - start));
                }
                if (PeAddressMap.DirectoryOffset(result, pe, 5) is long directory)
                {
                    uint page = rva & ~0xFFFU;
                    uint relocations = result.ReadUInt32(directory);
                    uint length = result.ReadUInt32(directory + 4);
                    if (
                        relocations != 0
                        && rva - page <= 0xFE7
                        && relocations + (long)length <= uint.MaxValue
                        && PeAddressMap.FileOffset(pe, result, relocations + length, 16) is long insertion
                        && !output.AsSpan((int)insertion, 16).ContainsAnyExcept((byte)0)
                    )
                    {
                        Span<byte> block = output.AsSpan((int)insertion, 16);
                        Endian.WriteUInt32(block, page);
                        Endian.WriteUInt32(block[4..], 16);
                        for (int index = 0; index < 4; index++)
                        {
                            Endian.WriteUInt16(block[(8 + index * 2)..], (ushort)(0xA000 | (rva - page + index * 8)));
                        }
                        WriteDirectory(directory, relocations, length + 16);
                    }
                }
            }
        }

        if (PeAddressMap.DirectoryOffset(stub, original, 14) is not long clrSource)
        {
            return;
        }
        uint clr = stub.ReadUInt32(clrSource);
        uint clrSize = stub.ReadUInt32(clrSource + 4);
        if (clr == 0 && clrSize == 0)
        {
            return;
        }
        if (clr == 0 || clrSize < 0x48 || PeAddressMap.DirectoryOffset(result, pe, 14) is not long clrTarget)
        {
            throw new InvalidDataException("PE companion CLR directory is incomplete.");
        }
        List<(long Source, long Target, uint Length)> regions = [];
        long cor20 = RequireRegion(clr, 0x48, "COR20 header");
        if (stub.ReadUInt32(cor20) != 0x48)
        {
            throw new InvalidDataException("PE companion COR20 header does not declare the expected 72-byte size.");
        }
        for (int field = 8; field <= 0x40; field += 8)
        {
            token.ThrowIfCancellationRequested();
            if (field == 0x10)
            {
                continue;
            }
            uint rva = stub.ReadUInt32(cor20 + field);
            uint length = stub.ReadUInt32(cor20 + field + 4);
            if (field != 8 && rva == 0 && length == 0)
            {
                continue;
            }
            long offset = RequireRegion(rva, length, $"CLR subdirectory at 0x{field:X}");
            if (field == 8 && (length < 4 || stub.ReadUInt32(offset) != 0x424A5342))
            {
                throw new InvalidDataException("PE companion CLR metadata has no BSJB signature.");
            }
            if (field != 0x30)
            {
                continue;
            }
            if ((length & 7) != 0)
            {
                throw new InvalidDataException("PE companion CLR vtable fixup directory has an invalid entry size.");
            }
            for (long fixup = offset; fixup < offset + length; fixup += 8)
            {
                token.ThrowIfCancellationRequested();
                uint slots = stub.ReadUInt32(fixup);
                ushort count = stub.ReadUInt16(fixup + 4);
                uint width = (stub.ReadUInt16(fixup + 6) & 3) switch
                {
                    1 => 4,
                    2 => 8,
                    _ => throw new InvalidDataException("PE companion CLR vtable fixup declares an invalid slot width."),
                };
                if (count != 0)
                {
                    _ = RequireRegion(slots, count * width, "CLR vtable slots");
                }
            }
        }
        foreach ((long source, long target, uint length) in regions)
        {
            token.ThrowIfCancellationRequested();
            stub.ReadExactly(source, output.AsSpan((int)target, (int)length));
        }
        WriteDirectory(clrTarget, clr, clrSize);

        long RequireRegion(uint rva, uint length, string label)
        {
            if (
                rva == 0
                || length == 0
                || PeAddressMap.FileOffset(original, stub, rva, length) is not long source
                || PeAddressMap.FileOffset(pe, result, rva, length) is not long target
            )
            {
                throw new InvalidDataException($"PE companion {label} at RVA 0x{rva:X} is outside the file-backed sections.");
            }
            regions.Add((source, target, length));
            return source;
        }

        long? TryOverlay(uint rva, uint length)
        {
            if (
                PeAddressMap.FileOffset(original, stub, rva, length) is not long source
                || PeAddressMap.FileOffset(pe, result, rva, length) is not long target
            )
            {
                return null;
            }
            stub.ReadExactly(source, output.AsSpan((int)target, (int)length));
            return target;
        }

        void WriteDirectory(long address, uint rva, uint length)
        {
            Endian.WriteUInt32(output.AsSpan((int)address), rva);
            Endian.WriteUInt32(output.AsSpan((int)address + 4), length);
        }
    }
}
