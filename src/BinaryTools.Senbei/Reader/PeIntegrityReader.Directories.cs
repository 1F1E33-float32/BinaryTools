using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static partial class PeIntegrityReader
{
    private static void CheckImports(View image)
    {
        uint address = image.Directory(1).Address;
        if (address == 0)
        {
            return;
        }
        if (image.Offset(address, 20) is null)
        {
            image.Fatal($"PE import directory RVA 0x{address:X} is outside file-backed sections.");
            return;
        }
        for (int index = 0; index < 256; index++)
        {
            image.Token.ThrowIfCancellationRequested();
            if (image.Offset(address + (ulong)index * 20, 20) is not long offset)
            {
                break;
            }
            uint name = image.Data.ReadUInt32(offset + 12);
            if (name == 0)
            {
                return;
            }
            if (image.Printable(name) is not bool printable)
            {
                image.Fatal($"PE import {index} DLL name RVA 0x{name:X} is outside file-backed sections.");
            }
            else if (!printable)
            {
                image.Warn($"PE import {index} DLL name RVA 0x{name:X} is unreadable.");
            }
            uint lookup = image.Data.ReadUInt32(offset);
            uint iat = image.Data.ReadUInt32(offset + 16);
            if (lookup != 0)
            {
                WalkThunks(image, lookup, $"import {index} lookup", names: true);
            }
            if (iat != 0)
            {
                WalkThunks(image, iat, $"import {index} IAT", names: lookup == 0);
            }
        }
        image.Warn("PE import directory has no file-backed null descriptor within its walk limit.");
    }

    private static void CheckDirectories(View image)
    {
        CheckExports(image);
        CheckDelayImports(image);
        CheckBoundImports(image);
        CheckTls(image);
        CheckRelocations(image);
        CheckExceptions(image);
        if (DirectoryRange(image, 10, "load configuration", 4) is BinaryData config)
        {
            uint size = config.ReadUInt32(0);
            if (size < 4 || size > config.Length)
            {
                image.Warn($"PE load configuration declares {size} bytes inside a {config.Length}-byte directory.");
            }
        }
        if (DirectoryRange(image, 12, "IAT", image.PointerWidth) is BinaryData iat && iat.Length % image.PointerWidth != 0)
        {
            image.Warn("PE IAT length is not aligned to its pointer width.");
        }
    }

    private static void CheckExports(View image)
    {
        if (DirectoryRange(image, 0, "export", 40) is not BinaryData export)
        {
            return;
        }
        uint functions = export.ReadUInt32(20);
        uint names = export.ReadUInt32(24);
        uint targets = export.ReadUInt32(28);
        uint pointers = export.ReadUInt32(32);
        uint ordinals = export.ReadUInt32(36);
        if (
            (functions != 0 && (functions > uint.MaxValue / 4 || image.Offset(targets, functions * 4) is null))
            || (names != 0 && (names > uint.MaxValue / 4 || image.Offset(pointers, names * 4) is null || image.Offset(ordinals, names * 2) is null))
        )
        {
            image.Warn("PE export address, name or ordinal table is outside file-backed sections.");
            return;
        }
        for (uint index = 0; index < names && index < 65536 && image.WantsWarnings; index++)
        {
            image.Token.ThrowIfCancellationRequested();
            if (image.Offset(pointers + index * 4UL, 4) is long name && image.Offset(ordinals + index * 2UL, 2) is long ordinal)
            {
                if (image.Data.ReadUInt16(ordinal) >= functions || image.Printable(image.Data.ReadUInt32(name)) is not true)
                {
                    image.Warn($"PE export name {index} has an invalid ordinal or string.");
                }
            }
        }
    }

    private static void CheckDelayImports(View image)
    {
        if (DirectoryRange(image, 13, "delay import", 32) is not BinaryData delay)
        {
            return;
        }
        for (int index = 0; index < Math.Min(delay.Length / 32, 256) && image.WantsWarnings; index++)
        {
            image.Token.ThrowIfCancellationRequested();
            long row = index * 32L;
            uint name = delay.ReadUInt32(row + 4);
            if (name == 0)
            {
                return;
            }
            if ((delay.ReadUInt32(row) & 1) == 0)
            {
                image.Warn($"PE delay import {index} uses legacy virtual addresses.");
                continue;
            }
            if (image.Printable(name) is not true)
            {
                image.Warn($"PE delay import {index} has an invalid DLL name RVA 0x{name:X}.");
            }
            uint lookup = delay.ReadUInt32(row + 16);
            uint iat = delay.ReadUInt32(row + 12);
            if (lookup != 0)
            {
                WalkThunks(image, lookup, $"delay import {index} lookup", names: true);
            }
            if (iat != 0)
            {
                WalkThunks(image, iat, $"delay import {index} IAT", names: false);
            }
        }
        image.Warn("PE delay import directory has no null descriptor within its walk limit.");
    }

    private static void CheckBoundImports(View image)
    {
        if (DirectoryRange(image, 11, "bound import", 8) is not BinaryData bound)
        {
            return;
        }
        long offset = 0;
        for (int index = 0; index < 256 && offset + 8 <= bound.Length && image.WantsWarnings; index++)
        {
            image.Token.ThrowIfCancellationRequested();
            ushort name = bound.ReadUInt16(offset + 4);
            uint timestamp = bound.ReadUInt32(offset);
            ushort forwarders = bound.ReadUInt16(offset + 6);
            if ((timestamp | name | forwarders) == 0)
            {
                return;
            }
            long next = offset + (forwarders + 1L) * 8;
            if (name == 0 || name >= bound.Length || next > bound.Length)
            {
                image.Warn($"PE bound import {index} has an out-of-range name or forwarder list.");
                return;
            }
            offset = next;
        }
        image.Warn("PE bound import directory has no null descriptor within its walk limit.");
    }

    private static void CheckTls(View image)
    {
        uint width = image.PointerWidth;
        uint minimum = image.Pe.IsPe32Plus ? 40U : 24U;
        if (DirectoryRange(image, 9, "TLS", minimum) is not BinaryData tls)
        {
            return;
        }
        ulong start = Read(0);
        ulong end = Read(width);
        ulong index = Read(width * 2);
        ulong callbacks = Read(width * 3);
        if (start != 0 || end != 0)
        {
            if (
                end < start
                || end - start > uint.MaxValue
                || image.ToRva(start) is not uint template
                || (end > start && image.Offset(template, (uint)(end - start)) is null)
            )
            {
                image.Warn("PE TLS raw-data template is not completely file-backed.");
            }
        }
        if (image.ToRva(index) is not uint indexRva || !image.IsMapped(indexRva, 4))
        {
            image.Warn("PE TLS index address does not map to the image.");
        }
        if (callbacks == 0)
        {
            return;
        }
        if (image.ToRva(callbacks) is not uint array)
        {
            image.Warn("PE TLS callback array has an invalid virtual address.");
            return;
        }
        for (uint number = 0; number < 1024 && image.WantsWarnings; number++)
        {
            image.Token.ThrowIfCancellationRequested();
            if (image.Offset(array + (ulong)number * width, width) is not long offset)
            {
                break;
            }
            ulong callback = image.ReadPointer(offset);
            if (callback == 0)
            {
                return;
            }
            if (image.ToRva(callback) is not uint target || !image.IsMapped(target, 1, executable: true))
            {
                image.Warn($"PE TLS callback {number} points outside executable sections.");
            }
        }
        image.Warn("PE TLS callback array has no file-backed terminator within its walk limit.");

        ulong Read(uint relative) => width == 8 ? tls.ReadUInt64(relative) : tls.ReadUInt32(relative);
    }

    private static void CheckRelocations(View image)
    {
        if (DirectoryRange(image, 5, "base relocation", 8) is not BinaryData reloc)
        {
            return;
        }
        long row = 0;
        for (int index = 0; index < 262144 && row + 8 <= reloc.Length && image.WantsWarnings; index++)
        {
            image.Token.ThrowIfCancellationRequested();
            uint page = reloc.ReadUInt32(row);
            uint size = reloc.ReadUInt32(row + 4);
            if (size < 8 || (size & 1) != 0 || row + size > reloc.Length)
            {
                image.Warn($"PE base relocation block {index} has invalid size {size}.");
                return;
            }
            for (long position = row + 8; position < row + size && image.WantsWarnings; position += 2)
            {
                image.Token.ThrowIfCancellationRequested();
                ushort item = reloc.ReadUInt16(position);
                int type = item >> 12;
                long target = page + (long)(item & 0xFFF);
                uint bytes =
                    type == 10 ? 8U
                    : type == 3 ? 4U
                    : 2U;
                if (type != 0 && (target > uint.MaxValue || !image.IsMapped((uint)target, bytes)))
                {
                    image.Warn($"PE base relocation at RVA 0x{target:X} is outside mapped sections.");
                }
            }
            row += size;
        }
        if (row != reloc.Length)
        {
            image.Warn("PE base relocation directory has trailing bytes or exceeded its walk limit.");
        }
    }

    private static void CheckExceptions(View image)
    {
        if (image.Pe.Machine != 0x8664 || DirectoryRange(image, 3, "exception", 12) is not BinaryData table)
        {
            return;
        }
        if (table.Length % 12 != 0)
        {
            image.Warn("PE exception table is not aligned to RUNTIME_FUNCTION entries.");
        }
        for (long row = 0; row + 12 <= table.Length && row < 12_000_000 && image.WantsWarnings; row += 12)
        {
            image.Token.ThrowIfCancellationRequested();
            uint start = table.ReadUInt32(row);
            uint end = table.ReadUInt32(row + 4);
            uint unwind = table.ReadUInt32(row + 8);
            if (start == 0 && end == 0 && unwind == 0)
            {
                continue;
            }
            if (end <= start || !image.IsMapped(start, end - start, executable: true) || image.Offset(unwind & ~1U, 4) is null)
            {
                image.Warn($"PE exception record {row / 12} has an invalid code range or unwind RVA.");
            }
        }
    }

    private static void WalkThunks(View image, uint start, string label, bool names)
    {
        for (uint index = 0; index < 65536 && image.WantsWarnings; index++)
        {
            image.Token.ThrowIfCancellationRequested();
            if (image.Offset(start + (ulong)index * image.PointerWidth, image.PointerWidth) is not long offset)
            {
                break;
            }
            ulong value = image.ReadPointer(offset);
            if (value == 0)
            {
                return;
            }
            if (names && (value & image.OrdinalMask) == 0 && (value > uint.MaxValue - 2 || image.Printable(value + 2) is not true))
            {
                image.Warn($"PE {label} thunk {index} has an invalid hint/name reference.");
            }
        }
        image.Warn($"PE {label} thunk table has no file-backed terminator within its walk limit.");
    }

    private static BinaryData? DirectoryRange(View image, int index, string label, uint minimum)
    {
        (uint address, uint size) = image.Directory(index);
        if (address == 0 && size == 0)
        {
            return null;
        }
        if (address == 0 || size < minimum || image.Offset(address, size) is not long offset)
        {
            image.Warn($"PE {label} directory at 0x{address:X} with size 0x{size:X} is outside file-backed sections.");
            return null;
        }
        return image.Data.Slice(offset, size);
    }
}
