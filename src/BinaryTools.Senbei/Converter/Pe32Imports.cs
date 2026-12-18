using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class Pe32Imports
{
    internal static bool ValidDescriptor(WindowsWorkingImage image, uint address)
    {
        if (address <= 0x1000 || address + 20L > image.Bytes.Length)
        {
            return false;
        }
        uint name = image.Read32(address + 12L);
        uint thunk = image.Read32(address);
        return name > 0x1000 && name < image.Bytes.Length && thunk > 0x1000 && thunk < image.Bytes.Length;
    }

    internal static void Decode(WindowsWorkingImage image, uint address, uint size, CancellationToken token)
    {
        if (address == 0 || address >= image.Bytes.Length || size is 0 or >= 0x10000)
        {
            return;
        }
        long end = Math.Min(address + (long)size, image.Bytes.Length);
        for (long row = address; row + 20 <= end; row += 20)
        {
            token.ThrowIfCancellationRequested();
            uint lookup = image.Read32(row);
            uint name = image.Read32(row + 12);
            uint iat = image.Read32(row + 16);
            if ((lookup | name | iat) == 0)
            {
                break;
            }
            if (name != 0 && name < image.Bytes.Length)
            {
                WindowsPayloadCipher.DecodeName(image.Tail(name), (byte)name);
            }
            long start = lookup != 0 && lookup < image.Bytes.Length ? lookup : iat;
            for (long thunk = start; thunk > 0 && thunk + 4 <= image.Bytes.Length; thunk += 4)
            {
                token.ThrowIfCancellationRequested();
                uint value = image.Read32(thunk);
                if (value == 0)
                {
                    break;
                }
                if ((value & 0x80000000) == 0 && value + 2L < image.Bytes.Length)
                {
                    WindowsPayloadCipher.DecodeName(image.Tail(value + 2L), (byte)value);
                    image.Write16(value, 0);
                }
            }
        }
    }

    internal static void RestoreLayout(WindowsWorkingImage image, PeInspection pe, uint address, uint size, CancellationToken token)
    {
        const int rebuiltSize = 0x7000;
        if (address <= 0x1000 || address + 20L > image.Bytes.Length || size is 0 or >= rebuiltSize || pe.Sections.Count == 0)
        {
            return;
        }
        if (UpdateIdata(image, pe, address, size, token))
        {
            return;
        }
        long start = pe.Sections[^1].VirtualAddress;
        if (start == 0 || start + rebuiltSize > WindowsPayloadCipher.MaximumImageSize)
        {
            return;
        }

        List<Import> imports = [];
        long lookupLength = 0;
        long namesLength = 0;
        for (long row = address; row + 20 <= image.Bytes.Length; row += 20)
        {
            token.ThrowIfCancellationRequested();
            uint lookup = image.Read32(row);
            uint name = image.Read32(row + 12);
            uint iat = image.Read32(row + 16);
            if (name <= 0x1000 || name >= image.Bytes.Length)
            {
                break;
            }
            byte[] dll = Name(image, name);
            for (int index = 0; index < dll.Length; index++)
            {
                if (dll[index] is >= (byte)'A' and <= (byte)'Z')
                {
                    dll[index] += 32;
                }
            }
            if (dll.AsSpan().StartsWith("api-ms-win-crt-"u8))
            {
                dll = "ucrtbase.dll"u8.ToArray();
            }
            namesLength += dll.Length + 1;
            List<Symbol> symbols = [];
            long from = lookup > 0x1000 && lookup < image.Bytes.Length ? lookup : iat;
            for (long thunk = from; thunk >= 0x1000 && thunk + 4 <= image.Bytes.Length; thunk += 4)
            {
                token.ThrowIfCancellationRequested();
                uint value = image.Read32(thunk);
                if (value == 0)
                {
                    break;
                }
                lookupLength += 4;
                if ((value & 0x80000000) != 0)
                {
                    symbols.Add(new(0x80000000 | (value & 0xFFFF), 0, null));
                }
                else
                {
                    byte[] symbol = Name(image, value + 2L);
                    namesLength += symbol.Length + 3;
                    symbols.Add(new(0, image.Read16(value), symbol));
                }
                if (lookupLength + namesLength > rebuiltSize)
                {
                    return;
                }
            }
            imports.Add(new(image.Read32(row + 4), image.Read32(row + 8), iat, dll, symbols));
            lookupLength += 4;
            if (lookupLength + namesLength + (imports.Count + 1L) * 20 > rebuiltSize)
            {
                return;
            }
        }
        if (imports.Count == 0)
        {
            return;
        }
        uint idtSize = (uint)(imports.Count + 1) * 20;
        long table = (start + lookupLength + 0x2C + 3) & ~3L;
        long names = table + idtSize;
        if (names + namesLength > start + rebuiltSize)
        {
            return;
        }
        image.Grow((int)(start + rebuiltSize));
        image.Slice(start, rebuiltSize).Clear();
        long thunkCursor = start;
        long descriptor = table;
        foreach (Import item in imports.OrderBy(static import => import.Iat))
        {
            token.ThrowIfCancellationRequested();
            image.Write32(descriptor, (uint)thunkCursor);
            image.Write32(descriptor + 4, item.Timestamp);
            image.Write32(descriptor + 8, item.Forwarder);
            image.Write32(descriptor + 12, (uint)names);
            image.Write32(descriptor + 16, item.Iat);
            item.Name.CopyTo(image.Tail(names));
            names += item.Name.Length + 1;
            foreach (Symbol symbol in item.Symbols)
            {
                token.ThrowIfCancellationRequested();
                if (symbol.Name is byte[] name)
                {
                    image.Write32(thunkCursor, (uint)names);
                    image.Write16(names, symbol.Hint);
                    name.CopyTo(image.Tail(names + 2));
                    names += name.Length + 3;
                }
                else
                {
                    image.Write32(thunkCursor, symbol.Ordinal);
                }
                thunkCursor += 4;
            }
            thunkCursor += 4;
            descriptor += 20;
        }
        long last = image.PeOffset + 24 + image.Read16(image.PeOffset + 20) + (pe.Sections.Count - 1L) * 40;
        ".kmiat\0\0"u8.CopyTo(image.Slice(last, 8));
        image.Write32(last + 8, rebuiltSize);
        image.Write32(last + 16, rebuiltSize);
        image.Write32(last + 36, 0xE0000060);
        image.Write32(image.PeOffset + 0x80, (uint)table);
        image.Write32(image.PeOffset + 0x84, idtSize);
        image.Write32(image.PeOffset + 80, (uint)start + rebuiltSize);
    }

    private static bool UpdateIdata(WindowsWorkingImage image, PeInspection pe, uint address, uint size, CancellationToken token)
    {
        foreach (PeSection section in pe.Sections)
        {
            long end = section.VirtualAddress + (long)section.VirtualSize;
            if (!section.Name.StartsWith(".idata", StringComparison.Ordinal) || address < section.VirtualAddress || address + (long)size > end)
            {
                continue;
            }
            uint firstName = image.Read32(address + 12L);
            if (
                firstName <= 0x1000
                || firstName >= image.Bytes.Length
                || !System.Text.Encoding.ASCII.GetString(Name(image, firstName)).EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
            )
            {
                return false;
            }
            uint minimum = uint.MaxValue;
            long maximum = 0;
            for (long row = address; row + 20 <= image.Bytes.Length; row += 20)
            {
                token.ThrowIfCancellationRequested();
                uint lookup = image.Read32(row);
                uint name = image.Read32(row + 12);
                uint iat = image.Read32(row + 16);
                if ((lookup | name | iat) == 0)
                {
                    break;
                }
                if (lookup < section.VirtualAddress || lookup >= end || iat < section.VirtualAddress || iat >= end)
                {
                    return false;
                }
                minimum = Math.Min(minimum, iat);
                long thunk = iat;
                while (thunk + 4 <= Math.Min(end, image.Bytes.Length))
                {
                    token.ThrowIfCancellationRequested();
                    uint value = image.Read32(thunk);
                    thunk += 4;
                    if (value == 0)
                    {
                        break;
                    }
                }
                maximum = Math.Max(maximum, thunk);
            }
            if (maximum > minimum)
            {
                image.Write32(image.PeOffset + 0xD8, minimum);
                image.Write32(image.PeOffset + 0xDC, (uint)(maximum - minimum));
            }
            return true;
        }
        return false;
    }

    private static byte[] Name(WindowsWorkingImage image, long start)
    {
        Span<byte> bytes = image.Tail(start);
        bytes = bytes[..Math.Min(bytes.Length, 4096)];
        int end = bytes.IndexOf((byte)0);
        return bytes[..(end >= 0 ? end : bytes.Length)].ToArray();
    }

    private sealed record Import(uint Timestamp, uint Forwarder, uint Iat, byte[] Name, List<Symbol> Symbols);

    private sealed record Symbol(uint Ordinal, ushort Hint, byte[]? Name);
}
