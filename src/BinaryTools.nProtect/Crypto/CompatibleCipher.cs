using System.Buffers.Binary;

namespace BinaryTools.NProtect;

internal static class CompatibleCipher
{
    private sealed record Catalog(int Stride, ImageRange[] Ranges);

    internal static void Decrypt(byte[] image, LibraryInfo info, CancellationToken token)
    {
        List<Catalog> catalogs = FindCatalogs(image, token);
        uint[] words = Words(image, token);
        Dictionary<int, (int Key, int Size)>? selected = null;
        Catalog? selectedCatalog = null;
        foreach (Catalog catalog in catalogs)
        {
            if (catalog.Stride != 24)
            {
                continue;
            }
            Dictionary<int, (int Key, int Size)> pairs = FindCalls(words, catalog.Ranges.Length, token);
            if (pairs.Count != 0)
            {
                if (selected is not null)
                {
                    throw new InvalidDataException("Ambiguous compatible code range catalogs.");
                }
                selected = pairs;
                selectedCatalog = catalog;
            }
        }
        if (selected is not null && selectedCatalog is not null)
        {
            DecodeRanges(image, selectedCatalog, selected, false, token);
            return;
        }
        // The descriptor loader decrypts short function prefixes before it can
        // reach the padded range catalog. Its pointers come from ELF relocations.
        int restored = RestoreBootstraps(image, info, token);
        uint[] restoredWords = Words(image, token);
        foreach (Catalog catalog in catalogs.Where(static catalog => catalog.Stride == 32))
        {
            Dictionary<int, (int Key, int Size)> pairs = FindInlineKeys(restoredWords, image, catalog.Ranges.Length, token);
            if (pairs.Count != 0)
            {
                if (selected is not null)
                {
                    throw new InvalidDataException("Ambiguous padded compatible code range catalogs.");
                }
                selected = pairs;
                selectedCatalog = catalog;
            }
        }
        if (selected is null || selectedCatalog is null || restored == 0)
        {
            throw new NotSupportedException("No supported compatible loader and code range catalog were found.");
        }
        DecodeRanges(image, selectedCatalog, selected, true, token);
    }

    private static List<Catalog> FindCatalogs(byte[] image, CancellationToken token)
    {
        List<Catalog> result = [];
        foreach (int stride in new[] { 24, 32 })
        {
            for (int at = 0; at + stride * 2 <= image.Length; at += 4)
            {
                if ((at & 65535) == 0)
                {
                    token.ThrowIfCancellationRequested();
                }
                List<ImageRange> ranges = [];
                int cursor = at;
                while (cursor + 24 <= image.Length)
                {
                    ulong start = BinaryImage.U64(image, cursor);
                    ulong end = BinaryImage.U64(image, cursor + 8);
                    ulong size = BinaryImage.U64(image, cursor + 16);
                    if (stride == 32 && ranges.Count >= 2 && ranges[^1].Size != 0 && start == 0 && end == 0 && size == 0)
                    {
                        ranges.Add(new(0, 0));
                        cursor += stride;
                        continue;
                    }
                    if (start == 0 || end <= start || end > (ulong)image.Length || size != end - start || size < 16)
                    {
                        break;
                    }
                    ranges.Add(new((int)start, (int)size));
                    cursor += stride;
                }
                if (ranges.Count >= 2)
                {
                    result.Add(new(stride, [.. ranges]));
                    at = cursor - 4;
                }
            }
        }
        return result;
    }

    private static uint[] Words(byte[] image, CancellationToken token)
    {
        uint[] words = new uint[image.Length / 4];
        for (int index = 0; index < words.Length; index++)
        {
            if ((index & 16383) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            words[index] = BinaryImage.U32(image, index * 4);
        }
        return words;
    }

    private static void DecodeRanges(byte[] image, Catalog catalog, Dictionary<int, (int Key, int Size)> pairs, bool inline, CancellationToken token)
    {
        Dictionary<int, byte[]> decoded = [];
        byte[] encrypted = [.. image];
        while (true)
        {
            bool changed = false;
            foreach (int target in pairs.Keys.Order())
            {
                token.ThrowIfCancellationRequested();
                (int key, int size) = pairs[target];
                if (pairs.ContainsKey(key) && !decoded.ContainsKey(key))
                {
                    continue;
                }
                ImageRange range = catalog.Ranges[target];
                if (range.Size == 0 || size <= 0 || size > catalog.Ranges[key].Size)
                {
                    throw new InvalidDataException("Compatible code range has an invalid key or payload length.");
                }
                byte[] keyBytes = BinaryImage.Slice(image, catalog.Ranges[key].Address, size).ToArray();
                if (decoded.TryGetValue(target, out byte[]? previousKey) && previousKey.AsSpan().SequenceEqual(keyBytes))
                {
                    continue;
                }
                BinaryImage.Slice(encrypted, range.Address, range.Size & ~15).CopyTo(BinaryImage.Slice(image, range.Address, range.Size & ~15));
                BlockCipher.Xor(BinaryImage.Slice(image, range.Address, range.Size & ~15), keyBytes, token);
                decoded[target] = keyBytes;
                changed = true;
            }
            Dictionary<int, (int Key, int Size)> discovered = inline
                ? FindInlineKeys(Words(image, token), image, catalog.Ranges.Length, token)
                : FindCalls(Words(image, token), catalog.Ranges.Length, token);
            foreach (KeyValuePair<int, (int Key, int Size)> pair in discovered)
            {
                if (pairs.TryAdd(pair.Key, pair.Value))
                {
                    changed = true;
                }
            }
            CheckKeyCycles(pairs);
            if (!changed)
            {
                if (decoded.Count != pairs.Count)
                {
                    throw new InvalidDataException("Cyclic compatible code range keys.");
                }
                return;
            }
        }
    }

    private static void CheckKeyCycles(Dictionary<int, (int Key, int Size)> pairs)
    {
        Dictionary<int, byte> states = [];
        foreach (int target in pairs.Keys)
        {
            Visit(target);
        }
        void Visit(int target)
        {
            if (states.TryGetValue(target, out byte state))
            {
                if (state == 1)
                {
                    throw new InvalidDataException("Cyclic compatible code range keys.");
                }
                return;
            }
            states[target] = 1;
            if (pairs.TryGetValue(target, out (int Key, int Size) pair) && pairs.ContainsKey(pair.Key))
            {
                Visit(pair.Key);
            }
            states[target] = 2;
        }
    }

    private static Dictionary<int, (int Key, int Size)> FindCalls(uint[] words, int count, CancellationToken token)
    {
        Dictionary<int, (int Key, int Size)> pairs = [];
        for (int call = 0; call < words.Length; call++)
        {
            if ((call & 16383) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            if (Branch(words[call], call * 4) is null || CallPair(words, call, count) is not (int target, int key, int size))
            {
                continue;
            }
            pairs.TryAdd(target, (key, size));
        }
        return pairs;
    }

    private static (int Target, int Key, int Size)? CallPair(uint[] words, int call, int count)
    {
        int start = Math.Max(0, call - 32);
        int? source = null;
        int? sizeRegister = null;
        for (int index = call - 1; index >= start; index--)
        {
            source ??= MovRegister(words[index], 1);
            sizeRegister ??= (words[index] & 0xFF80001F) == 0x92000003 ? (int)((words[index] >> 5) & 31) : MovRegister(words[index], 3);
        }
        if (source is null || sizeRegister is null || !Enumerable.Range(start, call - start).Any(index => MovRegister(words[index], 2) == source))
        {
            return null;
        }
        (int Base, int Field)? range = null;
        for (int index = call - 1; index >= start; index--)
        {
            if (Load(words[index]) is (int register, int baseRegister, int field) && register == source && field % 24 == 0 && field / 24 < count)
            {
                range = (baseRegister, field);
                break;
            }
        }
        if (
            range is not (int recordBase, int rangeField)
            || !Enumerable
                .Range(start, call - start)
                .Any(index => Load(words[index]) is (int register, _, int field) && register == sizeRegister && field == rangeField + 16)
        )
        {
            return null;
        }
        int setup = call - 1;
        while (setup >= start && Branch(words[setup], setup * 4) is null)
        {
            setup--;
        }
        if (setup < start || !KeySetup(words, setup))
        {
            return null;
        }
        int? key = KeyField(words, setup, count, recordBase);
        if (key is null)
        {
            int? setupTarget = Branch(words[setup], setup * 4);
            for (int index = call + 1; index < Math.Min(call + 64, words.Length); index++)
            {
                if (Branch(words[index], index * 4) == setupTarget && KeySetup(words, index))
                {
                    key = KeyField(words, index, count, recordBase);
                    if (key is not null)
                    {
                        break;
                    }
                }
            }
        }
        for (int index = setup - 1; index >= Math.Max(0, setup - 8); index--)
        {
            if (MovImmediate(words[index], 2) is int size && size is 16 or 24 or 32 && key is int keyIndex && keyIndex != rangeField / 24)
            {
                return (rangeField / 24, keyIndex, size);
            }
        }
        return null;
    }

    private static bool KeySetup(uint[] words, int call)
    {
        IEnumerable<int> before = Enumerable.Range(Math.Max(0, call - 8), Math.Min(call, 8));
        return before.Any(index => MovImmediate(words[index], 2) is 16 or 24 or 32) && before.Any(index => MovImmediate(words[index], 3) > 0);
    }

    private static int? KeyField(uint[] words, int call, int count, int recordBase)
    {
        for (int index = call - 1; index >= Math.Max(0, call - 8); index--)
        {
            if (Load(words[index]) is (1, int baseRegister, int field) && baseRegister == recordBase && field % 24 == 0 && field / 24 < count)
            {
                return field / 24;
            }
        }
        return null;
    }

    private readonly record struct Pointer(int Origin, int Offset, bool Runtime);

    private readonly record struct RecordLoad(int Register, int Origin, int Field);

    private static RecordLoad?[] RecordLoads(uint[] words, byte[] image, CancellationToken token)
    {
        // Follow relocated pointers, stack spills and the forward first-use branch
        // around cached keys. Register aliases retain the identity of the catalog.
        RecordLoad?[] loads = new RecordLoad?[words.Length];
        Pointer?[] registers = new Pointer?[32];
        RecordLoad?[] values = new RecordLoad?[32];
        Dictionary<int, RecordLoad?> stack = [];
        registers[31] = new(-1, 0, false);
        Dictionary<int, (Pointer?[] Registers, RecordLoad?[] Values, Dictionary<int, RecordLoad?> Stack)> branches = [];
        bool fallthrough = true;
        for (int index = 0; index < words.Length; index++)
        {
            if ((index & 16383) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            if (
                !fallthrough
                && branches.TryGetValue(index, out (Pointer?[] Registers, RecordLoad?[] Values, Dictionary<int, RecordLoad?> Stack) incoming)
            )
            {
                registers = (Pointer?[])incoming.Registers.Clone();
                values = (RecordLoad?[])incoming.Values.Clone();
                stack = new(incoming.Stack);
            }
            fallthrough = true;
            uint word = words[index];
            int target = (int)(word & 31);
            int? jump = ConditionalTarget(word, index);
            if (jump is int destination && destination > index && destination < words.Length)
            {
                branches.TryAdd(destination, ((Pointer?[])registers.Clone(), (RecordLoad?[])values.Clone(), new(stack)));
            }
            if ((word & 0x9F000000) == 0x90000000)
            {
                int delta = ((int)(((word >> 5) & 0x7FFFF) << 2 | ((word >> 29) & 3)) << 11) >> 11;
                long address = (index * 4 & ~4095) + ((long)delta << 12);
                registers[target] = address >= 0 && address < image.Length ? new(0, (int)address, false) : null;
            }
            else if ((word & 0xFFE0FFE0) == 0xAA0003E0)
            {
                registers[target] = registers[(word >> 16) & 31];
                values[target] = values[(word >> 16) & 31];
                if (values[target] is RecordLoad value)
                {
                    loads[index] = value with { Register = target };
                }
            }
            else if ((word & 0xFF000000) is 0x91000000 or 0xD1000000)
            {
                Pointer? pointer = registers[(word >> 5) & 31];
                int delta = (int)((word >> 10) & 0xFFF) << ((word & 0x400000) != 0 ? 12 : 0);
                if ((word & 0x40000000) != 0)
                {
                    delta = -delta;
                }
                registers[target] = pointer is Pointer value ? value with { Offset = value.Offset + delta } : null;
                values[target] = null;
            }
            else if ((word & 0xFFC00000) is 0xF9400000 or 0xB9400000 || (word & 0xFFE00C00) == 0xF8400000)
            {
                int baseRegister = (int)((word >> 5) & 31);
                bool wide = (word & 0x40000000) != 0;
                int field = (word & 0xFFE00C00) == 0xF8400000 ? (int)(word << 11) >> 23 : (int)((word >> 10) & 0xFFF) * (wide ? 8 : 4);
                values[target] = null;
                if (registers[baseRegister] is Pointer pointer)
                {
                    int address = pointer.Offset + field;
                    if (pointer.Origin == -1)
                    {
                        registers[target] = null;
                        if (stack.TryGetValue(address, out RecordLoad? stored) && stored is RecordLoad value)
                        {
                            loads[index] = value with { Register = target };
                            values[target] = loads[index];
                        }
                    }
                    else if (pointer.Runtime)
                    {
                        loads[index] = new(target, pointer.Origin, address);
                        values[target] = loads[index];
                        registers[target] = null;
                    }
                    else if (wide && address >= 0 && address + 8L <= image.Length)
                    {
                        ulong value = BinaryImage.U64(image, address);
                        registers[target] =
                            value == 0 ? new(address, 0, true)
                            : value < (ulong)image.Length ? new(0, (int)value, false)
                            : null;
                    }
                    else
                    {
                        registers[target] = null;
                    }
                }
                else
                {
                    registers[target] = null;
                }
            }
            else if ((word & 0xFFC00000) == 0xF9000000 || (word & 0xFFE00C00) == 0xF8000000)
            {
                int baseRegister = (int)((word >> 5) & 31);
                int field = (word & 0xFFE00C00) == 0xF8000000 ? (int)(word << 11) >> 23 : (int)((word >> 10) & 0xFFF) * 8;
                if (registers[baseRegister] is Pointer pointer && pointer.Origin == -1)
                {
                    stack[pointer.Offset + field] = values[target];
                }
            }
            else if (Branch(word, index * 4) is not null)
            {
                Array.Clear(registers, 0, 19);
                Array.Clear(values, 0, 19);
            }
            else if ((word & 0x1F000000) is 0x11000000 or 0x0A000000 or 0x0B000000 or 0x12000000 or 0x13000000 or 0x1A000000 or 0x1B000000)
            {
                if (target != 31)
                {
                    registers[target] = null;
                    values[target] = null;
                }
            }
            if ((word & 0xFC000000) == 0x14000000)
            {
                fallthrough = false;
            }
        }
        return loads;
    }

    private static int? ConditionalTarget(uint word, int index)
    {
        if ((word & 0xFF000010) == 0x54000000 || (word & 0x7E000000) == 0x34000000)
        {
            return index + (unchecked((int)word) << 8 >> 13);
        }
        if ((word & 0x7E000000) == 0x36000000)
        {
            return index + (unchecked((int)word) << 13 >> 18);
        }
        return null;
    }

    private static Dictionary<int, (int Key, int Size)> FindInlineKeys(uint[] words, byte[] image, int count, CancellationToken token)
    {
        Dictionary<int, (int Key, int Size)> pairs = [];
        RecordLoad?[] records = RecordLoads(words, image, token);
        for (int setup = 0; setup < words.Length; setup++)
        {
            if ((setup & 16383) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            int immediateRegister = (int)(words[setup] & 31);
            if (
                MovImmediate(words[setup], immediateRegister) != 16
                || !Enumerable
                    .Range(setup + 1, Math.Min(8, words.Length - setup - 1))
                    .Any(index => (words[index] & 0xFFC0001F) == (0xB9000000U | (uint)immediateRegister))
            )
            {
                continue;
            }
            for (int copy = setup + 1; copy < Math.Min(setup + 40, words.Length); copy++)
            {
                uint copyWord = words[copy];
                if (Branch(copyWord, copy * 4) is int fragment && fragment / 4 < words.Length && fragment >= 0)
                {
                    copyWord = words[fragment / 4];
                }
                if ((copyWord & 0xFFE00C00) != 0x38600800)
                {
                    continue;
                }
                int sourceRegister = (int)((copyWord >> 5) & 31);
                (int Origin, int Field)? key = null;
                for (int index = copy - 1; index >= Math.Max(0, setup - 128); index--)
                {
                    if (
                        records[index] is RecordLoad record
                        && record.Register == sourceRegister
                        && record.Field >= 0
                        && record.Field % 32 == 0
                        && record.Field / 32 < count
                    )
                    {
                        key = (record.Origin, record.Field);
                        break;
                    }
                }
                if (key is not (int recordOrigin, int keyField))
                {
                    continue;
                }
                for (int index = setup - 1; index >= Math.Max(0, setup - 128); index--)
                {
                    if (
                        records[index] is not RecordLoad record
                        || record.Origin != recordOrigin
                        || record.Field < 0
                        || record.Field % 32 != 16
                        || record.Field / 32 >= count
                        || record.Field / 32 == keyField / 32
                    )
                    {
                        continue;
                    }
                    int target = record.Field / 32;
                    if (
                        Enumerable
                            .Range(Math.Max(0, setup - 128), Math.Min(setup, 128))
                            .Any(offset => records[offset] is RecordLoad pointer && pointer.Origin == recordOrigin && pointer.Field == target * 32)
                    )
                    {
                        pairs.TryAdd(target, (keyField / 32, 16));
                        break;
                    }
                }
                break;
            }
        }
        return pairs;
    }

    private static int RestoreBootstraps(byte[] image, LibraryInfo info, CancellationToken token)
    {
        HashSet<int> restored = [];
        int owner = BinaryImage.Index(
            ElfRebuilder.ReadDynamic(image, info.Dynamic, image.Length - info.Dynamic).FirstOrDefault(static entry => entry.Tag == 12).Value
        );
        List<int> ownerSizes = [];
        for (int at = 0; at + 48 <= image.Length; at += 4)
        {
            if ((at & 65535) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            if (
                BinaryImage.U64(image, at) == (ulong)owner
                && BinaryImage.U64(image, at + 8) == BinaryImage.U64(image, at + 16)
                && BinaryImage.U64(image, at + 8) is > 0 and <= int.MaxValue
            )
            {
                int size = BinaryImage.I64(image, at + 8);
                if (owner + (long)size <= image.Length)
                {
                    ownerSizes.Add(size);
                }
            }
        }
        if (ownerSizes.Distinct().Count() != 1)
        {
            throw new NotSupportedException("Compatible initialization function has no unique loader descriptor.");
        }
        int limit = BinaryImage.End(owner, ownerSizes[0]);
        while (true)
        {
            token.ThrowIfCancellationRequested();
            HashSet<int> references = References(image, owner, limit, token);
            List<(int Target, int FunctionSize, int CipherSize, byte[] Plain)> candidates = [];
            foreach (int descriptor in references)
            {
                foreach (int field in new[] { 0, 24 })
                {
                    if (descriptor + field + 24 > image.Length)
                    {
                        continue;
                    }
                    ulong targetValue = BinaryImage.U64(image, descriptor + field);
                    ulong functionSizeValue = BinaryImage.U64(image, descriptor + field + 8);
                    ulong cipherSizeValue = BinaryImage.U64(image, descriptor + field + 16);
                    if (
                        targetValue == 0
                        || targetValue >= (ulong)image.Length
                        || functionSizeValue < cipherSizeValue
                        || functionSizeValue > (ulong)image.Length - targetValue
                        || cipherSizeValue < 32
                        || cipherSizeValue > (ulong)image.Length - targetValue
                    )
                    {
                        continue;
                    }
                    int target = (int)targetValue;
                    int size = (int)cipherSizeValue & ~15;
                    if (restored.Contains(target) || Prologue(BinaryImage.Slice(image, target, size)))
                    {
                        continue;
                    }
                    byte[] key = BinaryImage.Slice(image, target, 16).ToArray();
                    foreach (
                        int source in references.Where(value =>
                            value != descriptor && value != owner && value != target && value + (long)size <= image.Length
                        )
                    )
                    {
                        byte[] xor = BinaryImage.Slice(image, source, size).ToArray();
                        BlockCipher.Xor(xor, key, token);
                        byte[] aes = BlockCipher.Aes(BinaryImage.Slice(image, source, size), key, token);
                        foreach (byte[] plain in new[] { xor, aes })
                        {
                            if (Prologue(plain))
                            {
                                candidates.Add((target, (int)functionSizeValue, size, plain));
                            }
                        }
                    }
                }
            }
            if (candidates.Count == 0)
            {
                return restored.Count;
            }
            if (candidates.Count != 1)
            {
                throw new InvalidDataException("Ambiguous compatible bootstrap descriptors or ciphertext sources.");
            }
            (int targetAddress, int functionSize, int cipherSize, byte[] plaintext) = candidates[0];
            plaintext.CopyTo(BinaryImage.Slice(image, targetAddress, cipherSize));
            restored.Add(targetAddress);
            owner = targetAddress;
            limit = BinaryImage.End(owner, functionSize);
        }
    }

    private static bool Prologue(ReadOnlySpan<byte> data)
    {
        if (data.Length < 16)
        {
            return false;
        }
        uint first = BinaryPrimitives.ReadUInt32LittleEndian(data);
        uint second = BinaryPrimitives.ReadUInt32LittleEndian(data[4..]);
        uint third = BinaryPrimitives.ReadUInt32LittleEndian(data[8..]);
        return (first & 0xFFC07FFF) == 0xA9807BFD && (second & 0xFFC00000) == 0xA9000000 && (third & 0xFFC00000) == 0xA9000000;
    }

    private static HashSet<int> References(byte[] image, int start, int end, CancellationToken token)
    {
        HashSet<int> result = [];
        int?[] pages = new int?[32];
        for (int at = start; at + 4 <= end; at += 4)
        {
            if ((at & 65535) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            uint word = BinaryImage.U32(image, at);
            int register = (int)(word & 31);
            if ((word & 0x9F000000) == 0x90000000)
            {
                int delta = ((int)(((word >> 5) & 0x7FFFF) << 2 | ((word >> 29) & 3)) << 11) >> 11;
                long page = (at & ~4095) + ((long)delta << 12);
                pages[register] = page >= 0 && page < image.Length ? (int)page : null;
            }
            else if (Load(word) is (_, int baseRegister, int field) && pages[baseRegister] is int page)
            {
                int address = BinaryImage.End(page, field);
                if (address + 8 <= image.Length)
                {
                    ulong value = BinaryImage.U64(image, address) & ~1UL;
                    if (value != 0 && value < (ulong)image.Length)
                    {
                        result.Add((int)value);
                    }
                }
            }
        }
        return result;
    }

    private static (int Register, int Base, int Field)? Load(uint word) =>
        (word & 0xFFC00000) == 0xF9400000 ? ((int)(word & 31), (int)((word >> 5) & 31), (int)(((word >> 10) & 0xFFF) * 8)) : null;

    private static int? MovRegister(uint word, int target) =>
        (word & 0xFFE0FFE0) == 0xAA0003E0 && (word & 31) == target ? (int)((word >> 16) & 31) : null;

    private static int? MovImmediate(uint word, int target) =>
        (word & 0xFFE00000) == 0x52800000 && (word & 31) == target ? (int)((word >> 5) & 0xFFFF) : null;

    private static int? Branch(uint word, int address)
    {
        if (word >> 26 != 0b100101)
        {
            return null;
        }
        long target = address + (long)(unchecked((int)word) << 6 >> 4);
        return target >= 0 && target <= int.MaxValue ? (int)target : null;
    }
}
