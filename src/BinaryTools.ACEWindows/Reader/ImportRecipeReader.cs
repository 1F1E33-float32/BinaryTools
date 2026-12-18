using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class ImportRecipeReader
{
    internal const ulong OrdinalFlag = 0x8000000000000000;

    internal static IatShape Walk(PeImage image, CancellationToken token)
    {
        PeSection? best = null;
        int bestScore = -1;
        foreach (PeSection section in image.Sections.Where(s => s.RawSize / 8 >= 64))
        {
            token.ThrowIfCancellationRequested();
            int score = 0;
            for (uint i = 0; i < Math.Min(section.RawSize / 8, 4096); i++)
            {
                if (Valid(image.Data.ReadUInt64(section.Offset + (i * 8L)), section))
                {
                    score++;
                }
            }
            if (score > bestScore)
            {
                bestScore = score;
                best = section;
            }
        }
        if (best is null || bestScore < 32)
        {
            throw new InvalidDataException($"ACE import section has only {Math.Max(bestScore, 0)} valid candidate slots; expected at least 32.");
        }
        List<(uint Address, uint Ordinal)> slots = [];
        int invalidRun = 0;
        int separators = 0;
        int pendingSeparators = 0;
        for (uint i = 0; i < best.RawSize / 8; i++)
        {
            token.ThrowIfCancellationRequested();
            ulong value = image.Data.ReadUInt64(best.Offset + (i * 8L));
            if (Valid(value, best))
            {
                separators += pendingSeparators;
                pendingSeparators = 0;
                slots.Add((PeImage.Address(best.Address + (i * 8UL)), (value & OrdinalFlag) != 0 ? (uint)(value & 0xffff) : 0));
                invalidRun = 0;
            }
            else
            {
                if (value == 0)
                {
                    pendingSeparators++;
                }
                if (++invalidRun >= 64 && slots.Count >= 32)
                {
                    break;
                }
            }
        }
        return new(slots, separators + 1);
    }

    private static bool Valid(ulong value, PeSection section) =>
        value != 0
        && (
            (value >= section.Address && value < section.Address + (ulong)section.RawSize)
            || ((value & OrdinalFlag) != 0 && (value & ~OrdinalFlag) <= 0xffff)
        );

    internal static IEnumerable<long> Find(BinaryData data, byte[] magic, CancellationToken token)
    {
        byte[] buffer = new byte[0x10000 + magic.Length - 1];
        for (long at = 0; at < data.Length; at += 0x10000)
        {
            token.ThrowIfCancellationRequested();
            int length = (int)Math.Min(buffer.Length, data.Length - at);
            data.ReadExactly(at, buffer.AsSpan(0, length));
            int cursor = 0;
            while (cursor < Math.Min(length, 0x10000))
            {
                int found = buffer.AsSpan(cursor, length - cursor).IndexOf(magic);
                if (found < 0 || cursor + found >= 0x10000)
                {
                    break;
                }
                cursor += found;
                yield return at + cursor;
                cursor++;
            }
        }
    }

    internal static IReadOnlyList<ImportRecord> FindRecipe(PeImage image, IatShape iat, CancellationToken token)
    {
        PeSection section =
            image.Section(image.EntryPoint) ?? throw new InvalidDataException("ACE protected entry point is outside the section table.");
        InvalidDataException? last = null;
        foreach (long offset in Find(image.Data.Slice(section.Offset, section.RawSize), WrapperDecoder.Magic.ToArray(), token))
        {
            BinaryData data;
            try
            {
                data = BinaryData.FromBytes(WrapperDecoder.Decode(image.Data, section.Offset + offset, 1 << 26, token));
            }
            catch (InvalidDataException ex)
            {
                last = ex;
                continue;
            }
            for (long at = 0; at + 0x400 <= data.Length; at += 0x400)
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    return Decode(data.Slice(at, data.Length - at), iat, token);
                }
                catch (InvalidDataException ex)
                {
                    last = ex;
                }
            }
        }
        throw new InvalidDataException($"ACE import recipe was not found in section '{section.Name}': {last?.Message}", last);
    }

    internal static IReadOnlyList<ImportRecord> Decode(BinaryData data, IatShape iat, CancellationToken token)
    {
        int count = iat.Slots.Count;
        if (count == 0 || data.Length < 0x400)
        {
            throw new InvalidDataException("ACE recipe or IAT is empty.");
        }
        uint Word(int index) => RecipeLanes.Word(data, index);
        bool Fits(long words) => (words + 63) / 64 <= data.Length / 0x400;
        int header = 0;
        for (int length = 1; length <= Math.Min(63, count); length++)
        {
            token.ThrowIfCancellationRequested();
            if (
                Fits(length + 8)
                && Enumerable.Range(0, length).All(i => Word(i) == iat.Slots[count - length + i].Address)
                && Record(data, length) is ImportRecord first
                && first.Slot == iat.Slots[0].Address
                && first.Ordinal == iat.Slots[0].Ordinal
            )
            {
                header = length;
                break;
            }
        }
        if (header == 0 && Fits(13L + count) && Word(4) == count && Enumerable.Range(0, count).All(i => Word(5 + i) == iat.Slots[i].Address))
        {
            ImportRecord first = Record(data, 5 + count);
            if (first.Slot == iat.Slots[0].Address && first.Ordinal == iat.Slots[0].Ordinal)
            {
                header = 5 + count;
            }
        }
        if (header == 0 || !Fits(header + (count * 8L)) || count > (int.MaxValue - header) / 8)
        {
            throw new InvalidDataException("ACE recipe header does not match the IAT or its records are truncated.");
        }
        RecipeLanes.Validate(data, header + (count * 8), token);
        List<ImportRecord> records = [];
        int groups = 0;
        for (int i = 0; i < count; i++)
        {
            token.ThrowIfCancellationRequested();
            ImportRecord record = Record(data, header + (i * 8));
            if (record.Slot != iat.Slots[i].Address || record.Ordinal != iat.Slots[i].Ordinal)
            {
                throw new InvalidDataException($"ACE recipe record {i} does not match IAT slot 0x{iat.Slots[i].Address:X}.");
            }
            if (records.Count == 0 || record.ModuleHash != records[^1].ModuleHash || record.Metadata != records[^1].Metadata)
            {
                groups++;
            }
            records.Add(record);
        }
        return groups == iat.Groups ? records : throw new InvalidDataException($"ACE recipe contains {groups} module runs; expected {iat.Groups}.");
    }

    private static ImportRecord Record(BinaryData data, int index)
    {
        uint Word(int i) => RecipeLanes.Word(data, i);
        return new(
            Word(index) | ((ulong)Word(index + 1) << 32),
            Word(index + 2),
            Word(index + 3),
            Word(index + 4) | ((ulong)Word(index + 5) << 32),
            Word(index + 6) | ((ulong)Word(index + 7) << 32)
        );
    }
}
