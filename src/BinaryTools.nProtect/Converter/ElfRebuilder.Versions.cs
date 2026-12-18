namespace BinaryTools.NProtect;

internal static partial class ElfRebuilder
{
    private static int VersionCount(byte[] image, int start, int end, ImageRange strings, CancellationToken token)
    {
        if (start >= end)
        {
            throw new InvalidDataException("Invalid version-need table range.");
        }
        BinaryImage.Slice(image, start, end - start);
        List<ImageRange> occupied = [];
        int offset = start;
        int count = 0;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            int recordEnd = BinaryImage.End(offset, 16);
            if (recordEnd > end || BinaryImage.U16(image, offset) != 1)
            {
                throw new InvalidDataException("Invalid ELF version-need record.");
            }
            occupied.Add(new(offset, 16));
            BinaryImage.Text(image, strings, BinaryImage.I32(image, offset + 4));
            int auxCount = BinaryImage.U16(image, offset + 2);
            int auxDelta = BinaryImage.I32(image, offset + 8);
            int next = BinaryImage.I32(image, offset + 12);
            int limit = next == 0 ? end : BinaryImage.End(offset, next);
            if (auxCount == 0 || auxDelta < 16 || limit > end || limit < recordEnd)
            {
                throw new InvalidDataException("Invalid version-need auxiliary count or offsets.");
            }
            int aux = BinaryImage.End(offset, auxDelta);
            for (int index = 0; index < auxCount; index++)
            {
                if (BinaryImage.End(aux, 16) > end)
                {
                    throw new InvalidDataException("Version-need auxiliary record exceeds its table.");
                }
                occupied.Add(new(aux, 16));
                BinaryImage.Text(image, strings, BinaryImage.I32(image, aux + 8));
                int delta = BinaryImage.I32(image, aux + 12);
                if (index + 1 == auxCount)
                {
                    if (delta != 0)
                    {
                        throw new InvalidDataException("Unterminated version-need auxiliary chain.");
                    }
                }
                else
                {
                    if (delta < 16)
                    {
                        throw new InvalidDataException("Invalid version-need auxiliary next offset.");
                    }
                    aux = BinaryImage.End(aux, delta);
                }
            }
            count++;
            if (next == 0)
            {
                occupied.Sort(static (left, right) => left.Address.CompareTo(right.Address));
                for (int index = 1; index < occupied.Count; index++)
                {
                    if (occupied[index - 1].End > occupied[index].Address)
                    {
                        throw new InvalidDataException("Overlapping version-need records.");
                    }
                }
                return count;
            }
            offset = limit;
        }
    }
}
