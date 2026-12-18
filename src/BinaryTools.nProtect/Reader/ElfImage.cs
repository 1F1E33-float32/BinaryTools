using BinaryTools.IO;

namespace BinaryTools.NProtect;

internal sealed class ElfImage
{
    internal List<ElfProgram> Programs { get; } = [];
    internal ulong Entry { get; }

    internal ElfImage(BinaryData source, CancellationToken token)
    {
        byte[] header = BinaryImage.Read(source, 0, 64);
        if (!header.AsSpan(0, 4).SequenceEqual("\u007fELF"u8))
        {
            throw new InvalidDataException("Missing ELF signature.");
        }
        if (header[4] != 2 || header[5] != 1 || BinaryImage.U16(header, 18) != 183)
        {
            throw new NotSupportedException("Recovery requires a little-endian AArch64 ELF image.");
        }
        if (header[6] != 1 || BinaryImage.U32(header, 20) != 1 || BinaryImage.U16(header, 52) != 64)
        {
            throw new InvalidDataException("Invalid ELF header version or length.");
        }
        Entry = BinaryImage.U64(header, 24);
        int start = BinaryImage.I64(header, 32);
        int stride = BinaryImage.U16(header, 54);
        int count = BinaryImage.U16(header, 56);
        if (stride < 56 || count == 0)
        {
            throw new InvalidDataException("Invalid ELF program header count or length.");
        }
        byte[] table = BinaryImage.Read(source, start, BinaryImage.Index((ulong)stride * (ulong)count));
        for (int index = 0; index < count; index++)
        {
            token.ThrowIfCancellationRequested();
            int at = index * stride;
            ElfProgram program = new(
                BinaryImage.U32(table, at),
                BinaryImage.U32(table, at + 4),
                BinaryImage.I64(table, at + 8),
                BinaryImage.I64(table, at + 16),
                BinaryImage.U64(table, at + 24),
                BinaryImage.I64(table, at + 32),
                BinaryImage.I64(table, at + 40),
                BinaryImage.I64(table, at + 48)
            );
            if (program.Kind == 1 && program.FileSize > program.MemorySize)
            {
                throw new InvalidDataException($"ELF segment {index} has a file size exceeding its memory size.");
            }
            if (program.Alignment != 0 && (program.Alignment & (program.Alignment - 1)) != 0)
            {
                throw new InvalidDataException($"ELF segment {index} has an invalid alignment.");
            }
            Programs.Add(program);
        }
        if (!Programs.Any(static program => program.Kind == 1))
        {
            throw new InvalidDataException("ELF image has no load segments.");
        }
    }

    internal byte[] Map(BinaryData source, int alignment, CancellationToken token)
    {
        int end = Programs.Where(static program => program.Kind == 1).Max(static program => BinaryImage.End(program.Address, program.MemorySize));
        byte[] image = new byte[BinaryImage.Align(end, alignment)];
        foreach (ElfProgram program in Programs.Where(static program => program.Kind == 1))
        {
            token.ThrowIfCancellationRequested();
            source.ReadExactly(program.Offset, BinaryImage.Slice(image, program.Address, program.FileSize));
        }
        return image;
    }
}
