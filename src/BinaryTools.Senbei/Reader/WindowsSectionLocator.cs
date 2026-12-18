using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class WindowsSectionLocator
{
    internal static (long Bytecode, long Table) Find(
        WindowsWorkingImage image,
        WindowsExecutableStages.Stages stages,
        uint rebase,
        CancellationToken token
    )
    {
        long start = stages.Layout.FifthStageRva;
        long end = start + stages.FifthSize;
        _ = image.Slice(start, stages.FifthSize);
        List<(long Code, uint Pointer)> candidates = [];
        Span<byte> decoded = stackalloc byte[95];
        for (long position = start + 0x58; position <= end - 96; position++)
        {
            token.ThrowIfCancellationRequested();
            int size = image.Read8(position + 95);
            if (size is < 10 or > 95)
            {
                continue;
            }
            uint pointer = image.Read32(position - 0x58);
            if (pointer <= 0x1000 || pointer >= image.Bytes.Length)
            {
                continue;
            }
            image.Slice(position, size).CopyTo(decoded);
            WindowsPayloadCipher.DecodeBytecode(decoded[..size]);
            if (WindowsBytecode.TryCompile(decoded[..size], [], out _))
            {
                candidates.Add((position, pointer));
            }
        }

        uint basis = image.Payload.DestinationRva;
        Span<byte> lookup = stackalloc byte[256];
        foreach (
            (long code, uint _) in candidates
                .OrderBy(item => item.Pointer >= basis ? item.Pointer - basis : uint.MaxValue)
                .ThenBy(item => item.Pointer >= basis ? item.Code : -item.Code)
        )
        {
            token.ThrowIfCancellationRequested();
            int size = image.Read8(code + 95);
            image.Slice(code, size).CopyTo(decoded);
            WindowsPayloadCipher.DecodeBytecode(decoded[..size]);
            _ = WindowsBytecode.TryCompile(decoded[..size], lookup, out _);
            long from = Math.Max(start, code - 0x400);
            for (long slot = from; slot < code; slot += 4)
            {
                token.ThrowIfCancellationRequested();
                uint table = image.Read32(slot);
                if (slot == code - 0x58 || table <= 0x1000 || table + 16L >= image.Bytes.Length)
                {
                    continue;
                }
                uint stored = Pe64TextTransform.DecodeWord(image, table + 4L, token);
                uint target = Pe64TextTransform.DecodeWord(image, table + 8L, token);
                uint length = Pe64TextTransform.DecodeWord(image, table + 12L, token);
                uint source = unchecked(Pe64TextTransform.DecodeWord(image, table, token) + rebase);
                if (
                    stored == 0
                    || stored >= 0x200000
                    || target < 0x1000
                    || length < stored
                    || length >= 0x200000
                    || source + (long)stored > image.Input.Length
                    || target + (long)length > image.Bytes.Length
                )
                {
                    continue;
                }
                if (Validate(image, table, rebase, stages.SectionAes, stages.SectionHuffman, lookup, token))
                {
                    return (code, table);
                }
            }
        }
        throw new InvalidDataException("PE executable section table or file decryptor could not be validated.");
    }

    internal static bool Validate(
        WindowsWorkingImage image,
        uint table,
        uint rebase,
        uint schedule,
        uint huffman,
        ReadOnlySpan<byte> lookup,
        CancellationToken token
    )
    {
        long row = table;
        for (int index = 0; index < 4096; index++, row += 16)
        {
            token.ThrowIfCancellationRequested();
            if (row + 16 > image.Bytes.Length)
            {
                return false;
            }
            uint length = Pe64TextTransform.DecodeWord(image, row + 4, token);
            if (length == 0)
            {
                return true;
            }
            uint decoded = Pe64TextTransform.DecodeWord(image, row + 12, token);
            if (decoded == length)
            {
                continue;
            }
            uint offset = unchecked(Pe64TextTransform.DecodeWord(image, row, token) + rebase);
            uint target = Pe64TextTransform.DecodeWord(image, row + 8, token);
            uint extent = Math.Max(length, decoded);
            if (target < 0x1000 || target + (long)extent > image.Bytes.Length || offset + (long)length > image.Input.Length)
            {
                return false;
            }
            Span<byte> destination = image.Slice(target, extent);
            byte[] previous = destination.ToArray();
            try
            {
                Span<byte> input = destination[..(int)length];
                image.Input.ReadExactly(offset, input);
                WindowsAes.Decode(input, image.Tail(schedule), token);
                WindowsBytecode.Apply(input, lookup, token);
                WindowsHuffman.Decode(input, image.Tail(huffman), image.Bytes, (int)target, (int)decoded, token);
                return true;
            }
            catch (InvalidDataException)
            {
                return false;
            }
            finally
            {
                previous.CopyTo(destination);
            }
        }
        return false;
    }
}
