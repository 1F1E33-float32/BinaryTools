using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class MetadataLiteralCipher
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal static void Restore(Span<byte> metadata, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        uint tableOffset = Endian.ReadUInt32(metadata[8..]);
        uint tableSize = Endian.ReadUInt32(metadata[12..]);
        uint dataOffset = Endian.ReadUInt32(metadata[16..]);
        uint dataSize = Endian.ReadUInt32(metadata[20..]);
        if (tableSize == 0)
        {
            return;
        }
        if (
            tableSize % 8 != 0
            || tableOffset < 0x20
            || tableOffset + (ulong)tableSize > (ulong)metadata.Length
            || dataOffset < 0x20
            || dataOffset + (ulong)dataSize > (ulong)metadata.Length
        )
        {
            throw new InvalidDataException("ACE metadata string literal table or data range is invalid.");
        }
        List<Literal> literals = [];
        long rawUnity = 0;
        long xorUnity = 0;
        double rawScore = 0;
        double xorScore = 0;
        long weight = 0;
        for (int at = (int)tableOffset; at < tableOffset + tableSize; at += 8)
        {
            token.ThrowIfCancellationRequested();
            uint length = Endian.ReadUInt32(metadata[at..]);
            uint index = Endian.ReadUInt32(metadata[(at + 4)..]);
            if (index + (ulong)length > dataSize)
            {
                throw new InvalidDataException($"ACE metadata string literal at 0x{at:X} exceeds its data table.");
            }
            if (length == 0)
            {
                continue;
            }
            Literal literal = new(checked((int)(dataOffset + index)), (int)length, unchecked((byte)(length ^ 0x2e)));
            literals.Add(literal);
            if (length < 5 || literal.Key == 0)
            {
                continue;
            }
            ReadOnlySpan<byte> raw = metadata.Slice(literal.Offset, literal.Length);
            byte[] decoded = raw.ToArray();
            Xor(decoded, literal.Key, token);
            rawUnity += raw.StartsWith("Unity"u8) ? 1 : 0;
            xorUnity += decoded.AsSpan().StartsWith("Unity"u8) ? 1 : 0;
            int contribution = Math.Min(literal.Length, 256);
            rawScore += TextScore(raw) * contribution;
            xorScore += TextScore(decoded) * contribution;
            weight += contribution;
        }
        // Compare both representations. Missing a Unity literal alone never proves encryption.
        bool encrypted = xorUnity > 0 && rawUnity == 0;
        if (rawUnity > 0 && xorUnity > 0)
        {
            throw new InvalidDataException("ACE metadata string literals contain conflicting plaintext and XOR signatures.");
        }
        if (!encrypted && rawUnity == 0 && weight > 0)
        {
            encrypted = xorScore / weight >= 0.95 && (xorScore - rawScore) / weight >= 0.15;
        }
        if (!encrypted)
        {
            return;
        }
        List<Literal> ordered = [.. literals.Distinct().OrderBy(static literal => literal.Offset)];
        int end = 0;
        foreach (Literal literal in ordered)
        {
            if (literal.Offset < end)
            {
                throw new InvalidDataException("ACE encrypted string literal ranges overlap with incompatible descriptors.");
            }
            end = literal.Offset + literal.Length;
        }
        foreach (Literal literal in ordered)
        {
            Xor(metadata.Slice(literal.Offset, literal.Length), literal.Key, token);
        }
    }

    internal static double TextScore(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return 1;
        }
        try
        {
            string text = Utf8.GetString(bytes);
            int readable = 0;
            foreach (char value in text)
            {
                if (!char.IsControl(value) || value is '\0' or '\t' or '\r' or '\n')
                {
                    readable++;
                }
            }
            return (double)readable / text.Length;
        }
        catch (DecoderFallbackException)
        {
            return 0;
        }
    }

    private static void Xor(Span<byte> bytes, byte key, CancellationToken token)
    {
        for (int i = 0; i < bytes.Length; i++)
        {
            if ((i & 0xffff) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            bytes[i] ^= key;
        }
    }

    private sealed record Literal(int Offset, int Length, byte Key);
}
