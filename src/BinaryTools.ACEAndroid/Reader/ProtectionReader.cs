using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEAndroid;

internal static class ProtectionReader
{
    internal static IEnumerable<long> Find(BinaryData data, ReadOnlyMemory<byte> pattern, CancellationToken token)
    {
        byte[] buffer = new byte[0x10000 + pattern.Length - 1];
        for (long start = 0; start < data.Length; start += 0x10000)
        {
            token.ThrowIfCancellationRequested();
            int size = (int)Math.Min(buffer.Length, data.Length - start);
            data.ReadExactly(start, buffer.AsSpan(0, size));
            int cursor = 0;
            while (cursor < Math.Min(0x10000, size))
            {
                int found = buffer.AsSpan(cursor, size - cursor).IndexOf(pattern.Span);
                if (found < 0 || cursor + found >= 0x10000)
                {
                    break;
                }
                cursor += found;
                yield return start + cursor;
                cursor++;
            }
        }
    }

    internal static string Text(BinaryData data, long offset, int capacity)
    {
        byte[] bytes = data.Slice(offset, capacity).ReadBytes();
        int end = Array.IndexOf(bytes, (byte)0);
        end = end < 0 ? bytes.Length : end;
        if (end == 0 || bytes.AsSpan(0, end).ContainsAnyExceptInRange((byte)32, (byte)126))
        {
            throw new InvalidDataException($"ACE descriptor string at 0x{offset:X} is not printable ASCII.");
        }
        return Encoding.ASCII.GetString(bytes, 0, end);
    }

    internal static RegistryToken DecodeToken(string encoded, long offset)
    {
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(encoded);
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException($"ACE token at 0x{offset:X} is not valid Base64.", ex);
        }
        if (decoded.Length < 20)
        {
            throw new InvalidDataException($"ACE token at 0x{offset:X} is shorter than its header.");
        }
        RegionCipher.Xor(decoded, (byte)(decoded[0] ^ 0x20));
        BinaryData data = BinaryData.FromBytes(decoded);
        uint count = data.ReadUInt32(4, ByteOrder.BigEndian);
        if (data.ReadUInt32(0) != 0x29082420 || count is 0 or > 64 || 8 + (count * 12) != decoded.Length)
        {
            throw new InvalidDataException($"ACE token at 0x{offset:X} has an invalid key registry.");
        }
        uint? seed = null;
        for (int i = 0; i < count; i++)
        {
            long entry = 8 + (i * 12);
            uint id = data.ReadUInt32(entry, ByteOrder.BigEndian);
            uint value = data.ReadUInt32(entry + 4, ByteOrder.BigEndian);
            if (data.ReadUInt32(entry + 8, ByteOrder.BigEndian) != (id ^ value))
            {
                throw new InvalidDataException($"ACE token at 0x{offset:X}, entry {i}, has an invalid checksum.");
            }
            if (id == 1)
            {
                if (seed is not null)
                {
                    throw new InvalidDataException($"ACE token at 0x{offset:X} has duplicate seed entries.");
                }
                seed = value;
            }
        }
        return new(offset, encoded, seed ?? throw new InvalidDataException($"ACE token at 0x{offset:X} has no seed."));
    }

    internal static RegistryToken? FindToken(BinaryData data, IReadOnlyList<(long Offset, long Size)> ranges, CancellationToken token)
    {
        RegistryToken? result = null;
        foreach ((long offset, long size) in ranges)
        {
            using Stream stream = data.Slice(offset, size).OpenRead(0x10000);
            StringBuilder encoded = new();
            long start = 0;
            bool overflow = false;
            for (long at = 0; at <= size; at++)
            {
                if ((at & 0xffff) == 0)
                {
                    token.ThrowIfCancellationRequested();
                }
                int value = at == size ? -1 : stream.ReadByte();
                bool valid = value is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/' or '=';
                if (valid)
                {
                    if (encoded.Length == 0)
                    {
                        start = at;
                    }
                    if (encoded.Length < 1040)
                    {
                        encoded.Append((char)value);
                    }
                    else
                    {
                        overflow = true;
                    }
                    continue;
                }
                RegistryToken? candidate = null;
                if (!overflow && encoded.Length >= 16 && encoded.Length % 4 == 0)
                {
                    try
                    {
                        candidate = DecodeToken(encoded.ToString(), offset + start);
                    }
                    catch (InvalidDataException)
                    {
                        // Arbitrary executable bytes can resemble a Base64 token.
                    }
                }
                encoded.Clear();
                overflow = false;
                if (candidate is null)
                {
                    continue;
                }
                if (result is not null && result.Encoded != candidate.Encoded)
                {
                    throw new InvalidDataException("ACE module contains conflicting key registry tokens.");
                }
                result ??= candidate;
            }
        }
        return result;
    }

    internal static uint FindPermutation(BinaryData loader, CancellationToken token)
    {
        (long Distance, uint Value)? best = null;
        foreach (long iv in Find(loader, RegionCipher.Iv.ToArray(), token))
        {
            for (long at = iv + 0x1000; at <= iv + 0x10000 && at + 4 <= loader.Length; at += 4)
            {
                uint value = loader.ReadUInt32(at);
                if (RegionCipher.IsPermutation(value) && (best is null || at - iv < best.Value.Distance))
                {
                    best = (at - iv, value);
                }
            }
        }
        return best?.Value ?? throw new InvalidDataException("ACE loader has no sparse permutation near its AES IV.");
    }
}
