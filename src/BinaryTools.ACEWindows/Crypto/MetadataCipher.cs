using BinaryTools.IO;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace BinaryTools.ACEWindows;

internal static class MetadataCipher
{
    internal static byte[] Decrypt(BinaryData resource, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (resource.Length >= 0x20 && resource.ReadUInt32(0) == 0xfab11baf)
        {
            byte[] plaintext = resource.ReadBytes();
            DecryptStrings(plaintext, token);
            MetadataLiteralCipher.Restore(plaintext, token);
            return plaintext;
        }
        if (resource.Length < 8 || resource.Length % 4 != 0 || resource.Length > Array.MaxLength)
        {
            throw new InvalidDataException("ACE embedded metadata XXTEA extent is invalid.");
        }
        byte[] bytes = resource.ReadBytes();
        uint[] words = new uint[bytes.Length / 4];
        for (int i = 0; i < words.Length; i++)
        {
            words[i] = Endian.ReadUInt32(bytes.AsSpan(i * 4));
        }
        // The native key is a zero-padded 16-byte C string, "E8FF".
        ReadOnlySpan<uint> key = [0x46463845, 0, 0, 0];
        unchecked
        {
            uint sum = (uint)(6 + (52 / words.Length)) * 0x9e3779b9;
            uint y = words[0];
            while (sum != 0)
            {
                int e = (int)((sum >> 2) & 3);
                for (int p = words.Length - 1; p > 0; p--)
                {
                    if ((p & 0xffff) == 0)
                    {
                        token.ThrowIfCancellationRequested();
                    }
                    uint z = words[p - 1];
                    y = words[p] -= (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((sum ^ y) + (key[(p & 3) ^ e] ^ z));
                }
                uint last = words[^1];
                y = words[0] -= (((last >> 5) ^ (y << 2)) + ((y >> 3) ^ (last << 4))) ^ ((sum ^ y) + (key[e] ^ last));
                sum -= 0x9e3779b9;
            }
        }
        uint length = words[^1];
        if (length < bytes.Length - 7L || length > bytes.Length - 4L)
        {
            throw new InvalidDataException("ACE embedded metadata XXTEA decoded length is invalid.");
        }
        for (int i = 0; i < words.Length; i++)
        {
            Endian.WriteUInt32(bytes.AsSpan(i * 4), words[i]);
        }
        Array.Resize(ref bytes, (int)length);
        DecryptStrings(bytes, token);
        MetadataLiteralCipher.Restore(bytes, token);
        return bytes;
    }

    internal static void DecryptStrings(Span<byte> metadata, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (metadata.Length < 0x20 || Endian.ReadUInt32(metadata) != 0xfab11baf || Endian.ReadUInt32(metadata[4..]) == 0)
        {
            throw new InvalidDataException("ACE embedded IL2CPP metadata header is invalid.");
        }
        uint offset = Endian.ReadUInt32(metadata[0x18..]);
        uint length = Endian.ReadUInt32(metadata[0x1c..]);
        if ((length != 0 && offset < 0x20) || offset + (ulong)length > (ulong)metadata.Length)
        {
            throw new InvalidDataException("ACE metadata name-string table exceeds the decoded file.");
        }
        Span<byte> strings = metadata.Slice((int)offset, (int)length);
        if (length == 0 || strings.IndexOf("<Module>"u8) >= 0 || MetadataLiteralCipher.TextScore(strings) >= 0.98)
        {
            return;
        }
        // Native relocation changes +0x18 only after saving the original key.
        // Offline restoration keeps the table contiguous at its original offset.
        BlowfishEngine cipher = new();
        cipher.Init(false, new KeyParameter(metadata.Slice(0x18, 8).ToArray()));
        byte[] restored = strings.ToArray();
        byte[] block = new byte[8];
        for (int at = 0; at <= strings.Length - 8; at += 8)
        {
            if ((at & 0xffff) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            // The native routine reads/writes each DWORD in little-endian order.
            Endian.WriteUInt32(block, Endian.ReadUInt32(strings[at..]), ByteOrder.BigEndian);
            Endian.WriteUInt32(block.AsSpan(4), Endian.ReadUInt32(strings[(at + 4)..]), ByteOrder.BigEndian);
            cipher.ProcessBlock(block, 0, block, 0);
            Endian.WriteUInt32(restored.AsSpan(at), Endian.ReadUInt32(block, ByteOrder.BigEndian));
            Endian.WriteUInt32(restored.AsSpan(at + 4), Endian.ReadUInt32(block.AsSpan(4), ByteOrder.BigEndian));
        }
        if (restored.AsSpan().IndexOf("<Module>"u8) < 0 && MetadataLiteralCipher.TextScore(restored) < 0.98)
        {
            throw new InvalidDataException("ACE metadata name strings are neither plaintext nor supported Blowfish ciphertext.");
        }
        restored.CopyTo(strings);
        // The native floor(length / 8) loop leaves the final partial block intact.
    }
}
