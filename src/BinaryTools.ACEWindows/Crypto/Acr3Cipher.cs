using System.IO.Hashing;
using System.Security.Cryptography;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class Acr3Cipher
{
    internal static (byte[] Build, byte[] Master) ReadKey(BinaryData record, Scs2KeyWrapper wrapper)
    {
        if (record.Length != 60 || record.ReadUInt32(0) != 0x33564b50 || record.ReadUInt32(4) != 2)
        {
            throw new InvalidDataException("ACE PKV3 key record signature, version or length is invalid.");
        }
        if (Crc32.HashToUInt32(record.Slice(0, 56).ReadBytes()) != record.ReadUInt32(56))
        {
            throw new InvalidDataException("ACE PKV3 key record checksum mismatch.");
        }
        return (record.Slice(8, 16).ReadBytes(), wrapper.Unwrap(record.Slice(24, 32).ReadBytes()));
    }

    internal static byte[] RegionKey(byte[] build, byte[] master, byte kind, uint id)
    {
        byte[] info = new byte[17];
        "ACEv3/region"u8.CopyTo(info);
        info[12] = kind;
        Endian.WriteUInt32(info.AsSpan(13), id);
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, master, 32, build, info);
    }

    internal static byte[] Decrypt(uint algorithm, byte[] key, uint seed, uint index, ReadOnlySpan<byte> aad, byte[] data)
    {
        if (data.Length < 16)
        {
            throw new InvalidDataException("ACE ACR3 authenticated block is truncated.");
        }
        Span<byte> nonce = stackalloc byte[12];
        nonce.Clear();
        Endian.WriteUInt32(nonce, seed);
        Endian.WriteUInt32(nonce[8..], index);
        byte[] plain = new byte[data.Length - 16];
        try
        {
            if (algorithm == 1)
            {
                using ChaCha20Poly1305 cipher = new(key);
                cipher.Decrypt(nonce, data.AsSpan(0, plain.Length), data.AsSpan(plain.Length), plain, aad);
            }
            else if (algorithm == 2)
            {
                using AesGcm cipher = new(key, 16);
                cipher.Decrypt(nonce, data.AsSpan(0, plain.Length), data.AsSpan(plain.Length), plain, aad);
            }
            else
            {
                throw new InvalidDataException("ACE ACR3 cipher is unsupported.");
            }
        }
        catch (AuthenticationTagMismatchException ex)
        {
            throw new InvalidDataException("ACE ACR3 authentication tag mismatch.", ex);
        }
        return plain;
    }
}
