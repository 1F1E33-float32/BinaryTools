using BinaryTools.IO;

namespace BinaryTools.NProtect;

internal static class MetadataCipher
{
    // AEI wraps the per-file AES key with the loader's protocol key.
    private static ReadOnlySpan<byte> Key => [0xB5, 0xC8, 0xC2, 0xCB, 0x9A, 0xA6, 0xF6, 0xE6, 0x8D, 0xCC, 0xD1, 0x79, 0xE1, 0x7B, 0x91, 0xA8];

    internal static byte[] Decrypt(BinaryData input, CancellationToken token)
    {
        byte[] header = BinaryImage.Read(input, 0, 31);
        if (!header.AsSpan(0, 3).SequenceEqual("AEI"u8))
        {
            throw new InvalidDataException("Missing AEI metadata signature.");
        }
        int plainSize = BinaryImage.I32(header, 3);
        int aesSize = BinaryImage.I32(header, 7);
        int lz4Size = BinaryImage.I32(header, 11);
        if (plainSize < 4 || aesSize == 0 || aesSize % 16 != 0 || lz4Size > aesSize)
        {
            throw new InvalidDataException("Invalid AEI payload lengths.");
        }
        byte[] fileKey = BlockCipher.Aes(header.AsSpan(15), Key, token);
        byte[] payload;
        try
        {
            payload = BlockCipher.Aes(BinaryImage.Read(input, 31, aesSize), fileKey, token);
        }
        finally
        {
            Array.Clear(fileKey);
        }
        try
        {
            byte[] output =
                lz4Size == 0 ? BinaryImage.Slice(payload, 0, plainSize).ToArray() : BlockCipher.Lz4(payload.AsSpan(0, lz4Size), plainSize, token);
            if (BinaryImage.U32(output, 0) != 0xFAB11BAF)
            {
                throw new InvalidDataException("Decrypted AEI payload has an invalid IL2CPP metadata signature.");
            }
            return output;
        }
        finally
        {
            Array.Clear(payload);
        }
    }
}
