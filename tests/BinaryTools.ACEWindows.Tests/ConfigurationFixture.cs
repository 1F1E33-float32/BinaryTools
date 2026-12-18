using System.IO.Compression;
using System.Security.Cryptography;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows.Tests;

internal static class ConfigurationFixture
{
    internal static void Integer(BinaryDataWriter writer, ulong field, ulong value)
    {
        byte[] plain = new byte[8];
        Endian.WriteUInt64(plain, value);
        byte[] encoded = (byte[])plain.Clone();
        for (int i = 1; i < 8; i++)
        {
            encoded[i] = unchecked((byte)(plain[i] + (encoded[i - 1] * 2)));
        }
        encoded[0] = unchecked((byte)(plain[0] + (encoded[7] * 2)));
        writer.WriteUInt64(field);
        writer.WriteUInt32(6);
        writer.WriteUInt64(Endian.ReadUInt64(encoded) ^ 0x75148367abcdef12);
        writer.WriteUInt64(0);
    }

    internal static byte[] Properties(byte[] container)
    {
        using MemoryStream body = new();
        using (BinaryDataWriter writer = new(body, leaveOpen: true))
        {
            writer.WriteUInt32(9);
            writer.WriteUInt64(1);
            writer.WriteUInt64(0x48a151668018010c);
            writer.WriteUInt32(9);
            writer.WriteUInt64(2);
            writer.WriteUInt64(0x5e777148b746d0ff);
            writer.WriteUInt32(12);
            Encoded(writer, []);
            Encoded(writer, container);
            writer.WriteUInt64(0x5e777148becee7e1);
            writer.WriteUInt32(12);
            Encoded(writer, []);
            Encoded(writer, new byte[32]);
        }
        using MemoryStream header = new();
        using BinaryDataWriter output = new(header, leaveOpen: true);
        output.WriteUInt32(0x2be438e4);
        output.WriteUInt32(0x10000001);
        output.Write(new byte[0x108]);
        output.WriteUInt32((uint)body.Length);
        output.Write(body.ToArray());
        return header.ToArray();
    }

    internal static void Encoded(BinaryDataWriter writer, byte[] bytes)
    {
        writer.WriteUInt64((ulong)bytes.Length);
        writer.WriteUInt64(0x67);
        foreach (byte value in bytes)
        {
            byte masked = (byte)(value ^ 0x67 ^ 0x95);
            writer.WriteByte((byte)((masked << 3) | (masked >> 5)));
        }
    }

    internal static byte[] Encrypt(byte[] properties)
    {
        using MemoryStream zipped = new();
        using (ZLibStream compressor = new(zipped, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            compressor.Write(properties);
        }
        byte[] bytes = zipped.ToArray();
        Array.Resize(ref bytes, (bytes.Length + 15) & ~15);
        using Aes aes = Aes.Create();
        aes.Key = Convert.FromHexString("91df361682474f3abfd8ee8ad6e3d596");
        aes.EncryptEcb(bytes, bytes, PaddingMode.None);
        for (int i = 0; i < bytes.Length / 16; i++)
        {
            bytes[(i * 16) + (i & 15)] = unchecked((byte)(bytes[(i * 16) + (i & 15)] + 0x16));
        }
        using MemoryStream result = new();
        using BinaryDataWriter writer = new(result, leaveOpen: true);
        writer.Write(MD5.HashData(bytes));
        writer.WriteUInt32((uint)bytes.Length);
        writer.Write(bytes);
        return result.ToArray();
    }
}
