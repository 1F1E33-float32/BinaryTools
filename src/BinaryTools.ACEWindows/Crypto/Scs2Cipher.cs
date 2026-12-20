using System.Security.Cryptography;
using BinaryTools.IO;
using SharpCompress.Compressors.Deflate;

namespace BinaryTools.ACEWindows;

internal static class Scs2Cipher
{
    private const int HeaderSize = 0x80;
    private const int MaximumTreeSize = 1 << 26;

    internal static BinaryData Decrypt(BinaryData container, Scs2KeyWrapper wrapper, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (container.Length <= HeaderSize + 16)
        {
            throw new InvalidDataException("ACE SCS2 container is truncated.");
        }
        byte[] header = container.Slice(0, HeaderSize).ReadBytes();
        BinaryData data = BinaryData.FromBytes(header);
        if (data.ReadUInt32(0) != 0x32534353 || data.ReadUInt16(4) != 2 || data.ReadUInt16(6) != HeaderSize)
        {
            throw new NotSupportedException("ACE SCS2 signature, version or header size is unsupported.");
        }
        uint flags = data.ReadUInt32(8);
        if ((flags & ~1U) != 0 || data.ReadUInt32(12) != 0 || data.ReadUInt32(20) != 1 || data.ReadUInt64(0x2c) != 0)
        {
            throw new NotSupportedException("ACE SCS2 flags, algorithm or reserved fields are unsupported.");
        }
        uint size = data.ReadUInt32(16);
        if (size is 0 or > MaximumTreeSize || data.ReadUInt64(24) != (ulong)container.Length || container.Length - HeaderSize - 16 > Array.MaxLength)
        {
            throw new InvalidDataException("ACE SCS2 tree or container length is invalid.");
        }
        byte[] key = wrapper.Unwrap(header.AsSpan(0x34, 32));
        byte[] ciphertext = container.Slice(HeaderSize, container.Length - HeaderSize - 16).ReadBytes();
        byte[] tag = container.Slice(container.Length - 16, 16).ReadBytes();
        byte[] plain = new byte[ciphertext.Length];
        try
        {
            using ChaCha20Poly1305 cipher = new(key);
            cipher.Decrypt(header.AsSpan(0x54, 12), ciphertext, tag, plain, header);
        }
        catch (AuthenticationTagMismatchException ex)
        {
            throw new InvalidDataException("ACE SCS2 authentication tag mismatch.", ex);
        }
        token.ThrowIfCancellationRequested();
        if ((flags & 1) == 0)
        {
            if (plain.Length != size)
            {
                throw new InvalidDataException("ACE SCS2 property tree length disagrees with its header.");
            }
            return BinaryData.FromBytes(plain);
        }
        using MemoryStream source = new(plain, writable: false);
        using ZlibStream decoder = new(source, SharpCompress.Compressors.CompressionMode.Decompress);
        byte[] output = new byte[size];
        try
        {
            for (int offset = 0; offset < output.Length; offset += 0x10000)
            {
                token.ThrowIfCancellationRequested();
                decoder.ReadExactly(output.AsSpan(offset, Math.Min(0x10000, output.Length - offset)));
            }
            if (decoder.ReadByte() != -1 || decoder.TotalIn != plain.Length || decoder.TotalOut != size)
            {
                throw new InvalidDataException("ACE SCS2 zlib extent disagrees with its declared tree length.");
            }
        }
        catch (Exception ex) when (ex is IOException or ZlibException)
        {
            throw new InvalidDataException("ACE SCS2 zlib stream is invalid.", ex);
        }
        return BinaryData.FromBytes(output);
    }
}
