using System.Security.Cryptography;
using System.Text;
using BinaryTools.ACEAndroid;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEAndroid.Tests;

public sealed class MetadataTests
{
    private static readonly int[] Fields =
    [
        8,
        12,
        16,
        20,
        24,
        28,
        32,
        36,
        40,
        44,
        48,
        52,
        88,
        92,
        96,
        100,
        104,
        108,
        136,
        140,
        144,
        148,
        152,
        156,
        160,
        164,
    ];

    [Theory]
    [InlineData(0x400, 0xa5c37b19U)]
    [InlineData(0x129123, 0xa5c37b19U)]
    [InlineData(0x129123, 0xab001234U)]
    public void RestoresMetadataAndDiscoversSeedFromLoader(int size, uint seed)
    {
        byte[] plain = Plain(size);
        byte[] encrypted = Encrypt(plain, seed);
        BinaryData loader = BinaryData.FromBytes(Loader(seed));
        BinaryData input = BinaryData.FromBytes(encrypted);
        uint found = AceMetadataRestorer.DiscoverSeed(loader, input, default);
        using MemoryStream output = new();
        AceMetadataRestorer.Restore(input, output, found, default);
        Assert.Equal(plain, output.ToArray());
    }

    [Fact]
    public void RejectsConflictingSeedsAndDamagedHeader()
    {
        byte[] input = Encrypt(Plain(0x400), 0xa5c37b19);
        byte[] loader = [.. Loader(0xa5c37b19), .. Loader(0xa5c31111)];
        Assert.Throws<InvalidDataException>(() =>
            AceMetadataRestorer.DiscoverSeed(BinaryData.FromBytes(loader), BinaryData.FromBytes(input), default)
        );
        input[8] = 0xff;
        input[9] = 0xff;
        using MemoryStream output = new();
        Assert.Throws<InvalidDataException>(() => AceMetadataRestorer.Restore(BinaryData.FromBytes(input), output, 0xa5c37b19, default));
        Assert.Equal(0, output.Length);
    }

    [Fact]
    public void FileEntryPreservesExistingOutputWhenCancelledOrInvalid()
    {
        string directory = Path.Combine(Path.GetTempPath(), "BinaryTools.ACEAndroid.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string input = Path.Combine(directory, "metadata.dat");
            string loader = Path.Combine(directory, "libtprt.so");
            string output = Path.Combine(directory, "restored.dat");
            AtomicFileWriter.WriteBytes(input, Encrypt(Plain(0x400), 0xa5c37b19));
            AtomicFileWriter.WriteBytes(loader, Loader(0xa5c37b19));
            AtomicFileWriter.WriteBytes(output, [4, 5, 6]);
            using CancellationTokenSource cancellation = new();
            Assert.Throws<OperationCanceledException>(() =>
                AceMetadataRestorer.Restore(input, loader, output, _ => cancellation.Cancel(), cancellation.Token)
            );
            using (BinarySourceReader existing = BinarySourceReader.Open(output))
            {
                Assert.Equal(new byte[] { 4, 5, 6 }, existing.Data.ReadBytes());
            }
            Assert.False(File.Exists(output + AtomicFileWriter.TemporarySuffix));
            AtomicFileWriter.WriteBytes(input, [0, 1]);
            InvalidDataException error = Assert.Throws<InvalidDataException>(() => AceMetadataRestorer.Restore(input, loader, output));
            Assert.Contains(input, error.Message);
            Assert.Contains(loader, error.Message);
            Assert.NotNull(error.InnerException);
            Assert.Throws<ArgumentException>(() => AceMetadataRestorer.Restore(input, loader, input));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static byte[] Plain(int size)
    {
        byte[] bytes = new byte[size];
        for (int i = 0; i < size; i++)
        {
            bytes[i] = (byte)((i * 37) + 11);
        }
        Endian.WriteUInt32(bytes, 0xfab11baf);
        Endian.WriteUInt32(bytes.AsSpan(4), 24);
        foreach (int offset in Fields)
        {
            Endian.WriteUInt32(bytes.AsSpan(offset), (uint)(0x108 + offset));
        }
        return bytes;
    }

    private static byte[] Encrypt(byte[] plain, uint seed)
    {
        byte[] bytes = (byte[])plain.Clone();
        byte xor = (byte)(seed >> 16);
        xor = xor == 0 ? (byte)0x87 : xor;
        Endian.WriteUInt32(bytes, 0x12724394);
        bytes[5] = 0x4b;
        bytes[6] = 0x9e;
        bytes[7] = 0xec;
        for (int i = 8; i < (bytes.Length < 0x100000 ? bytes.Length : 0x1000); i++)
        {
            bytes[i] ^= xor;
        }
        if (bytes.Length < 0x100000)
        {
            return bytes;
        }
        using Aes aes = Aes.Create();
        aes.Key = Encoding.ASCII.GetBytes($"{seed:x8}{seed:x8}");
        for (int i = 0x1000; i < 0x5000; i += 0x800)
        {
            Span<byte> block = bytes.AsSpan(i, 0x800);
            aes.EncryptCbc(block, RegionCipher.Iv, block, PaddingMode.None);
        }
        int fullTail = ((bytes.Length - 0x11000) / 0x10000) * 0x10000;
        for (int i = 0x11000; i < bytes.Length; i++)
        {
            int relative = i - 0x11000;
            if (relative >= fullTail || relative % 0x10000 < 0x4000)
            {
                bytes[i] ^= xor;
            }
        }
        return bytes;
    }

    internal static byte[] Loader(uint seed)
    {
        byte[] bytes = new byte[0x40];
        Endian.WriteUInt32(bytes, 0x52800009 | (0x4394 << 5));
        Endian.WriteUInt32(bytes.AsSpan(4), 0x72a00009 | (0x1272 << 5));
        Endian.WriteUInt32(bytes.AsSpan(8), 0x94000000);
        Endian.WriteUInt32(bytes.AsSpan(12), 0x52800002 | ((seed & 0xffff) << 5));
        Endian.WriteUInt32(bytes.AsSpan(16), 0x72a00002 | ((seed >> 16) << 5));
        Endian.WriteUInt32(bytes.AsSpan(20), 0x94000000);
        return bytes;
    }
}
