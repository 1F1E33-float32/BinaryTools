using System.Security.Cryptography;
using System.Text;
using BinaryTools.ACEAndroid;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEAndroid.Tests;

public sealed class RegionTests
{
    [Theory]
    [InlineData(0, 0x200)]
    [InlineData(0, 0x112345)]
    [InlineData(1, 0x112345)]
    [InlineData(2, 0x112345)]
    public void RestoresRegionModesWithUnalignedVirtualAddress(uint mode, int size)
    {
        byte[] plain = new byte[size];
        for (int i = 0; i < size; i++)
        {
            plain[i] = (byte)((i * 37) + (i / 0x4000));
        }
        byte[] encrypted = (byte[])plain.Clone();
        const uint seed = 0xab001234;
        const byte xor = 0x87;
        int skip = size < 0x100000 ? 0 : 0x2000 - 0x230;
        int start = size < 0x100000 || mode == 0 ? skip : skip + (mode == 1 ? 0x10000 : 0x4000);
        int complete = ((size - start) / 0x10000) * 0x10000;
        for (int i = start; i < size; i++)
        {
            if (mode != 1 || size < 0x100000 || (i - start) % 0x10000 < 0x4000 || i - start >= complete)
            {
                encrypted[i] ^= xor;
            }
        }
        if (size >= 0x100000 && mode != 0)
        {
            using Aes aes = Aes.Create();
            aes.Key = Encoding.ASCII.GetBytes($"{seed:x8}{seed:x8}");
            for (int i = skip; i < skip + 0x4000; i += 0x800)
            {
                Span<byte> block = encrypted.AsSpan(i, 0x800);
                aes.EncryptCbc(block, RegionCipher.Iv, block, PaddingMode.None);
            }
        }
        using MemoryStream output = new();
        output.Write(encrypted);
        RegionCipher.Transform(BinaryData.FromBytes(encrypted), output, 0, size, 0x1230, seed, mode, null, default);
        Assert.Equal(plain, output.ToArray());
    }

    [Fact]
    public void SparsePermutationMovesEachFullGroupAndRetainsIncompleteGroup()
    {
        byte[] bytes = new byte[(18 * 0x10000) + 123];
        for (int i = 0; i < 18; i++)
        {
            bytes.AsSpan(i * 0x10000, 0x4000).Fill((byte)i);
        }
        using MemoryStream output = new();
        output.Write(bytes);
        RegionCipher.Sparse(BinaryData.FromBytes(bytes), output, 0, bytes.Length, 0, 0x76543210, default);
        byte[] result = output.ToArray();
        for (int i = 0; i < 18; i++)
        {
            int expected = i < 16 ? ((i / 8) * 8) + 7 - (i % 8) : i;
            Assert.Equal((byte)expected, result[i * 0x10000]);
        }
        Assert.Throws<InvalidDataException>(() => RegionCipher.Sparse(BinaryData.FromBytes(bytes), output, 0, bytes.Length, 0, 0xffffffff, default));
    }

    [Fact]
    public void KeyRegistryValidatesMagicChecksumsAndConflicts()
    {
        RegistryToken token = ProtectionReader.DecodeToken("Xlp2V35+fn9+fn5/zdBKhM3QSoU=", 16);
        Assert.Equal(0xb3ae34faU, token.Seed);
        byte[] bytes = Convert.FromBase64String(token.Encoded);
        bytes[^1] ^= 1;
        Assert.Throws<InvalidDataException>(() => ProtectionReader.DecodeToken(Convert.ToBase64String(bytes), 0));
        Assert.Throws<InvalidDataException>(() => ProtectionReader.DecodeToken("not base64", 0));
    }
}
