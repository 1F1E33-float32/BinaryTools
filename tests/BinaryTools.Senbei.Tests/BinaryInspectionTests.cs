using System.IO.Compression;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.Senbei.Tests;

public sealed class BinaryInspectionTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void InspectsProtectedManagedPeAndJoinsMatchingCompanion(bool isPlus)
    {
        byte[] data = new byte[0x1030];
        const int optional = 0x98;
        Endian.WriteUInt16(data, 0x5A4D);
        Endian.WriteUInt32(data.AsSpan(0x3C), 0x80);
        Endian.WriteUInt32(data.AsSpan(0x80), 0x4550);
        Endian.WriteUInt16(data.AsSpan(0x84), isPlus ? (ushort)0x8664 : (ushort)0x014C);
        Endian.WriteUInt16(data.AsSpan(0x94), isPlus ? (ushort)240 : (ushort)224);
        Endian.WriteUInt16(data.AsSpan(0x96), 0x2000);
        Endian.WriteUInt16(data.AsSpan(optional), isPlus ? (ushort)0x20B : (ushort)0x10B);
        int directories = optional + (isPlus ? 112 : 96);
        Endian.WriteUInt32(data.AsSpan(directories - 4), 16);
        Endian.WriteUInt32(data.AsSpan(directories + 14 * 8), 0x1000);
        Endian.WriteUInt32(data.AsSpan(0x1000), 123);
        Endian.WriteUInt32(data.AsSpan(0x1004), 123 ^ 0x4E4E4F4B);
        BinaryData stub = BinaryData.FromBytes(data);

        PeInspection inspection = PeInspector.Inspect(stub);
        Assert.Equal(isPlus, inspection.IsPe32Plus);
        Assert.True(inspection.HasProtectionHeader);
        Assert.True(inspection.IsDll);
        Assert.True(inspection.IsManaged);

        byte[] companion = data[0x1000..];
        companion[33] = 0x42;
        using MemoryStream output = new();
        PeInspector.JoinCompanion(stub, BinaryData.FromBytes(companion), output);
        Assert.Equal(data[..0x1000].Concat(companion), output.ToArray());

        output.SetLength(0);
        companion[31] ^= 0x80;
        Assert.Throws<InvalidDataException>(() => PeInspector.JoinCompanion(stub, BinaryData.FromBytes(companion), output));
        Assert.Empty(output.ToArray());
    }

    [Fact]
    public void ElfLoadSegmentValidatesTheCompleteFileRange()
    {
        byte[] data = new byte[128];
        Endian.WriteUInt32(data, 0x464C457F);
        data[4] = 2;
        data[5] = 1;
        data[6] = 1;
        Endian.WriteUInt16(data.AsSpan(16), 3);
        Endian.WriteUInt16(data.AsSpan(18), 183);
        Endian.WriteUInt32(data.AsSpan(20), 1);
        Endian.WriteUInt64(data.AsSpan(32), 64);
        Endian.WriteUInt16(data.AsSpan(52), 64);
        Endian.WriteUInt16(data.AsSpan(54), 56);
        Endian.WriteUInt16(data.AsSpan(56), 1);
        Endian.WriteUInt32(data.AsSpan(64), 1);
        Endian.WriteUInt32(data.AsSpan(68), 5);
        Endian.WriteUInt64(data.AsSpan(72), 120);
        Endian.WriteUInt64(data.AsSpan(80), 0x1000);
        Endian.WriteUInt64(data.AsSpan(96), 8);
        Endian.WriteUInt64(data.AsSpan(104), 16);
        BinaryData source = BinaryData.FromBytes(data);

        ElfInspection image = ElfInspector.Inspect(source);
        Assert.Equal(new ElfLoadSegment(0x1000, 120, 8, 16, 5), Assert.Single(image.LoadSegments));
        Endian.WriteUInt64(data.AsSpan(96), 9);
        Assert.Throws<InvalidDataException>(() => ElfInspector.Inspect(source));
    }

    [Theory]
    [InlineData(".apk", CompressionLevel.NoCompression)]
    [InlineData(".apks", CompressionLevel.NoCompression)]
    [InlineData(".xapk", CompressionLevel.Optimal)]
    public void PackageInspectionAndCopySelectOnlyAndroidCandidates(string extension, CompressionLevel compression)
    {
        byte[] library = [1, 2, 3, 4];
        using MemoryStream apk = new();
        using (ZipArchive zip = new(apk, ZipArchiveMode.Create, leaveOpen: true))
        {
            WriteEntry(zip, "AndroidManifest.xml", "<manifest package=\"example.test\" />"u8, compression);
            WriteEntry(zip, "lib/arm64-v8a/libtest.so", library, compression);
            WriteEntry(zip, "assets/bulk.dat", new byte[10_000], compression);
        }
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.Senbei.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            string file = Path.Combine(root, "example" + extension);
            if (extension == ".apk")
            {
                AtomicFileWriter.WriteBytes(file, apk.ToArray());
            }
            else
            {
                using Stream target = StorageFile.Create(file);
                using ZipArchive zip = new(target, ZipArchiveMode.Create);
                WriteEntry(zip, "splits/base.apk", apk.ToArray(), compression);
            }
            AndroidPackageEntry candidate = Assert.Single(AndroidPackageReader.Inspect(file));
            Assert.Equal(extension == ".apk" ? null : "splits/base.apk", candidate.Apk);
            Assert.Equal("lib/arm64-v8a/libtest.so", candidate.Name);
            using MemoryStream output = new();
            AndroidPackageReader.CopyEntry(file, candidate, output);
            Assert.Equal(library, output.ToArray());
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static void WriteEntry(ZipArchive archive, string name, ReadOnlySpan<byte> data, CompressionLevel compression)
    {
        using Stream stream = archive.CreateEntry(name, compression).Open();
        stream.Write(data);
    }
}
