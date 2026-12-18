using BinaryTools.IO;
using Xunit;

namespace BinaryTools.Senbei.Tests;

public sealed class MetadataRestorerTests
{
    private const uint Magic = 0xFAB11BAF;
    private const uint Token = 0x06000000;

    [Fact]
    public void RestoreStructuralTokensUsesImageLocalRowsAndPreservesOtherBytes()
    {
        uint[] rows = [101, 100, 89, 88, 99, 101, 102];
        (byte[] data, int start, int stride) = CreateMetadata(31, rows);
        int imageOffset = (int)Endian.ReadUInt32(data.AsSpan(0xA8));
        Endian.WriteUInt32(data.AsSpan(imageOffset + 12), 1);
        int nextImage = imageOffset + 0x28;
        Endian.WriteUInt32(data.AsSpan(nextImage + 8), 1);
        Endian.WriteUInt32(data.AsSpan(nextImage + 12), 1);
        Endian.WriteUInt32(data.AsSpan(0xAC), 0x50);
        uint[] expectedRows = [1, 2, 3, 4, 1, 2, 3];

        byte[] expected = (byte[])data.Clone();
        WriteRows(expected, start, stride, expectedRows);
        using MemoryStream output = new();
        MetadataRecovery result = MetadataRestorer.RestoreMethodTokens(BinaryData.FromBytes(data), output);

        Assert.Equal(new MetadataRecovery(31, rows.Length, rows.Length), result);
        Assert.Equal(expected, output.ToArray());
        Assert.Equal(rows[0] | Token, Endian.ReadUInt32(data.AsSpan(start)));
    }

    [Theory]
    [InlineData(29u)]
    [InlineData(31u)]
    [InlineData(39u)]
    public void RestoreSeededTokensIsIdempotentAndRejectsWrongSeed(uint version)
    {
        uint[] encryptedRows = [6, 5, 7, 4, 1, 3, 2];
        (byte[] data, int start, int stride) = CreateMetadata(version, encryptedRows);
        byte[] expected = (byte[])data.Clone();
        WriteRows(expected, start, stride, [1, 2, 3, 4, 5, 6, 7]);
        byte[] envelope = new byte[data.Length + 13];
        data.CopyTo(envelope, 13);
        BinaryData source = BinaryData.FromBytes(envelope).Slice(13, data.Length);
        using MemoryStream output = new();

        Assert.Throws<InvalidDataException>(() => MetadataRestorer.RestoreMethodTokens(source, output, seed: 1235));
        Assert.Empty(output.ToArray());
        MetadataRecovery result = MetadataRestorer.RestoreMethodTokens(source, output, seed: 1234);
        Assert.Equal(new MetadataRecovery(version, 7, 6), result);
        Assert.Equal(expected, output.ToArray());

        output.SetLength(0);
        Assert.Equal(result, MetadataRestorer.RestoreAndroid(source, output));
        Assert.Equal(expected, output.ToArray());

        output.SetLength(0);
        MetadataRecovery repeat = MetadataRestorer.RestoreMethodTokens(BinaryData.FromBytes(expected), output, seed: 1234);
        Assert.Equal(0, repeat.ChangedMethods);
        Assert.Equal(expected, output.ToArray());
    }

    [Fact]
    public void OverlappingMetadataTablesFailBeforeWriting()
    {
        (byte[] data, _, _) = CreateMetadata(31, [1, 2, 3, 4, 5, 6, 7]);
        Endian.WriteUInt32(data.AsSpan(0xA0), 0x100);
        using MemoryStream output = new();

        InvalidDataException error = Assert.Throws<InvalidDataException>(() =>
            MetadataRestorer.RestoreMethodTokens(BinaryData.FromBytes(data), output)
        );
        Assert.Contains("overlap", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(output.ToArray());
    }

    [Fact]
    public void RestoreMethodIndicesUsesDecodedModuleAndPreservesNegativeIndices()
    {
        const int count = 512;
        const uint seed = 0x77700DCC;
        const int stride = 0x34;
        const int start = 0x100;
        byte[] data = new byte[start + (count + 1) * stride];
        Endian.WriteUInt32(data, Magic);
        Endian.WriteUInt32(data.AsSpan(4), 24);
        Endian.WriteUInt32(data.AsSpan(0x30), start);
        Endian.WriteUInt32(data.AsSpan(0x34), (count + 1) * stride);
        Endian.WriteUInt32(data.AsSpan(start + 0x14), uint.MaxValue);
        byte[] module = new byte[0x800];
        Endian.WriteUInt32(module.AsSpan(0x100), seed);
        Endian.WriteUInt32(module.AsSpan(0x104), 24);
        Endian.WriteUInt32(module.AsSpan(0x3F8), 1);
        Endian.WriteUInt32(module.AsSpan(0x3FC), count - 1);

        int[] encoded = new int[count];
        for (int index = 0; index < count; index++)
        {
            int value = index;
            for (int round = 0; round < 5; round++)
            {
                // Forward encoding interleaves each known value with its reflected odd counterpart.
                value = (value + (int)(seed % 256) + 128) % count;
                value = value < count / 2 ? value * 2 : (2 * count - 1 - value * 2);
            }
            encoded[index] = value;
        }
        for (int index = 0; index < count; index++)
        {
            Endian.WriteUInt32(data.AsSpan(start + (index + 1) * stride + 0x14), (uint)encoded[256 + index % 256]);
            if (index < 256)
            {
                Endian.WriteUInt32(module.AsSpan(0x400 + 4 * index), (uint)index);
            }
        }

        using MemoryStream output = new();
        Assert.Throws<InvalidDataException>(() => MetadataRestorer.RestoreMethodIndices(BinaryData.FromBytes(data), [], output));
        Assert.Empty(output.ToArray());
        MetadataRecovery result = MetadataRestorer.RestoreMethodIndices(BinaryData.FromBytes(data), module, output);
        byte[] restored = output.ToArray();
        Assert.Equal(24u, result.Version);
        Assert.Equal(count + 1, result.Methods);
        Assert.Equal(uint.MaxValue, Endian.ReadUInt32(restored.AsSpan(start + 0x14)));
        for (int index = 0; index < count; index++)
        {
            Assert.Equal((uint)index, Endian.ReadUInt32(restored.AsSpan(start + (index + 1) * stride + 0x14)));
        }
    }

    [Fact]
    public void CancellationPreservesDestinationAndRemovesTemporaryFiles()
    {
        (byte[] data, _, _) = CreateMetadata(31, [6, 5, 7, 4, 1, 3, 2]);
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.Senbei.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            string path = Path.Combine(root, "global-metadata.dat");
            AtomicFileWriter.WriteBytes(path, data);
            using CancellationTokenSource cancellation = new();
            Assert.Throws<OperationCanceledException>(() =>
                MetadataRestorer.RestoreMethodTokens(
                    path,
                    path,
                    progress: progress =>
                    {
                        if (progress.IsBytes)
                        {
                            cancellation.Cancel();
                        }
                    },
                    cancellationToken: cancellation.Token
                )
            );
            Assert.Equal(data, StorageFile.ReadAllBytes(path));
            Assert.Equal(path, Assert.Single(Directory.GetFiles(root)));

            MetadataRecovery restored = MetadataRestorer.RestoreMethodTokens(path, path);
            Assert.Equal(6, restored.ChangedMethods);
            Assert.Equal(0, MetadataRestorer.RestoreMethodTokens(path, path).ChangedMethods);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static (byte[] Data, int TokenStart, int Stride) CreateMetadata(uint version, uint[] rows)
    {
        bool compact = version == 39;
        const int images = 0x100 + 4;
        int imageStride = compact ? 34 : 40;
        int typeStride = compact ? 81 : 88;
        int typeStart = compact ? 29 : 36;
        int types = images + 2 * imageStride;
        int methods =
            128 * 1024
            - 2
            - (
                version == 29 ? 20
                : compact ? 15
                : 24
            );
        int methodStride =
            version == 29 ? 32
            : compact ? 27
            : 36;
        int tokenOffset = methodStride - 12;
        byte[] data = new byte[methods + rows.Length * methodStride];
        Endian.WriteUInt32(data, Magic);
        Endian.WriteUInt32(data.AsSpan(4), version);
        if (compact)
        {
            WriteTable(data, 8 + 5 * 12, methods, rows.Length * methodStride);
            Endian.WriteUInt32(data.AsSpan(8 + 5 * 12 + 8), (uint)rows.Length);
            WriteTable(data, 8 + 19 * 12, types, 2 * typeStride);
            Endian.WriteUInt32(data.AsSpan(8 + 19 * 12 + 8), 2);
            WriteTable(data, 8 + 20 * 12, images, imageStride);
            Endian.WriteUInt32(data.AsSpan(8 + 20 * 12 + 8), 1);
            Endian.WriteUInt32(data.AsSpan(images + 9), 2);
        }
        else
        {
            WriteTable(data, 0x30, methods, rows.Length * methodStride);
            WriteTable(data, 0xA0, types, 2 * typeStride);
            WriteTable(data, 0xA8, images, imageStride);
            Endian.WriteUInt32(data.AsSpan(images + 12), 2);
        }
        Endian.WriteUInt16(data.AsSpan(types + typeStart + 28), 4);
        Endian.WriteUInt32(data.AsSpan(types + typeStride + typeStart), 4);
        Endian.WriteUInt16(data.AsSpan(types + typeStride + typeStart + 28), 3);
        WriteRows(data, methods + tokenOffset, methodStride, rows);
        return (data, methods + tokenOffset, methodStride);
    }

    private static void WriteTable(byte[] data, int at, int offset, int length)
    {
        Endian.WriteUInt32(data.AsSpan(at), (uint)offset);
        Endian.WriteUInt32(data.AsSpan(at + 4), (uint)length);
    }

    private static void WriteRows(byte[] data, int start, int stride, uint[] rows)
    {
        for (int index = 0; index < rows.Length; index++)
        {
            Endian.WriteUInt32(data.AsSpan(start + index * stride), Token | rows[index]);
        }
    }
}
