using System.Buffers.Binary;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.NProtect.Tests;

public sealed class RestorerTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RestoresAeiWithRawOrCompressedPayload(bool compressed)
    {
        byte[] plain = [0xAF, 0x1B, 0xB1, 0xFA, 0x24, 0, 0, 0];
        byte[] input = Fixture.Metadata(plain, compressed);
        byte[] original = [.. input];
        using BinarySourceReader source = new(input);
        List<StageProgress> progress = [];
        byte[] restored = NProtectRestorer.Restore(source.Data, NProtectFileKind.Metadata, progress.Add);
        Assert.Equal(plain, restored);
        Assert.Equal(original, input);
        Assert.Equal(input.Length, source.Data.Length);
        Assert.Contains(progress, static item => item.Stage == "Restore nProtect binary" && item.Current == item.Total);
        restored[0] = 0;
        Assert.Equal(original, input);
    }

    [Theory]
    [InlineData(0x180)]
    [InlineData(0xA00)]
    public void RestoresBothLibraryContextSchemasAndRelocations(int contextSize)
    {
        byte[] image = NProtectRestorer.Restore(BinaryData.FromBytes(Fixture.Library(contextSize)), NProtectFileKind.Library);
        Assert.Equal(0x480UL, BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(0x450)));
        Assert.Equal("\u007fELF\x02\x01\x01"u8.ToArray(), image[..7]);
        Assert.Equal(0x180UL, Fixture.Dynamic(image, 6));
        Assert.Equal(0x1A0UL, Fixture.Dynamic(image, 5));
        Assert.Equal(24UL, Fixture.Dynamic(image, 8));
        Assert.Equal(0x1C0UL, Fixture.Dynamic(image, 7));
    }

    [Theory]
    [InlineData(0x180)]
    [InlineData(0xA00)]
    public void PreservesGotIndirectionAndEncodedMetadataUsageSlots(int contextSize)
    {
        byte[] input = Fixture.Library(contextSize);
        byte[] image = NProtectRestorer.Restore(BinaryData.FromBytes(input), NProtectFileKind.Library);
        Assert.Equal(0x90000008U, BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(0x100)));
        Assert.Equal(0xF9400000U | (0x450U / 8) << 10 | 8U << 5 | 8, BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(0x104)));
        Assert.Equal(0xF9400102U, BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(0x108)));
        int slot = checked((int)BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(0x450)));
        Assert.Equal(0x480, slot);
        Assert.Equal(0xA0001765UL, BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(slot)));
        Assert.Equal(0x480UL, BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(0x1D0)));
        Assert.Equal(0xA0001765UL, BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(0x480)));
    }

    [Fact]
    public void RelativeRelocationUsesItsAddendAndPreservesTheReferencedSlot()
    {
        byte[] image = new byte[0x100];
        Fixture.W64(image, 0x20, 0x80);
        Fixture.W64(image, 0x28, 0x403);
        Fixture.W64(image, 0x30, 0x90);
        Fixture.W64(image, 0x80, 0xDEADBEEF);
        Fixture.W64(image, 0x90, 0xA0001765);
        LibraryInfo info = Fixture.EmptyInfo with { RelaDyn = new(0x20, 24) };
        LibraryCipher.Relocate(image, info, CancellationToken.None);
        LibraryCipher.Relocate(image, info, CancellationToken.None);
        Assert.Equal(0x90UL, BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(0x80)));
        Assert.Equal(0xA0001765UL, BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(0x90)));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(0x2000)]
    public void RecoversLegacyCatalogAfterMovingCodeAndKeys(int shift)
    {
        (byte[] image, int target, byte[] plain) = Fixture.Catalog(shift, false);
        CompatibleCipher.Decrypt(image, Fixture.EmptyInfo, CancellationToken.None);
        Assert.Equal(plain, image.AsSpan(target, plain.Length).ToArray());
    }

    [Fact]
    public void RejectsCyclicCatalogKeys()
    {
        (byte[] image, _, _) = Fixture.Catalog(0, false);
        image.AsSpan(0x200, 40).CopyTo(image.AsSpan(0x240));
        Fixture.W32(image, 0x240, 0xF9400000U | 19U << 5 | 22);
        Fixture.W32(image, 0x244, 0xF9400000U | 2U << 10 | 19U << 5 | 25);
        Fixture.W32(image, 0x250, 0xF9400000U | 3U << 10 | 19U << 5 | 1);
        Assert.Throws<InvalidDataException>(() => CompatibleCipher.Decrypt(image, Fixture.EmptyInfo, CancellationToken.None));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(0x2000)]
    public void RecoversDescriptorBootstrapAndBranchedSpilledKey(int shift)
    {
        (byte[] image, int target, byte[] plain) = Fixture.Catalog(shift, true);
        LibraryInfo info = Fixture.EmptyInfo with { Dynamic = 0x100 + shift };
        CompatibleCipher.Decrypt(image, info, CancellationToken.None);
        Assert.Equal(plain, image.AsSpan(target, plain.Length).ToArray());
    }

    [Theory]
    [InlineData(0x403U, false, 0x400UL)]
    [InlineData(0x101U, true, 0x480UL)]
    [InlineData(0x401U, true, 0x80UL)]
    [InlineData(0x402U, false, 0UL)]
    public void AppliesDefinedAndUndefinedAarch64Relocations(uint kind, bool defined, ulong expected)
    {
        byte[] image = new byte[0x100];
        Fixture.W16(image, 6, defined ? (ushort)1 : (ushort)0);
        Fixture.W64(image, 8, 0x80);
        Fixture.W64(image, 0x20, 0x90);
        Fixture.W64(image, 0x28, kind);
        Fixture.W64(image, 0x30, 0x400);
        LibraryInfo info = Fixture.EmptyInfo with { Dynsym = new(0, 24), RelaDyn = new(0x20, 24) };
        LibraryCipher.Relocate(image, info, CancellationToken.None);
        Assert.Equal(expected, BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(0x90)));
    }

    [Fact]
    public void RejectsRelocationWithAnOutOfRangeSymbol()
    {
        byte[] image = new byte[0x100];
        Fixture.W64(image, 0x20, 0x90);
        Fixture.W64(image, 0x28, 0x100000101);
        LibraryInfo info = Fixture.EmptyInfo with { Dynsym = new(0, 24), RelaDyn = new(0x20, 24) };
        Assert.Throws<InvalidDataException>(() => LibraryCipher.Relocate(image, info, CancellationToken.None));
    }

    [Theory]
    [InlineData(1U)]
    [InlineData(0xFFFFFFFFU)]
    public void RejectsUnsupportedRelocations(uint kind)
    {
        byte[] image = new byte[0x100];
        Fixture.W64(image, 0x20, 0x90);
        Fixture.W64(image, 0x28, kind);
        LibraryInfo info = Fixture.EmptyInfo with { Dynsym = new(0, 24), RelaDyn = new(0x20, 24) };
        Assert.Throws<NotSupportedException>(() => LibraryCipher.Relocate(image, info, CancellationToken.None));
    }

    [Fact]
    public void RejectsTruncatedMetadata()
    {
        byte[] input = Fixture.Metadata([0xAF, 0x1B, 0xB1, 0xFA], true);
        Assert.Throws<InvalidDataException>(() => NProtectRestorer.Restore(BinaryData.FromBytes(input[..^1]), NProtectFileKind.Metadata));
    }

    [Fact]
    public void RejectsInvalidDecryptedMetadataSignature()
    {
        Assert.Throws<InvalidDataException>(() =>
            NProtectRestorer.Restore(BinaryData.FromBytes(Fixture.Metadata([1, 2, 3, 4], false)), NProtectFileKind.Metadata)
        );
    }

    [Fact]
    public void PreservesCancellationInsteadOfReturningFailure()
    {
        using CancellationTokenSource cancellation = new();
        byte[] input = Fixture.Metadata([0xAF, 0x1B, 0xB1, 0xFA], false);
        Assert.Throws<OperationCanceledException>(() =>
            NProtectRestorer.Restore(BinaryData.FromBytes(input), NProtectFileKind.Metadata, _ => cancellation.Cancel(), cancellation.Token)
        );
    }

    [Fact]
    public void ScansNestedFilesReturnsMemoryAndLeavesTheInputTreeUnchanged()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.nProtect.Tests", Guid.NewGuid().ToString("N"));
        string input = Path.Combine(root, "input");
        Directory.CreateDirectory(Path.Combine(input, "arm64"));
        try
        {
            AtomicFileWriter.WriteBytes(Path.Combine(input, "arm64", "libil2cpp.so"), Fixture.Library(0x180));
            AtomicFileWriter.WriteBytes(Path.Combine(input, "arm64", "global-metadata.dat"), Fixture.Metadata([0xAF, 0x1B, 0xB1, 0xFA], true));
            AtomicFileWriter.WriteBytes(Path.Combine(input, "global-metadata.dat"), [1, 2]);
            AtomicFileWriter.WriteBytes(Path.Combine(input, "libengine-hlp.so"), [3]);
            string[] originalPaths = [.. Directory.EnumerateFileSystemEntries(input, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal)];
            Dictionary<string, byte[]> originalFiles = Directory
                .EnumerateFiles(input, "*", SearchOption.AllDirectories)
                .ToDictionary(static path => path, StorageFile.ReadAllBytes);
            using NProtectBatchResult result = NProtectRestorer.Restore(input);
            Assert.False(result.Succeeded);
            Assert.Equal(1, result.SkippedCount);
            Assert.Equal(3, result.Files.Count);
            NProtectFileResult success = Assert.Single(
                result.Files,
                static file => file.Error is null && Path.GetFileName(file.InputPath) == "libil2cpp.so"
            );
            Assert.NotNull(success.Data);
            Assert.Equal("\u007fELF"u8.ToArray(), success.Data[..4]);
            NProtectFileResult metadata = Assert.Single(
                result.Files,
                static file => file.Error is null && Path.GetFileName(file.InputPath) == "global-metadata.dat"
            );
            Assert.Equal(new byte[] { 0xAF, 0x1B, 0xB1, 0xFA }, metadata.Data);
            NProtectFileResult failure = Assert.Single(result.Files, static file => file.Error is not null);
            Assert.Contains(Path.Combine(input, "global-metadata.dat"), failure.Error);
            Assert.Null(failure.Data);
            byte[] retained = success.Data;
            success.Dispose();
            Assert.Null(success.Data);
            Assert.Equal(new byte[retained.Length], retained);
            Assert.NotNull(metadata.Data);
            result.Dispose();
            Assert.Null(metadata.Data);
            Assert.Equal(originalPaths, Directory.EnumerateFileSystemEntries(input, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal));
            foreach (KeyValuePair<string, byte[]> file in originalFiles)
            {
                Assert.Equal(file.Value, StorageFile.ReadAllBytes(file.Key));
            }
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void ReportsTheMissingInputDirectory()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.nProtect.Tests", Guid.NewGuid().ToString("N"));
        DirectoryNotFoundException error = Assert.Throws<DirectoryNotFoundException>(() => NProtectRestorer.Restore(root));
        Assert.Contains(root, error.Message);
    }

    [Fact]
    public void SkipsUnpackAndExcludedDirectories()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.nProtect.Tests", Guid.NewGuid().ToString("N"));
        string input = Path.Combine(root, "input");
        string excluded = Path.Combine(input, "custom-out");
        try
        {
            byte[] plain = [0xAF, 0x1B, 0xB1, 0xFA];
            AtomicFileWriter.WriteBytes(Path.Combine(input, "global-metadata.dat"), Fixture.Metadata(plain, compressed: false));
            AtomicFileWriter.WriteBytes(Path.Combine(input, "unpack", "global-metadata.dat"), [1, 2, 3]);
            AtomicFileWriter.WriteBytes(Path.Combine(excluded, "global-metadata.dat"), [4, 5, 6]);
            using NProtectBatchResult result = NProtectRestorer.Restore(input, excluded, null, CancellationToken.None);
            Assert.True(result.Succeeded);
            NProtectFileResult restored = Assert.Single(result.Files);
            Assert.Equal(plain, restored.Data);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }
}
