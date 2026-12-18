using System.IO.Compression;
using System.Security.Cryptography;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.Senbei.Tests;

public sealed class AndroidRecoveryTests
{
    [Fact]
    public void DecodeLoaderValidatesAndDecodesAnUnalignedScheduleMarker()
    {
        const int marker = 0xFFFA;
        byte[] loader = new byte[marker + 0x102];
        Endian.WriteUInt32(loader.AsSpan(marker - 4), 0xF4);
        Endian.WriteUInt32(loader.AsSpan(marker), 0x000E0100);
        byte[] image = MakeProtectedElf(loader);
        using MemoryStream output = new();

        AndroidElfDecoder.DecodeLoader(BinaryData.FromBytes(image), output);
        Assert.Equal(loader, output.ToArray());

        Endian.WriteUInt32(loader.AsSpan(8), 0x000E0100);
        byte[] duplicate = MakeProtectedElf(loader);
        output.SetLength(0);
        InvalidDataException error = Assert.Throws<InvalidDataException>(() =>
            AndroidElfDecoder.DecodeLoader(BinaryData.FromBytes(duplicate), output)
        );
        Assert.Contains("multiple AES schedule", error.Message);
        Assert.Empty(output.ToArray());
    }

    [Fact]
    public void EmbeddedMetadataRequiresCompleteBlobAndRestoresHeaderAndSegment()
    {
        const int blobLength = 0x2701F30;
        const int offset = 128 * 1024 - 4;
        byte[] image = new byte[offset + blobLength];
        Endian.WriteUInt32(image.AsSpan(offset), 0xAE2A8648);
        Endian.WriteUInt32(image.AsSpan(offset + 4), 0x63C5989B);
        using MemoryStream output = new();

        Assert.False(MetadataRestorer.TryExtractEmbeddedMetadata(BinaryData.FromBytes(image).Slice(0, image.Length - 1), output));
        Assert.Empty(output.ToArray());
        Assert.True(MetadataRestorer.TryExtractEmbeddedMetadata(BinaryData.FromBytes(image), output));
        Assert.Equal(blobLength, output.Length);
        Assert.True(output.TryGetBuffer(out ArraySegment<byte> segment));
        ReadOnlySpan<byte> decoded = segment.AsSpan();
        Assert.Equal(0xFAB11BAFu, Endian.ReadUInt32(decoded));
        Assert.Equal(24u, Endian.ReadUInt32(decoded[4..]));
        Assert.Equal(0xBB5DDA1Au, Endian.ReadUInt32(decoded[0x100..]));
        Assert.Equal(0x906DBE0Fu, Endian.ReadUInt32(decoded[0x3915C..]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ExtractModulesDecodesDescriptorAndCompressedWriter(bool useAes)
    {
        byte[] loader = new byte[0x100];
        Endian.WriteUInt32(loader.AsSpan(8), 0x000E0100);
        BinaryData image = BinaryData.FromBytes(MakeProtectedElf(loader, MakeModuleStream(useAes)));

        Assert.Throws<InvalidDataException>(() => AndroidElfDecoder.ExtractModules(image, maxDecodedBytes: loader.Length + 7));
        IReadOnlyDictionary<uint, AndroidModule> modules = AndroidElfDecoder.ExtractModules(image, maxDecodedBytes: loader.Length + 8);

        KeyValuePair<uint, AndroidModule> module = Assert.Single(modules);
        Assert.Equal(0x0Cu, module.Key);
        Assert.True(module.Value.Image.Span.SequenceEqual(new byte[] { 0, 0, 0, 0, 0x51, 0x51, 0x51, 0x51 }));
        Assert.Equal(3u, module.Value.EntryPoint);
    }

    [Fact]
    public void RestorePrimaryMapsVirtualWritesAndRemovesPrivateSection()
    {
        byte[] loader = MakeLoader();
        byte[] stream = MakeRestoreStream(0x60E);
        byte[] protectedImage = MakeProtectedElf(loader, stream, withLoadSegments: true);
        using MemoryStream output = new();
        AndroidElfRestorer.RestorePrimary(BinaryData.FromBytes(protectedImage), output);

        byte[] restored = output.ToArray();
        Assert.Equal(new byte[] { 1, 2 }, restored[0x40E..0x410]);
        ElfInspection inspection = ElfInspector.Inspect(BinaryData.FromBytes(restored));
        Assert.Equal(0UL, inspection.EntryPoint);
        Assert.Equal(2, inspection.LoadSegments.Count);
        Assert.Equal(".shstrtab", inspection.Sections[^1].Name);
        Assert.Equal(0x410, inspection.Sections[^1].FileOffset);
        Assert.DoesNotContain(inspection.Sections, static section => section.Type == 0x80000000);

        byte[] invalid = MakeProtectedElf(loader, MakeRestoreStream(0x500), withLoadSegments: true);
        InvalidDataException error = Assert.Throws<InvalidDataException>(() =>
            AndroidElfRestorer.RestorePrimary(BinaryData.FromBytes(invalid), output)
        );
        Assert.Contains("outside the PT_LOAD", error.Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RestoreRebuildsDynamicTablesInPlaceOrInAnAppendedLoadSegment(bool append)
    {
        byte[] image = MakeDynamicElf(append);
        using MemoryStream output = new();
        AndroidElfRestorer.Restore(BinaryData.FromBytes(image), output);

        BinaryData restored = BinaryData.FromBytes(output.ToArray());
        ElfInspection elf = ElfInspector.Inspect(restored);
        ElfSection symbols = elf.Sections.Single(static section => section.Name == ".dynsym");
        ElfSection strings = elf.Sections.Single(static section => section.Name == ".dynstr");
        ElfSection plt = elf.Sections.Single(static section => section.Name == ".rela.plt");
        ElfSection dynamic = elf.Sections.Single(static section => section.Name == ".dynamic");
        Assert.Equal(append ? 3 : 2, elf.LoadSegments.Count);
        Assert.Equal(append ? 0x500 : 0x140, symbols.FileOffset);
        Assert.Equal(72, symbols.Size);
        Assert.Equal(1u, restored.ReadUInt32(symbols.FileOffset + 24));
        Assert.Equal(9u, restored.ReadUInt32(symbols.FileOffset + 48));
        Assert.Equal("\0known\0\0\0import\0"u8.ToArray(), restored.Slice(strings.FileOffset, strings.Size).ReadBytes());
        Assert.Equal(0x298UL, restored.ReadUInt64(plt.FileOffset));
        Assert.Equal(0x402u, restored.ReadUInt32(plt.FileOffset + 8));
        Assert.Equal(2u, restored.ReadUInt32(plt.FileOffset + 12));
        Assert.Equal(symbols.Address, restored.ReadUInt64(dynamic.FileOffset + 2 * 16 + 8));
        Assert.Equal(plt.Address, restored.ReadUInt64(dynamic.FileOffset + 6 * 16 + 8));
    }

    [Fact]
    public void RestoreRecoversHiddenPltImportsFromTheirCallSites()
    {
        using MemoryStream output = new();
        AndroidElfRestorer.Restore(BinaryData.FromBytes(MakeDynamicElf(append: true, hiddenImports: true)), output);

        BinaryData image = BinaryData.FromBytes(output.ToArray());
        ElfInspection elf = ElfInspector.Inspect(image);
        ElfSection plt = elf.Sections.Single(static section => section.Name == ".rela.plt");
        ElfSection sym = elf.Sections.Single(static section => section.Name == ".dynsym");
        ElfSection str = elf.Sections.Single(static section => section.Name == ".dynstr");
        string[] names = ["import", "strcmp", "strchr", "strlen", "strcpy", "memset"];
        Assert.Equal(names.Length * 24, plt.Size);
        for (int index = 0; index < names.Length; index++)
        {
            long entry = plt.FileOffset + index * 24;
            Assert.Equal(0x298UL + (ulong)index * 8, image.ReadUInt64(entry));
            Assert.Equal((uint)index + 2, image.ReadUInt32(entry + 12));
            long name = str.FileOffset + image.ReadUInt32(sym.FileOffset + (index + 2) * 24);
            byte[] bytes = image.Slice(name, names[index].Length + 1).ReadBytes();
            Assert.Equal(System.Text.Encoding.ASCII.GetBytes(names[index] + "\0"), bytes);
        }
    }

    [Fact]
    public void RestoreReplacesBootstrapWithSelectedConstructor()
    {
        using MemoryStream output = new();
        AndroidElfRestorer.Restore(BinaryData.FromBytes(MakeDynamicElf(append: true, withConstructors: true)), output);
        BinaryData image = BinaryData.FromBytes(output.ToArray());
        ElfInspection elf = ElfInspector.Inspect(image);
        ElfSection init = elf.Sections.Single(static section => section.Name == ".init_array");
        ElfSection fini = elf.Sections.Single(static section => section.Name == ".fini_array");
        ElfSection relocs = elf.Sections.Single(static section => section.Name == ".rela.dyn");
        ElfSection dynamic = elf.Sections.Single(static section => section.Name == ".dynamic");
        Assert.Equal(8, init.Size);
        Assert.Equal(0x234UL, image.ReadUInt64(init.FileOffset));
        Assert.Equal(0UL, image.ReadUInt64(init.FileOffset + 8));
        Assert.Equal(0x23CUL, image.ReadUInt64(fini.FileOffset));
        Assert.Equal(init.Address, image.ReadUInt64(relocs.FileOffset));
        Assert.Equal(0x234UL, image.ReadUInt64(relocs.FileOffset + 16));
        Assert.Equal(8UL, image.ReadUInt64(dynamic.FileOffset + 11 * 16 + 8));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void RestorePackageBindsMetadataToMatchingSplit(bool bundle, bool binaryManifest)
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.Senbei.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            byte[] library = MakeDynamicElf(append: true, metadataModule: [1, 2, 3, 4]);
            byte[] metadata = new byte[0x100 + 0x34];
            Endian.WriteUInt32(metadata, 0xFAB11BAF);
            Endian.WriteUInt32(metadata.AsSpan(4), 24);
            Endian.WriteUInt32(metadata.AsSpan(0x30), 0x100);
            Endian.WriteUInt32(metadata.AsSpan(0x34), 0x34);
            byte[] baseApk = MakeSplit("lib/arm64-v8a/libil2cpp.so", library, 4, binaryManifest);
            byte[] matching = MakeSplit("assets/global-metadata.dat", metadata, 4, binaryManifest);
            byte[] unrelated = MakeSplit("assets/global-metadata.dat", metadata, 5, binaryManifest);
            string[] packages;
            if (bundle)
            {
                string path = Path.Combine(root, "example.apks");
                using (Stream file = StorageFile.Create(path))
                using (ZipArchive archive = new(file, ZipArchiveMode.Create))
                {
                    WriteEntry(archive, "base.apk", baseApk);
                    WriteEntry(archive, "matching.apk", matching);
                    WriteEntry(archive, "unrelated.apk", unrelated);
                }
                packages = [path];
            }
            else
            {
                packages = [Path.Combine(root, "matching.apk"), Path.Combine(root, "unrelated.apk"), Path.Combine(root, "base.apk")];
                AtomicFileWriter.WriteBytes(packages[0], matching);
                AtomicFileWriter.WriteBytes(packages[1], unrelated);
                AtomicFileWriter.WriteBytes(packages[2], baseApk);
            }
            IReadOnlyList<AndroidRecoveryResult> results = AndroidPackageRestorer.Restore(packages, Path.Combine(root, "output"));
            Assert.Equal(3, results.Count);
            AndroidRecoveryResult restored = Assert.Single(results, static result => result.Status == AndroidRecoveryStatus.Restored);
            Assert.EndsWith("libil2cpp.unpack.so", restored.OutputPath);
            Assert.True(File.Exists(restored.OutputPath));
            AndroidRecoveryResult unchanged = Assert.Single(results, static result => result.Status == AndroidRecoveryStatus.Unchanged);
            Assert.Equal(new MetadataRecovery(24, 1, 0), unchanged.Metadata);
            Assert.Equal(4UL, unchanged.Entry.VersionCode);
            AndroidRecoveryResult failed = Assert.Single(results, static result => result.Status == AndroidRecoveryStatus.Failed);
            Assert.Contains("found 0", failed.Error);
            Assert.Equal(5UL, failed.Entry.VersionCode);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }

        static byte[] MakeSplit(string name, byte[] data, int version, bool binary)
        {
            using MemoryStream file = new();
            using (ZipArchive archive = new(file, ZipArchiveMode.Create, leaveOpen: true))
            {
                string text =
                    $"<manifest package=\"example.test\" xmlns:android=\"http://schemas.android.com/apk/res/android\" android:versionCode=\"{version}\" />";
                WriteEntry(archive, "AndroidManifest.xml", binary ? MakeBinaryManifest(version) : System.Text.Encoding.UTF8.GetBytes(text));
                WriteEntry(archive, name, data);
            }
            return file.ToArray();
        }

        static void WriteEntry(ZipArchive archive, string name, byte[] data)
        {
            using Stream target = archive.CreateEntry(name).Open();
            target.Write(data);
        }
    }

    [Fact]
    public void InspectFolderBindsLooseLibAndMetadataWithoutPublishing()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.Senbei.Tests", Guid.NewGuid().ToString("N"));
        try
        {
            byte[] library = MakeDynamicElf(append: true, metadataModule: [1, 2, 3, 4]);
            byte[] metadata = new byte[0x100 + 0x34];
            Endian.WriteUInt32(metadata, 0xFAB11BAF);
            Endian.WriteUInt32(metadata.AsSpan(4), 24);
            Endian.WriteUInt32(metadata.AsSpan(0x30), 0x100);
            Endian.WriteUInt32(metadata.AsSpan(0x34), 0x34);
            string lib = Path.Combine(root, "A", "lib", "arm64-v8a", "libil2cpp.so");
            AtomicFileWriter.WriteBytes(lib, library);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "A", "assets", "level", "global-metadata.dat"), metadata);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "B", "assets", "global-metadata.dat"), metadata);

            SenbeiBatchResult batch = SenbeiRestorer.Inspect(root, includeSmallFiles: true);
            Assert.Equal(3, batch.Scan.Inputs.Count);
            Assert.Empty(batch.Windows);
            AndroidRecoveryResult matched = Assert.Single(batch.Android, static result => result.Status == AndroidRecoveryStatus.Unchanged);
            Assert.Equal(24U, matched.Metadata?.Version);
            AndroidRecoveryResult isolated = Assert.Single(batch.Android, static result => result.Status == AndroidRecoveryStatus.Failed);
            Assert.Contains("found 0", isolated.Error);
            AndroidRecoveryResult restored = Assert.Single(batch.Android, static result => result.Status == AndroidRecoveryStatus.Restored);
            Assert.False(Assert.IsType<BinaryIntegrityReport>(restored.Integrity).HasFatal);
            Assert.Equal(3, Directory.GetFiles(root, "*", SearchOption.AllDirectories).Length);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static byte[] MakeBinaryManifest(int version)
    {
        const int fileHeader = 8;
        const int poolHeader = 28;
        string[] values = ["manifest", "package", "example.test", "versionCode"];
        int strings = poolHeader + values.Length * 4;
        int poolSize = strings + values.Sum(static value => value.Length + 3);
        const int rootSize = 16 + 20 + 2 * 20;
        byte[] bytes = new byte[fileHeader + poolSize + rootSize];
        Endian.WriteUInt16(bytes, 3);
        Endian.WriteUInt16(bytes.AsSpan(2), fileHeader);
        Endian.WriteUInt32(bytes.AsSpan(4), (uint)bytes.Length);
        Span<byte> pool = bytes.AsSpan(fileHeader, poolSize);
        Endian.WriteUInt16(pool, 1);
        Endian.WriteUInt16(pool[2..], poolHeader);
        Endian.WriteUInt32(pool[4..], (uint)poolSize);
        Endian.WriteUInt32(pool[8..], (uint)values.Length);
        Endian.WriteUInt32(pool[16..], 0x100);
        Endian.WriteUInt32(pool[20..], (uint)strings);
        int position = strings;
        for (int index = 0; index < values.Length; index++)
        {
            string value = values[index];
            Endian.WriteUInt32(pool[(poolHeader + index * 4)..], (uint)(position - strings));
            pool[position] = (byte)value.Length;
            pool[position + 1] = (byte)value.Length;
            _ = System.Text.Encoding.ASCII.GetBytes(value, pool[(position + 2)..]);
            position += value.Length + 3;
        }
        Span<byte> root = bytes.AsSpan(fileHeader + poolSize);
        Endian.WriteUInt16(root, 0x0102);
        Endian.WriteUInt16(root[2..], 16);
        Endian.WriteUInt32(root[4..], rootSize);
        Endian.WriteUInt16(root[24..], 20);
        Endian.WriteUInt16(root[26..], 20);
        Endian.WriteUInt16(root[28..], 2);
        Endian.WriteUInt32(root[36..], uint.MaxValue);
        Endian.WriteUInt32(root[40..], 1);
        root[51] = 3;
        Endian.WriteUInt32(root[52..], 2);
        Endian.WriteUInt32(root[60..], 3);
        root[71] = 0x10;
        Endian.WriteUInt32(root[72..], (uint)version);
        return bytes;
    }

    private static byte[] MakeProtectedElf(byte[] loader, ReadOnlySpan<byte> stream = default, bool withLoadSegments = false)
    {
        const int sectionCount = 8;
        const int sections = 0x100;
        const int privateOffset = 0x410;
        const int headerOffset = privateOffset + 0x23C;
        const int payloadOffset = 0x1000;
        const uint headerKey = 0x4E564553;
        const uint payloadKey = 0x19102113;
        int streamOffset = headerOffset + payloadOffset + loader.Length;
        int namesOffset = streamOffset + stream.Length;
        ReadOnlySpan<byte> names = "\0.dynsym\0.dynstr\0.gnu.version\0.gnu.version_r\0.hash\0.shstrtab\0.private\0"u8;
        byte[] elf = new byte[namesOffset + names.Length];
        "\u007fELF\u0002\u0001\u0001"u8.CopyTo(elf);
        Endian.WriteUInt16(elf.AsSpan(16), 3);
        Endian.WriteUInt16(elf.AsSpan(18), 183);
        Endian.WriteUInt32(elf.AsSpan(20), 1);
        Endian.WriteUInt64(elf.AsSpan(24), 0x211);
        Endian.WriteUInt64(elf.AsSpan(40), sections);
        Endian.WriteUInt16(elf.AsSpan(52), 64);
        Endian.WriteUInt16(elf.AsSpan(58), 64);
        Endian.WriteUInt16(elf.AsSpan(60), sectionCount);
        Endian.WriteUInt16(elf.AsSpan(62), sectionCount - 2);
        if (withLoadSegments)
        {
            Endian.WriteUInt64(elf.AsSpan(32), 64);
            Endian.WriteUInt16(elf.AsSpan(54), 56);
            Endian.WriteUInt16(elf.AsSpan(56), 2);
            WriteProgram(elf.AsSpan(64), 0, 0, 0x400, 0x400);
            WriteProgram(elf.AsSpan(120), 0x400, 0x600, 0x10, 0x14);
        }

        int[] nameOffsets = [0, 1, 9, 17, 30, 45, 51, 61];
        uint[] types = [0, 11, 3, 0x6FFFFFF0, 0x6FFFFFFE, 5, 3, 0x80000000];
        for (int index = 0; index < sectionCount; index++)
        {
            Span<byte> section = elf.AsSpan(sections + index * 64);
            Endian.WriteUInt32(section, (uint)nameOffsets[index]);
            Endian.WriteUInt32(section[4..], types[index]);
        }
        Span<byte> loaderSection = elf.AsSpan(sections + 7 * 64);
        Endian.WriteUInt64(loaderSection[24..], privateOffset);
        Endian.WriteUInt64(loaderSection[32..], (ulong)(namesOffset - privateOffset));
        Span<byte> strings = elf.AsSpan(sections + 6 * 64);
        Endian.WriteUInt64(strings[24..], (ulong)namesOffset);
        Endian.WriteUInt64(strings[32..], (ulong)names.Length);
        names.CopyTo(elf.AsSpan(namesOffset));

        uint[] header = [headerKey, 0, payloadOffset, (uint)loader.Length, payloadKey, 0, 0, (uint)loader.Length];
        Endian.WriteUInt32(elf.AsSpan(headerOffset), headerKey);
        for (int index = 1; index < header.Length; index++)
        {
            Endian.WriteUInt32(elf.AsSpan(headerOffset + index * 4), Encode(header[index], headerKey, (uint)index));
        }
        for (int index = 0; index < loader.Length; index += 4)
        {
            Endian.WriteUInt32(
                elf.AsSpan(headerOffset + payloadOffset + index),
                Encode(Endian.ReadUInt32(loader.AsSpan(index)), payloadKey, (uint)(index / 4))
            );
        }
        stream.CopyTo(elf.AsSpan(streamOffset));
        return elf;
    }

    private static void WriteProgram(Span<byte> program, ulong offset, ulong address, ulong file, ulong memory)
    {
        Endian.WriteUInt32(program, 1);
        Endian.WriteUInt32(program[4..], 5);
        Endian.WriteUInt64(program[8..], offset);
        Endian.WriteUInt64(program[16..], address);
        Endian.WriteUInt64(program[32..], file);
        Endian.WriteUInt64(program[40..], memory);
    }

    private static byte[] MakeLoader()
    {
        byte[] loader = new byte[0x100];
        Endian.WriteUInt32(loader.AsSpan(8), 0x000E0100);
        return loader;
    }

    private static uint Encode(uint value, uint key, uint index) => unchecked((value ^ (0xBF20165D * (index + 1))) - (index + 3) * key);

    private static byte[] MakeModuleStream(bool useAes)
    {
        const int recordEnd = 8 + 0x5C;
        byte[] container = MakeContainer(8, 4, 4, [0], useAes);
        byte[] stream = new byte[recordEnd + container.Length];
        WriteRecord(stream.AsSpan(8), 0, [0x0C, 0, recordEnd, 8, 0, 0, 0x0C, 3, 0]);
        container.CopyTo(stream, recordEnd);
        return stream;
    }

    private static byte[] MakeRestoreStream(
        uint target,
        byte[]? auxiliaryImage = null,
        byte[]? symbolPatch = null,
        byte[]? constructor = null,
        byte[]? metadataModule = null
    )
    {
        int recordCount = 2 + (symbolPatch is null ? 0 : 1) + (constructor is null ? 0 : 1);
        int recordEnd = 8 + (recordCount + (metadataModule is null ? 0 : 1)) * 0x5C;
        const uint loadEnd = 0x614;
        byte[] config = new byte[0x250];
        Endian.WriteUInt32(config.AsSpan(8), 0x000E0100);
        byte[] module = MakeContainer((uint)config.Length, 0, (uint)config.Length, config);
        byte[] primary = MakeContainer(loadEnd, target, 4, [1, 2, 3, 4]);
        auxiliaryImage ??= [0, 0, 0, 0];
        byte[] auxiliary = MakeContainer((uint)auxiliaryImage.Length, 0, (uint)auxiliaryImage.Length, auxiliaryImage);
        int payloadStart = recordEnd + module.Length;
        int payloadLength = 0x5C + primary.Length + auxiliary.Length;
        byte[] constructorContainer = constructor is null ? [] : MakeContainer((uint)constructor.Length, 0, (uint)constructor.Length, constructor);
        byte[] metadataContainer = metadataModule is null
            ? []
            : MakeContainer((uint)metadataModule.Length, 0, (uint)metadataModule.Length, metadataModule);
        byte[] stream = new byte[payloadStart + payloadLength + (symbolPatch?.Length ?? 0) + constructorContainer.Length + metadataContainer.Length];
        WriteRecord(stream.AsSpan(8), 0, [0x9B, 0, (uint)recordEnd, (uint)config.Length]);
        WriteRecord(stream.AsSpan(8 + 0x5C), 1, [0x9D, 2, (uint)payloadStart, (uint)payloadLength]);
        if (symbolPatch is not null)
        {
            int patchStart = payloadStart + payloadLength;
            WriteRecord(stream.AsSpan(8 + 2 * 0x5C), 2, [0x9E, 2, (uint)patchStart, (uint)symbolPatch.Length]);
            symbolPatch.CopyTo(stream, patchStart);
        }
        if (constructor is not null)
        {
            int record = symbolPatch is null ? 2 : 3;
            int constructorStart = stream.Length - constructorContainer.Length - metadataContainer.Length;
            WriteRecord(stream.AsSpan(8 + record * 0x5C), record, [0x98, 0, (uint)constructorStart, (uint)constructor.Length, 0, 0, 0x98, 0x40]);
            constructorContainer.CopyTo(stream, constructorStart);
        }
        if (metadataModule is not null)
        {
            int metadataStart = stream.Length - metadataContainer.Length;
            WriteRecord(stream.AsSpan(8 + recordCount * 0x5C), recordCount, [0x0C, 0, (uint)metadataStart, (uint)metadataModule.Length]);
            metadataContainer.CopyTo(stream, metadataStart);
        }
        module.CopyTo(stream, recordEnd);
        Span<byte> descriptor = stream.AsSpan(payloadStart, 0x5C);
        Endian.WriteUInt32(descriptor, 0x9D);
        Endian.WriteUInt32(descriptor[8..], 0x5C);
        Endian.WriteUInt32(descriptor[12..], loadEnd);
        Endian.WriteUInt32(descriptor[16..], (uint)(0x5C + primary.Length));
        Endian.WriteUInt32(descriptor[20..], (uint)auxiliaryImage.Length);
        primary.CopyTo(stream, payloadStart + 0x5C);
        auxiliary.CopyTo(stream, payloadStart + 0x5C + primary.Length);
        return stream;
    }

    private static byte[] MakeDynamicElf(bool append, bool hiddenImports = false, bool withConstructors = false, byte[]? metadataModule = null)
    {
        const int privateOffset = 0x410;
        const int loaderOffset = privateOffset + 0x23C;
        const int streamOffset = loaderOffset + 0x1000 + 0x100;
        byte[] auxiliary = new byte[0x97];
        uint[] fields = [0, 0, 0, 0, 0x90, 7, 0x60, 2, 0x40, 0, 0x40, 1, 0, 0, 0xB7, 0];
        for (int index = 0; index < fields.Length; index++)
        {
            Endian.WriteUInt32(auxiliary.AsSpan(index * 4), fields[index]);
        }
        Endian.WriteUInt64(auxiliary.AsSpan(0x40), 0x298);
        Endian.WriteUInt32(auxiliary.AsSpan(0x48), 0x402);
        Endian.WriteUInt32(auxiliary.AsSpan(0x4C), 1);
        Endian.WriteUInt32(auxiliary.AsSpan(0x78), 1);
        auxiliary[0x7C] = 0x12;
        "\0import"u8.CopyTo(auxiliary.AsSpan(0x90));
        Array.Resize(ref auxiliary, 0x98);
        Endian.WriteUInt32(auxiliary.AsSpan(20), 8);

        byte[] symbolPatch = new byte[52];
        Endian.WriteUInt32(symbolPatch, 44);
        Endian.WriteUInt32(symbolPatch.AsSpan(8), 1);
        Endian.WriteUInt32(symbolPatch.AsSpan(12), 16);
        Endian.WriteUInt32(symbolPatch.AsSpan(16), 40);
        Endian.WriteUInt32(symbolPatch.AsSpan(20), 44);
        Endian.WriteUInt32(symbolPatch.AsSpan(24), 1);
        symbolPatch[28] = 0x12;
        Endian.WriteUInt32(symbolPatch.AsSpan(48), 1);
        Array.Resize(ref symbolPatch, 60);
        Endian.WriteUInt32(symbolPatch, 52);
        "known"u8.CopyTo(symbolPatch.AsSpan(52));

        byte[]? constructor = null;
        if (withConstructors)
        {
            constructor = new byte[0x100];
            uint[] words = [0xD10043FF, 0xF90003FE, 0xF9400413, 0x9108D260, 0xD63F0000, 0x52800020, 0xF94003FE, 0x910043FF, 0xD65F03C0];
            for (int index = 0; index < words.Length; index++)
            {
                Endian.WriteUInt32(constructor.AsSpan(0x40 + index * 4), words[index]);
            }
        }
        byte[] stream = MakeRestoreStream(0x60E, auxiliary, symbolPatch, constructor, metadataModule);
        byte[] image = MakeProtectedElf(MakeLoader(), stream, withLoadSegments: true)[..(streamOffset + stream.Length)];
        using MemoryStream names = new();
        names.WriteByte(0);
        int dynamicOffset = withConstructors ? 0x310 : 0x300;
        int dynamicSize = withConstructors ? 0xE0 : 0xC0;
        List<(string Name, uint Type, uint Flags, int Offset, int Size, ulong EntrySize)> baseSections =
        [
            ("", 0, 0, 0, 0, 0),
            (".dynsym", 11, 2, 0x140, 48, 24),
            (".gnu.version", 0x6FFFFFFF, 2, 0x170, 4, 2),
            (".gnu.version_r", 0x6FFFFFFE, 2, 0x174, 4, 0),
            (".dynstr", 3, 2, 0x178, 8, 0),
            (".hash", 5, 2, 0x180, 16, 4),
            (".rela.dyn", 4, 2, withConstructors ? 0x2C0 : 0x190, withConstructors ? 72 : 0, 24),
            (".rela.plt", 4, 2, 0x190, 0, 24),
            (".plt", 1, 6, hiddenImports ? 0x200 : 0x240, hiddenImports ? 0x80 : 0x30, 0),
            (".got.plt", 1, 3, 0x280, hiddenImports ? 72 : 32, 8),
            (".dynamic", 6, 3, dynamicOffset, dynamicSize, 16),
            (
                ".text",
                1,
                6,
                hiddenImports ? 0x198
                : append ? 0x1A0
                : 0x220,
                withConstructors ? 0xA0
                : hiddenImports ? 0x68
                : 8,
                0
            ),
            (".shstrtab", 3, 0, 0, 0, 0),
            (".private", 0x80000000, 0, privateOffset, image.Length - privateOffset, 0),
        ];
        if (withConstructors)
        {
            baseSections.Insert(12, (".init_array", 14, 3, 0x2A8, 16, 8));
            baseSections.Insert(13, (".fini_array", 15, 3, 0x2B8, 8, 8));
        }
        (string Name, uint Type, uint Flags, int Offset, int Size, ulong EntrySize)[] sections = [.. baseSections];
        int[] nameOffsets = new int[sections.Length];
        for (int index = 1; index < sections.Length; index++)
        {
            nameOffsets[index] = (int)names.Position;
            names.Write(System.Text.Encoding.ASCII.GetBytes(sections[index].Name));
            names.WriteByte(0);
        }
        int namesOffset = image.Length;
        int sectionOffset = (namesOffset + (int)names.Length + 7) & ~7;
        Array.Resize(ref image, sectionOffset + sections.Length * 64);
        names.ToArray().CopyTo(image, namesOffset);
        sections[^2] = (".shstrtab", 3, 0, namesOffset, (int)names.Length, 0);
        Endian.WriteUInt64(image.AsSpan(40), (ulong)sectionOffset);
        Endian.WriteUInt16(image.AsSpan(60), (ushort)sections.Length);
        Endian.WriteUInt16(image.AsSpan(62), (ushort)(sections.Length - 2));
        image.AsSpan(0x100, 0x300).Clear();
        Endian.WriteUInt16(image.AsSpan(56), 3);
        Span<byte> program = image.AsSpan(176, 56);
        WriteProgram(program, (ulong)dynamicOffset, (ulong)dynamicOffset, (ulong)dynamicSize, (ulong)dynamicSize);
        Endian.WriteUInt32(program, 2);
        Endian.WriteUInt64(image.AsSpan(64 + 48), 0x100);
        Endian.WriteUInt64(image.AsSpan(120 + 48), 0x100);
        for (int index = 0; index < sections.Length; index++)
        {
            (string _, uint type, uint flags, int offset, int size, ulong stride) = sections[index];
            Span<byte> row = image.AsSpan(sectionOffset + index * 64, 64);
            Endian.WriteUInt32(row, (uint)nameOffsets[index]);
            Endian.WriteUInt32(row[4..], type);
            Endian.WriteUInt64(row[8..], flags);
            Endian.WriteUInt64(row[16..], flags != 0 ? (ulong)offset : 0);
            Endian.WriteUInt64(row[24..], (ulong)offset);
            Endian.WriteUInt64(row[32..], (ulong)size);
            Endian.WriteUInt64(row[56..], stride);
        }
        uint[] tags = [2, 5, 6, 7, 8, 10, 23, 0x6FFFFFF0, 0x6FFFFFFE, 4, 0x6FFFFFF9, 0];
        if (withConstructors)
        {
            tags = [.. tags.AsSpan(0, 11), 27, 28, 0];
            for (int pair = 0; pair < 15; pair++)
            {
                uint first = (uint)pair * 2 + 1;
                Endian.WriteUInt32(image.AsSpan(0x1A0 + pair * 4), 0xA9BF03E0 | ((first + 1) << 10) | first);
                Endian.WriteUInt32(image.AsSpan(0x1E4 + (14 - pair) * 4), 0xA8C103E0 | ((first + 1) << 10) | first);
            }
            Endian.WriteUInt32(image.AsSpan(0x1DC), 0x910003E0);
            Endian.WriteUInt32(image.AsSpan(0x1E0), 0x94000015);
            Endian.WriteUInt32(image.AsSpan(0x220), 0xD65F03C0);
            Endian.WriteUInt32(image.AsSpan(0x234), 0xD503201F);
            Endian.WriteUInt32(image.AsSpan(0x238), 0xD65F03C0);
            ulong[] callbacks = [0x1A0, 0x238, 0x23C];
            for (int index = 0; index < callbacks.Length; index++)
            {
                Span<byte> row = image.AsSpan(0x2C0 + index * 24, 24);
                Endian.WriteUInt64(row, 0x2A8UL + (ulong)index * 8);
                Endian.WriteUInt64(row[8..], 0x403);
                Endian.WriteUInt64(row[16..], callbacks[index]);
            }
        }
        for (int index = 0; index < tags.Length; index++)
        {
            Endian.WriteUInt64(image.AsSpan(dynamicOffset + index * 16), tags[index]);
        }
        if (hiddenImports)
        {
            uint[] before = [0, 0x52800C21, 0, 0, 0x2A1F03E1];
            uint[] after = [0x34000000, 0xB4000000, 0xAA0003E2, 0, 0];
            for (int index = 0; index < before.Length; index++)
            {
                int pc = 0x19C + index * 20;
                int target = 0x230 + index * 16;
                Endian.WriteUInt32(image.AsSpan(pc - 4), before[index]);
                Endian.WriteUInt32(image.AsSpan(pc), 0x94000000 | (uint)((target - pc) / 4));
                Endian.WriteUInt32(image.AsSpan(pc + 4), after[index]);
            }
        }
        return image;
    }

    private static void WriteRecord(Span<byte> record, int recordIndex, ReadOnlySpan<uint> fields)
    {
        unchecked
        {
            const uint id = 0xE2;
            uint streamKey = id * 0x9D323CD7;
            uint basis = (streamKey >> 2) + 0x5E727D74 + (streamKey << 2) + 0xF71E3005;
            uint state = (0xEBE81DBA * 5 + basis) + basis;
            uint product = (state + 0x96F60B71) * state;
            uint mix = state * 0x06A55BCC + product;
            uint accumulator = 0x79934CF6;
            uint feedback = 0xF02F7685;
            for (int index = 0; index < 9; index++)
            {
                feedback *= feedback;
                uint field = index < fields.Length ? fields[index] : 0;
                uint word = (field - accumulator - state + (mix >> ((index * 4 + 3) & 5))) ^ (product << ((recordIndex + 1) & 3));
                feedback = MultiplyInverse(word) ^ (feedback >> 3);
                Endian.WriteUInt32(record[(index * 4)..], feedback);
                accumulator += 0xE64D33D8;
            }
        }
    }

    private static byte[] MakeContainer(uint imageSize, uint target, uint decodedSize, ReadOnlySpan<byte> data, bool useAes = false)
    {
        const int treeSize = 256 * 3;
        const int bodyStart = 12 + treeSize + 8;
        int alignment = useAes ? 16 : 4;
        int bodySize = (32 + data.Length + alignment - 1) & -alignment;
        byte[] bytes = new byte[bodyStart + bodySize];
        Span<byte> container = bytes;
        unchecked
        {
            Endian.WriteUInt32(container, MultiplyInverse(imageSize - 0xA21DFB3A));
            Endian.WriteUInt32(container[4..], MultiplyInverse((useAes ? 1U : 0x101U) ^ (0xBD19C63C + 0x416E2AF2)));
            Endian.WriteUInt32(container[8..], MultiplyInverse(treeSize + 0x3B2BF538U - 0x643A3A3B));
            Span<byte> tree = container.Slice(12, treeSize);
            for (int offset = 0; offset < tree.Length; offset += 3)
            {
                Endian.WriteUInt16(tree[offset..], 0x8051);
                tree[offset + 2] = 1;
            }
            for (int offset = 0; offset < tree.Length; offset += 4)
            {
                Endian.WriteUInt32(tree[offset..], MultiplyInverse(Endian.ReadUInt32(tree[offset..])));
            }
            Endian.WriteUInt32(container[(bodyStart - 8)..], MultiplyInverse(bodyStart));
            Endian.WriteUInt32(container[(bodyStart - 4)..], MultiplyInverse((uint)bodySize));
            Span<byte> body = container[bodyStart..];
            Endian.WriteUInt32(body[4..], 1);
            Endian.WriteUInt32(body[8..], 16);
            Endian.WriteUInt32(body[12..], 32);
            Endian.WriteUInt32(body[16..], target);
            Endian.WriteUInt32(body[20..], decodedSize);
            Endian.WriteUInt32(body[24..], (uint)data.Length);
            data.CopyTo(body[32..]);
            if (useAes)
            {
                using Aes aes = Aes.Create();
                aes.Key = new byte[32];
                _ = aes.EncryptCbc(body, new byte[16], body, PaddingMode.None);
            }
            uint state = 0;
            uint left = 0xE34EAC63;
            uint right = 0x07B48238;
            for (int offset = 0; offset < body.Length; offset += 4)
            {
                uint index = (uint)offset / 4;
                left = (state + 0x72F6FCBE + (left + 0x4F8B1BCA) * left) >> (int)(index * index & 0xF);
                right = (state - 0x71B6A98D + (right - 0x1605A81C) * right) << (int)(index & 7);
                state = left ^ right;
                uint decoded = Endian.ReadUInt32(body[offset..]);
                uint word = (((decoded ^ state) + state) ^ (0xAF57F7FB * (index & 3))) - 0xB43B9BAF * (index & 0xD);
                Endian.WriteUInt32(body[offset..], word);
            }
        }
        return bytes;
    }

    private static uint MultiplyInverse(uint word)
    {
        uint result = 0;
        for (uint factor = 0xDC49CD06; factor != 0; factor >>= 1)
        {
            if ((factor & 1) != 0)
            {
                result ^= word;
            }
            word = (word << 1) ^ ((word & 0x80000000) != 0 ? 0x579357EBU : 0);
        }
        return result;
    }
}
