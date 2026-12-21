using System.IO.Hashing;
using System.Numerics;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.Senbei.Tests;

public sealed class PeRestorationTests
{
    [Fact]
    public void RestoreDedicatedDllRecoversHeadersAndCompressedSection()
    {
        byte[] protectedImage = CreateDll();
        BinaryData source = BinaryData.FromBytes(protectedImage);
        PeProtectedPayload payload = PeInspector.InspectProtectedPayload(source);
        Assert.Equal(new PeProtectedPayload(0x2000, 0x2000, 0xE000, 0x2400, 0x2400, 0x11000), payload);
        using MemoryStream output = new();
        List<StageProgress> progress = [];
        PeRestorer.RestoreDll(source, output, progress.Add);

        byte[] restored = output.ToArray();
        PeInspection pe = PeInspector.Inspect(BinaryData.FromBytes(restored));
        Assert.True(pe.IsDll);
        Assert.Equal(0x1100U, pe.EntryPoint);
        PeSection section = Assert.Single(pe.Sections);
        Assert.Equal(0x1000U, section.FileOffset);
        Assert.Equal(new byte[] { 0x41, 0, 0x41 }, restored[0x1100..0x1103]);
        Assert.Equal("Restore Senbei PE image", progress[0].Stage);
        Assert.Equal("Restore Senbei PE image", progress[^1].Stage);
        Assert.Equal(progress[^1].Total, progress[^1].Current);
        Assert.All(
            progress.Where(static item => item.Stage != "Restore Senbei PE image"),
            static item => Assert.Equal("Restore Senbei PE image", item.Parent)
        );
    }

    [Fact]
    public void RestoreDedicatedDllRejectsTruncatedPayloadBeforeWriting()
    {
        byte[] protectedImage = CreateDll();
        using MemoryStream output = new();
        output.WriteByte(0x5A);
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();
        Assert.Throws<OperationCanceledException>(() =>
            PeRestorer.RestoreDll(BinaryData.FromBytes(protectedImage), output, cancellationToken: cancellation.Token)
        );
        Assert.Throws<InvalidDataException>(() => PeRestorer.RestoreDll(BinaryData.FromBytes(protectedImage[..0x3000]), output));
        Assert.Equal("Z"u8.ToArray(), output.ToArray());
    }

    [Fact]
    public void DirectoryUnpackerRestoresOnlyImmediateFiles()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.Senbei.Tests", Guid.NewGuid().ToString("N"));
        try
        {
            AtomicFileWriter.WriteBytes(Path.Combine(root, "test.dll"), CreateDll());
            AtomicFileWriter.WriteBytes(Path.Combine(root, "nested", "test.dll"), CreateDll());
            AtomicFileWriter.WriteBytes(Path.Combine(root, "unpack", "prior.dll"), CreateDll());
            SenbeiDirectoryUnpacker unpacker = new();
            DirectoryUnpackResult result = unpacker.Unpack(root);
            Assert.Empty(result.Failures);
            UnpackedFile file = Assert.Single(result.Files);
            Assert.Equal(Path.Combine(root, "test.dll"), file.InputPath);
            Assert.Equal(Path.Combine(root, "unpack", "test.unpack.dll"), file.OutputPath);
            Assert.True(File.Exists(file.OutputPath));
            Assert.False(Directory.Exists(Path.Combine(root, "unpack", "nested")));
            Assert.Single(unpacker.Unpack(root).Files);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void RestoreFolderPreservesPathsAndCollectsFailures()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.Senbei.Tests", Guid.NewGuid().ToString("N"));
        string output = Path.Combine(root, "output");
        try
        {
            byte[] dll = CreateDll();
            string input = Path.Combine(root, "bin", "test.dll");
            AtomicFileWriter.WriteBytes(input, dll);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "bin", "test.dll._"), new byte[0x2000]);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "bad.dll"), dll[..0x3000]);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "plain.dll"), new byte[0x2000]);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "unpack", "prior.dll"), dll);
            AtomicFileWriter.WriteBytes(Path.Combine(output, "other.dll"), dll);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "assets.bin"), dll);

            PeRecoveryResult preview = Assert.Single(SenbeiRestorer.Inspect(input).Windows);
            Assert.Null(preview.OutputPath);
            Assert.NotNull(preview.Integrity);
            Assert.False(File.Exists(Path.Combine(root, "bin", "test.unpack.dll")));

            SenbeiBatchResult result = SenbeiRestorer.Restore(root, output);
            Assert.Equal(2, result.Scan.Inputs.Count);
            Assert.Equal(1, result.Scan.Skipped);
            Assert.Empty(result.Scan.Errors);
            Assert.Empty(result.Android);
            PeRecoveryResult success = Assert.Single(result.Windows, static item => item.Error is null);
            string target = Path.Combine(output, "bin", "test.unpack.dll");
            Assert.Equal(target, success.OutputPath);
            Assert.True(File.Exists(target));
            BinaryIntegrityReport integrity = Assert.IsType<BinaryIntegrityReport>(success.Integrity);
            Assert.False(integrity.HasFatal);
            Assert.Contains(integrity.Findings, static finding => finding.Message.Contains("no base relocation", StringComparison.Ordinal));
            Assert.Single(result.Windows, static item => item.Error is not null && item.OutputPath is null);

            byte[] saved = StorageFile.ReadAllBytes(target);
            PeRecoveryResult strict = Assert.Single(
                SenbeiRestorer.Restore(input, Path.GetDirectoryName(target) ?? output, strictIntegrity: true).Windows
            );
            Assert.NotNull(strict.Error);
            Assert.Equal(saved, StorageFile.ReadAllBytes(target));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void CheckIntegrityDistinguishesEntryStubWarningsFromInvalidBranchTargets()
    {
        using MemoryStream stream = new();
        PeRestorer.RestoreDll(BinaryData.FromBytes(CreateDll()), stream);
        byte[] image = stream.ToArray();
        Array.Clear(image, 0x1100, 18);
        BinaryIntegrityReport warning = PeInspector.CheckIntegrity(BinaryData.FromBytes(image));
        Assert.False(warning.HasFatal);
        Assert.Contains(
            warning.Findings,
            static finding => finding.Severity == BinaryFindingSeverity.Warning && finding.Message.Contains("only 0x00", StringComparison.Ordinal)
        );

        ReadOnlySpan<byte> crt = [0x48, 0x83, 0xEC, 0x28, 0xE8, 0, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xE9, 0, 0, 0, 0];
        crt.CopyTo(image.AsSpan(0x1100));
        Endian.WriteUInt32(image.AsSpan(0x1105), 0xFFFFFE00);
        BinaryIntegrityReport fatal = PeInspector.CheckIntegrity(BinaryData.FromBytes(image));
        Assert.True(fatal.HasFatal);
        Assert.Contains(
            fatal.Findings,
            static finding =>
                finding.Severity == BinaryFindingSeverity.Fatal && finding.Message.Contains("entry-point call target", StringComparison.Ordinal)
        );
    }

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    public void RestorePe32ValidatesShellAndWritesCompactFile(bool compact, bool fullPayload, bool dll)
    {
        byte[] file = CreatePe32(compact, fullPayload, dll);
        using MemoryStream output = new();
        PeRestorer.Restore(BinaryData.FromBytes(file), output);
        byte[] bytes = output.ToArray();
        PeInspection pe = PeInspector.Inspect(BinaryData.FromBytes(bytes));

        Assert.False(pe.IsPe32Plus);
        Assert.Equal(dll, pe.IsDll);
        Assert.Equal(0x1040U, pe.EntryPoint);
        PeSection section = Assert.Single(pe.Sections);
        Assert.Equal(0x400U, section.FileOffset);
        Assert.Equal(0x200U, section.FileSize);
        Assert.Equal("QQQ"u8.ToArray(), bytes[0x440..0x443]);
        Assert.Equal(0x600, bytes.Length);
    }

    private static byte[] CreatePe32(bool compact, bool fullPayload, bool dll)
    {
        const int pe = 0x80;
        const int basis = 0x2000;
        const int anchor = 0x2400;
        const int shell = 0x2600;
        const int second = 0x6000;
        const int third = 0x7000;
        const int seventh = 0x8000;
        const int eighth = 0x9000;
        const int blocks = 0xA000;
        const int huffman = 0xA400;
        const int aes = 0xA800;
        const int eighthKey = 0x12345;
        const int rawSource = 0xB000;
        byte[] loaded = new byte[rawSource];
        byte[] file = new byte[rawSource + 1];
        Endian.WriteUInt16(file, 0x5A4D);
        Endian.WriteUInt32(file.AsSpan(60), pe);
        Endian.WriteUInt32(file.AsSpan(pe), 0x4550);
        Endian.WriteUInt16(file.AsSpan(pe + 4), 0x014C);
        Endian.WriteUInt16(file.AsSpan(pe + 6), 1);
        Endian.WriteUInt16(file.AsSpan(pe + 20), 224);
        Endian.WriteUInt16(file.AsSpan(pe + 22), dll ? (ushort)0x2002 : (ushort)2);
        Endian.WriteUInt16(file.AsSpan(pe + 24), 0x10B);
        Endian.WriteUInt32(file.AsSpan(pe + 80), (uint)loaded.Length);
        Endian.WriteUInt32(file.AsSpan(pe + 116), 16);
        int section = pe + 24 + 224;
        ".text"u8.CopyTo(file.AsSpan(section));
        Endian.WriteUInt32(file.AsSpan(section + 8), 0x300);
        Endian.WriteUInt32(file.AsSpan(section + 12), 0x1000);
        Endian.WriteUInt32(file.AsSpan(section + 16), 0x200);
        Endian.WriteUInt32(file.AsSpan(section + 20), 0x400);
        Endian.WriteUInt32(file.AsSpan(section + 36), 0x60000020);
        int descriptor = shell + (compact ? 0x88 : 0x98);
        int headers = shell + (compact ? 0x50 : 0x58);
        Put(headers, 0x40);
        Put(headers + 4, 4);
        Put(descriptor - 16, anchor);
        Put(descriptor - 12, 0x1800);
        Put(descriptor, second);
        int secondSize = compact ? 0xAEC : 0xBC0;
        Put(descriptor + 4, (uint)secondSize);
        Put(descriptor + 16, 0xA300);
        Put(descriptor + 20, 4);
        int thirdPair = second + (compact ? 0xAB4 : 0xB8C);
        Put(thirdPair, third);
        Put(thirdPair + 4, 0x200);
        int coordinates = second + (compact ? 0x9C4 : 0xA9C);
        int sums = second + (compact ? 0x954 : 0x96C);
        Put(sums, 0xA300);
        Put(sums + 4, 16);
        Put(sums + 8, 0xA300);
        Put(sums + 12, 16);
        const int info = third + 0x80;
        Put(info, 1);
        Put(info + 4, 0xA300);
        Put(info + 16, 2);
        Put(info + 20, 0xA330);
        EncodeRows(loaded.AsSpan(0xA330, 16), 0x30, 2);
        Put(info - 0x58, huffman);
        Put(info - 0x50, huffman);
        Put(info - 0x38, aes);
        Put(info - 0x30, aes);
        Block(coordinates + 0x40, 0x7800, 4);
        Block(coordinates + 0x50, 0x7900, 4);
        Block(coordinates + 0x70, seventh, 0x300);
        Block(coordinates + 0xC0, eighth, 0x600);
        Put(seventh + 0x230, eighthKey);
        PutBytecode(seventh + 0x180);
        Put(eighth, 0x7679);
        Put(eighth + 0x30, 0x2300);
        Put(eighth + 0x40, blocks);
        Put(eighth + 0x48, blocks + 32);
        PutBytecode(eighth + 0x4B4);
        Put(blocks, rawSource - 4095);
        Put(blocks + 4, 1);
        Put(blocks + 8, 0x1040);
        Put(blocks + 12, 3);
        for (int row = blocks; row < blocks + 48; row += 16)
        {
            EncodeRows(loaded.AsSpan(row, 16), (byte)row, 2);
        }
        for (int index = 0; index < 256; index++)
        {
            Endian.WriteUInt16(loaded.AsSpan(huffman + index * 3), 0x8051);
            loaded[huffman + index * 3 + 2] = 1;
        }
        Put(basis + 64, 0x1040);
        EncodeRows(loaded.AsSpan(basis + 64, 144), 64, 2);
        uint headerChecksum = Crc32.HashToUInt32(new byte[4]) ^ 4;
        uint blockChecksum = Crc32.HashToUInt32(new byte[16]) ^ 16;
        EncodeWords(loaded.AsSpan(0x7800, 4), headerChecksum, 19);
        EncodeWords(loaded.AsSpan(0x7900, 4), headerChecksum ^ blockChecksum, 19);
        EncodeWords(loaded.AsSpan(seventh, 0x300), headerChecksum ^ blockChecksum ^ uint.MaxValue, 19);
        EncodeZeroSchedule(loaded.AsSpan(seventh, 0x300));
        EncodeWords(loaded.AsSpan(eighth, 0x600), headerChecksum ^ blockChecksum ^ eighthKey, 19);
        EncodeZeroSchedule(loaded.AsSpan(eighth, 0x600));
        EncodeWords(loaded.AsSpan(third, 0x200), 0, 19);
        EncodeWords(loaded.AsSpan(second, secondSize), 0, 21);
        EncodePayload(file, loaded, basis, anchor, loaded.Length - basis, fullPayload);
        return file;

        void Put(int address, uint value) => Endian.WriteUInt32(loaded.AsSpan(address), value);

        void Block(int address, uint target, uint length)
        {
            Put(address, target);
            Put(address + 4, length);
            Put(address + 8, target);
            Put(address + 12, length);
        }

        void PutBytecode(int address)
        {
            Span<byte> bytes = loaded.AsSpan(address, 10);
            new byte[] { 4, 0, 4, 0, 4, 0, 4, 0, 0xC3, 0x90 }.CopyTo(bytes);
            EncodeBytecode(bytes);
            loaded[address + 95] = (byte)bytes.Length;
        }
    }

    [Theory]
    [InlineData(true, false, false)]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, false, true)]
    public void RestoreExecutableDecodesAllFiveStagesAndRebuildsSections(bool marker, bool companion, bool dll)
    {
        const int basis = 0x2000;
        const int anchor = 0x2400;
        const int configuration = 0x2900;
        const int first = 0x6000;
        const int second = 0x8000;
        const int third = 0x19000;
        const int secondary = 0x1B000;
        const int fourth = 0x1D000;
        const int fifth = 0x20000;
        const int aes = 0x22000;
        const int huffman = 0x22300;
        const int sections = 0x22600;
        const int sectionData = 0x23000;
        const int secondDescriptor = first + 3600;
        const int checksumTable = secondDescriptor - 144;
        const uint zeroWordChecksum = 0x2144DF18;
        byte[] loaded = new byte[0x23000];
        byte[] file = CreateDll();
        Array.Resize(ref file, loaded.Length + 1);
        file.AsSpan(0x1000).Clear();
        Endian.WriteUInt16(file.AsSpan(0x80 + 22), dll ? (ushort)0x2002 : (ushort)2);
        Endian.WriteUInt32(file.AsSpan(0x80 + 80), (uint)loaded.Length);
        Put(configuration, basis);
        Put(configuration + 8, anchor - 0x200);
        Put(configuration + 120, first);
        Put(configuration + 124, 0x1200);
        Block(secondDescriptor, second, 0x10100, 0x2000);
        for (int index = 0; index < 4; index++)
        {
            Put(checksumTable + index * 8, 0x22100);
            Put(checksumTable + index * 8 + 4, 4);
        }
        Put(second + 9136, 1);
        Put(second + 9136 + 8, basis);
        Put(second + 9136 - 56, huffman);
        Put(second + 9136 - 24, aes);
        Put(second + 9136 - 16, aes);
        Block(secondDescriptor + 88, third, 4, 4);
        Block(secondDescriptor + 104, secondary, 4, 4);
        Block(secondDescriptor + 136, fourth, 4, 4);
        uint fifthLength = marker ? 8U : 0x500U;
        Block(secondDescriptor + 216, fifth, fifthLength, fifthLength);
        loaded[fourth + 3584] = 0xC3;
        if (marker)
        {
            Put(fifth, 0x40000000);
            Put(fifth + 4, 1);
            Put(fifth - 32, sections);
            loaded[fifth + 960] = 0xC3;
        }
        else
        {
            Put(fifth + 0x180, sections);
            Put(fifth + 0x200 - 0x58, 0x22800);
            Span<byte> bytecode = loaded.AsSpan(fifth + 0x200, 10);
            new byte[] { 4, 0, 4, 0, 4, 0, 4, 0, 0xC3, 0x90 }.CopyTo(bytecode);
            EncodeBytecode(bytecode);
            loaded[fifth + 0x200 + 95] = (byte)bytecode.Length;
        }
        Put(sections, sectionData - 4095);
        Put(sections + 4, 1);
        Put(sections + 8, 0x1004);
        Put(sections + 12, 3);
        for (int row = sections; row < sections + 48; row += 16)
        {
            EncodeRows(loaded.AsSpan(row, 16), (byte)row, 2);
        }
        for (int index = 0; index < 256; index++)
        {
            Endian.WriteUInt16(loaded.AsSpan(huffman + index * 3), 0x8058);
            loaded[huffman + index * 3 + 2] = 1;
        }
        int metadata = basis + (marker ? 64 : 32);
        Put(metadata, 0x1004);
        if (!marker)
        {
            Put(metadata + 24, 0x2300);
            Put(metadata + 28, 40);
            Put(0x2300 + 12, 0x2340);
            Put(0x2300 + 16, 0x2350);
            "TEST.DLL\0"u8.CopyTo(loaded.AsSpan(0x2340));
            Put(0x2350, 0x2360);
            "GetThing\0"u8.CopyTo(loaded.AsSpan(0x2362));
        }
        if (companion)
        {
            Put(metadata + 16, 0x1070);
            Put(metadata + 20, 4);
            Endian.WriteUInt32(file.AsSpan(0x80 + 208), 0x10A0);
            Endian.WriteUInt32(file.AsSpan(0x80 + 212), 40);
            "EXPT"u8.CopyTo(file.AsSpan(0x270));
            Endian.WriteUInt64(file.AsSpan(0x2A0), 0x10C8);
            Endian.WriteUInt64(file.AsSpan(0x2A8), 0x10CC);
            "TMPL"u8.CopyTo(file.AsSpan(0x2C8));
        }
        EncodeRows(loaded.AsSpan(metadata, 144), (byte)metadata, 2);
        EncodeWords(loaded.AsSpan(third, 4), 150500, 19);
        EncodeWords(loaded.AsSpan(secondary, 4), zeroWordChecksum, 19);
        EncodeWords(loaded.AsSpan(fourth, 4), zeroWordChecksum ^ uint.MaxValue, 19);
        Span<byte> fifthBytes = loaded.AsSpan(fifth, (int)fifthLength);
        EncodeWords(fifthBytes, 70300, 19);
        if (!marker)
        {
            EncodeZeroSchedule(fifthBytes);
        }
        EncodeWords(loaded.AsSpan(second, 0x10100), 0, 19);
        EncodeWords(loaded.AsSpan(first, 0x1200), 0, 21);
        EncodePayload(file, loaded, basis, anchor, loaded.Length - basis);

        BinaryData image = BinaryData.FromBytes(file);
        PeExecutableLoader report = PeInspector.InspectExecutableLoader(image);
        Assert.Equal(new PeExecutableLoader(configuration, first, second, third, fourth, fifth, marker), report);
        using MemoryStream output = new();
        List<StageProgress> progress = [];
        if (companion)
        {
            PeRestorer.Restore(BinaryData.FromBytes(file[..0x1020]), BinaryData.FromBytes(file[0x1000..]), output, progress.Add);
        }
        else
        {
            PeRestorer.Restore(image, output, progress.Add);
        }
        byte[] restored = output.ToArray();
        PeInspection pe = PeInspector.Inspect(BinaryData.FromBytes(restored));
        Assert.Equal(dll, pe.IsDll);
        Assert.DoesNotContain(progress, static item => item.Stage == "Restore Senbei PE32+ DLL");
        Assert.All(progress.GroupBy(static item => item.Stage), static group => Assert.Equal(group.Last().Total, group.Last().Current));
        Assert.Equal(0x1004U, pe.EntryPoint);
        Assert.Equal("XXX"u8.ToArray(), restored[0x1004..0x1007]);
        if (!marker)
        {
            Assert.Equal("test.dll\0"u8.ToArray(), restored[0x2340..0x2349]);
            Assert.Equal(0x2350U, Endian.ReadUInt32(restored.AsSpan(0x80 + 232)));
            Assert.Equal(16U, Endian.ReadUInt32(restored.AsSpan(0x80 + 236)));
        }
        if (companion)
        {
            Assert.Equal("EXPT"u8.ToArray(), restored[0x1070..0x1074]);
            Assert.Equal(0x10A0U, Endian.ReadUInt32(restored.AsSpan(0x80 + 208)));
            Assert.Equal("TMPL"u8.ToArray(), restored[0x10C8..0x10CC]);
        }

        void Put(int address, uint value) => Endian.WriteUInt32(loaded.AsSpan(address), value);

        void Block(int descriptor, uint address, uint stored, uint decoded)
        {
            Put(descriptor, address);
            Put(descriptor + 4, stored);
            Put(descriptor + 8, address);
            Put(descriptor + 12, decoded);
        }
    }

    [Fact]
    public void RestoreDetectsRequiredCompanionAndRejectsMismatchedHeader()
    {
        byte[] file = CreateDll();
        const int pe = 0x80;
        Endian.WriteUInt32(file.AsSpan(pe + 40), 0x1040);
        Endian.WriteUInt32(file.AsSpan(pe + 84), 0x200);
        Span<byte> entry = file.AsSpan(0x240, 63);
        entry[0] = 0xE8;
        Endian.WriteUInt32(entry[1..], 0x3B);
        entry[5] = 0xC3;
        for (int index = 0; index < 3; index++)
        {
            int offset = 6 + index * 8;
            entry[offset] = 0x6A;
            entry[offset + 1] = (byte)index;
            entry[offset + 2] = 0xE8;
            Endian.WriteUInt32(entry[(offset + 3)..], (uint)(0x40 - offset - 7));
            entry[offset + 7] = 0xC3;
        }
        entry[30] = 0x6A;
        entry[31] = 3;
        for (int index = 32; index <= 57; index += 5)
        {
            entry[index] = 0x68;
        }
        Endian.WriteUInt32(entry[48..], ~0x1040U);
        Endian.WriteUInt32(entry[53..], ~0x1000U);
        Endian.WriteUInt32(entry[58..], ~0x5F2EU);
        entry[62] = 0xC3;
        BinaryData input = BinaryData.FromBytes(file);
        Assert.True(PeInspector.RequiresCompanion(input));
        using MemoryStream output = new();
        Assert.Contains("required external", Assert.Throws<InvalidDataException>(() => PeRestorer.Restore(input, output)).Message);
        Assert.Contains(
            "does not match",
            Assert.Throws<InvalidDataException>(() => PeRestorer.Restore(input, BinaryData.FromBytes(new byte[32]), output)).Message
        );
        Assert.Empty(output.ToArray());
    }

    private static byte[] CreateDll()
    {
        const int pe = 0x80;
        const int section = pe + 24 + 240;
        const int payloadBase = 0x2000;
        const int anchor = 0x2400;
        const int payloadLength = 0xE000;
        const int sectionData = 0x10020;
        const int primary = 0x5000;
        const int secondary = 0x6000;
        const int blockTwo = 0x9200;
        const int blockThree = 0xA000;
        const int blockFour = 0xB000;
        const int table = 0xF500;
        const int huffman = 0xF000;
        const int aes = 0xF400;
        byte[] loaded = new byte[0x11000];
        byte[] file = new byte[0x10040];

        Endian.WriteUInt16(file, 0x5A4D);
        Endian.WriteUInt32(file.AsSpan(0x3C), pe);
        Endian.WriteUInt32(file.AsSpan(pe), 0x4550);
        Endian.WriteUInt16(file.AsSpan(pe + 4), 0x8664);
        Endian.WriteUInt16(file.AsSpan(pe + 6), 1);
        Endian.WriteUInt16(file.AsSpan(pe + 20), 240);
        Endian.WriteUInt16(file.AsSpan(pe + 22), 0x2002);
        Endian.WriteUInt16(file.AsSpan(pe + 24), 0x20B);
        Endian.WriteUInt32(file.AsSpan(pe + 80), (uint)loaded.Length);
        Endian.WriteUInt32(file.AsSpan(pe + 132), 16);
        ".text"u8.CopyTo(file.AsSpan(section));
        Endian.WriteUInt32(file.AsSpan(section + 8), 0x1000);
        Endian.WriteUInt32(file.AsSpan(section + 12), 0x1000);
        Endian.WriteUInt32(file.AsSpan(section + 16), 0x200);
        Endian.WriteUInt32(file.AsSpan(section + 20), 0x200);
        Endian.WriteUInt32(file.AsSpan(section + 36), 0x60000020);

        Put(payloadBase + 32, 0x1100);
        EncodeRows(loaded.AsSpan(payloadBase + 16, 656), (byte)((payloadBase + 16) & 0xFF), 2);
        Put(anchor + 5712, primary);
        Put(primary + 3632, secondary);
        Put(secondary + 9160, huffman);
        Put(secondary + 9168, huffman);
        Put(secondary + 9192, aes);
        Put(secondary + 9200, aes);
        Put(primary + 3712, 0x9000);
        Put(primary + 3728, blockTwo);
        Put(primary + 3760, blockThree);
        Put(primary + 3840, blockFour);
        Put(primary + 3488, 0x9000);
        Put(primary + 3492, 4);
        loaded[blockThree + 3200] = 0xC3;
        loaded[blockFour + 12400] = 0xC3;
        Put(blockFour + 11976, table);
        for (int index = 0; index < 256; index++)
        {
            Endian.WriteUInt16(loaded.AsSpan(huffman + index * 3), 0x8041);
            loaded[huffman + index * 3 + 2] = 1;
        }
        Put(table, sectionData - 4095);
        Put(table + 4, 1);
        Put(table + 8, 0x1100);
        Put(table + 12, 3);
        Put(table + 32, 0x1101);
        Put(table + 36, 1);
        for (int row = table; row < table + 64; row += 16)
        {
            EncodeRows(loaded.AsSpan(row, 16), (byte)row, 2);
        }

        EncodePayload(file, loaded, payloadBase, anchor, payloadLength);
        return file;

        void Put(int address, uint value) => Endian.WriteUInt32(loaded.AsSpan(address), value);
    }

    private static void EncodePayload(byte[] file, byte[] loaded, int basis, int anchor, int length, bool fullPayload = false)
    {
        int prefix = fullPayload ? length : anchor - basis + 8192;
        const uint seed = 0x12345678;
        uint[] header = [seed, 0x4E4E4F4B, 0, (uint)basis, 0x1000, (uint)length, (uint)anchor, 0];
        Endian.WriteUInt32(file.AsSpan(0x1000), seed);
        uint state = seed;
        for (uint index = 0; index < 7; index++)
        {
            uint cell = state ^ header[index + 1];
            Endian.WriteUInt32(file.AsSpan(0x1004 + (int)index * 4), cell);
            state = unchecked(index * index ^ (state + cell - index));
        }
        loaded.AsSpan(basis, length).CopyTo(file.AsSpan(0x2000));
        state = unchecked(seed + ~(uint)prefix);
        for (uint index = 0; index < prefix / 4; index++)
        {
            Span<byte> word = file.AsSpan(0x2000 + (int)index * 4);
            uint cell = state ^ Endian.ReadUInt32(word);
            Endian.WriteUInt32(word, cell);
            state = unchecked(index * index ^ (state + cell + index));
        }
    }

    private static void EncodeWords(Span<byte> data, uint key, int rotation)
    {
        for (uint index = 0; index < data.Length / 4; index++)
        {
            Span<byte> word = data[((int)index * 4)..];
            uint value = unchecked(Endian.ReadUInt32(word) + index);
            Endian.WriteUInt32(word, BitOperations.RotateLeft(value, rotation) ^ key);
            key = unchecked(key + index);
        }
    }

    private static void EncodeBytecode(Span<byte> bytes)
    {
        int state = 1;
        for (int index = 0; index < bytes.Length; index++)
        {
            for (int bit = 0; bit < 8; bit++)
            {
                bytes[index] ^= (byte)((state & 1) << bit);
                state *= 2;
                if (state >= 0x8000)
                {
                    state ^= 0x8003;
                }
            }
        }
    }

    private static void EncodeZeroSchedule(Span<byte> bytes)
    {
        byte[] substitution = Convert.FromHexString(
            "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
                + "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
                + "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
                + "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
                + "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
                + "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
                + "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
                + "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
        );
        Span<byte> previous = stackalloc byte[16];
        previous.Clear();
        Span<byte> scrambled = stackalloc byte[16];
        for (int offset = 0; offset < bytes.Length; offset += 16)
        {
            Span<byte> block = bytes.Slice(offset, 16);
            for (int column = 0; column < 4; column++)
            {
                for (int row = 0; row < 4; row++)
                {
                    int index = column * 4 + row;
                    scrambled[((column - row) & 3) * 4 + row] = substitution[block[index] ^ previous[index]];
                }
            }
            scrambled.CopyTo(block);
            scrambled.CopyTo(previous);
        }
    }

    private static void EncodeRows(Span<byte> bytes, byte basis, int rotation)
    {
        unchecked
        {
            for (int index = 0; index < bytes.Length; index++, basis++)
            {
                byte value = RotateRight(bytes[index], rotation);
                value = RotateRight((byte)(value ^ basis), rotation);
                bytes[index] = RotateRight((byte)(value ^ (basis + 1)), rotation);
            }
        }

        static byte RotateRight(byte value, int bits) => (byte)BitOperations.RotateRight(0x01010101U * value, bits);
    }
}
