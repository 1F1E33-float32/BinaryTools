using System.Text;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.Senbei.Tests;

public sealed class WindowsMetadataTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ExecutesNativeDecoderAndPreservesViewsAfterHandlesClose(bool subtract)
    {
        byte[] metadata = Metadata();
        byte[] encrypted = [.. metadata.Select(value => subtract ? unchecked((byte)(value + 73)) : (byte)(value ^ 73))];
        byte[] original = [.. encrypted];
        byte[] image = Image(encrypted.Length, subtract);
        using MemoryStream output = new();
        Assert.True(MetadataRestorer.TryRestoreWindowsMetadata(BinaryData.FromBytes(image), BinaryData.FromBytes(encrypted), output));
        Assert.Equal(metadata, output.ToArray());
        Assert.Equal(original, encrypted);
    }

    [Fact]
    public void RejectsUnalignedViewAndDoesNotPublishOutput()
    {
        using MemoryStream output = new();
        Assert.False(
            MetadataRestorer.TryRestoreWindowsMetadata(
                BinaryData.FromBytes(Image(512, false, unaligned: true)),
                BinaryData.FromBytes(Metadata()),
                output
            )
        );
        Assert.Empty(output.ToArray());
    }

    [Fact]
    public void RejectsInvalidDecodedTablesWithoutPublishingOutput()
    {
        byte[] metadata = Metadata();
        Endian.WriteUInt32(metadata.AsSpan(0x30), uint.MaxValue);
        Endian.WriteUInt32(metadata.AsSpan(0x34), 36);
        byte[] encrypted = [.. metadata.Select(static value => (byte)(value ^ 73))];
        using MemoryStream output = new();
        Assert.Throws<InvalidDataException>(() =>
            MetadataRestorer.TryRestoreWindowsMetadata(BinaryData.FromBytes(Image(encrypted.Length, false)), BinaryData.FromBytes(encrypted), output)
        );
        Assert.Empty(output.ToArray());
    }

    [Fact]
    public void CancelsDuringNativeExecution()
    {
        using CancellationTokenSource cancellation = new();
        using MemoryStream output = new();
        Assert.Throws<OperationCanceledException>(() =>
            MetadataRestorer.TryRestoreWindowsMetadata(
                BinaryData.FromBytes(Image(512, false, infinite: true)),
                BinaryData.FromBytes(Metadata()),
                output,
                progress =>
                {
                    if (progress.Stage == "Emulate Senbei metadata loader")
                    {
                        cancellation.CancelAfter(20);
                    }
                },
                cancellation.Token
            )
        );
        Assert.Empty(output.ToArray());
    }

    [Fact]
    public void ReadsExternalMetadataThroughNativeFileIo()
    {
        byte[] metadata = Metadata();
        byte[] encrypted = [.. metadata.Select(static value => (byte)(value ^ 73))];
        using MemoryStream output = new();
        Assert.True(
            MetadataRestorer.TryRestoreWindowsMetadata(
                BinaryData.FromBytes(Image(encrypted.Length, false, readFile: true)),
                BinaryData.FromBytes(encrypted),
                output
            )
        );
        Assert.Equal(metadata, output.ToArray());
    }

    [Fact]
    public void ReportsUnsupportedApiWithItsName()
    {
        byte[] image = Image(512, false);
        Encoding.ASCII.GetBytes("MissingApi\0").CopyTo(image, Offset(0x2700) + 2);
        using MemoryStream output = new();
        InvalidDataException error = Assert.Throws<InvalidDataException>(() =>
            MetadataRestorer.TryRestoreWindowsMetadata(BinaryData.FromBytes(image), BinaryData.FromBytes(Metadata()), output)
        );
        Assert.Contains("MissingApi", error.ToString(), StringComparison.Ordinal);
        Assert.Empty(output.ToArray());
    }

    private static byte[] Metadata()
    {
        byte[] bytes = new byte[512];
        Endian.WriteUInt32(bytes, 0xFAB11BAF);
        Endian.WriteUInt32(bytes.AsSpan(4), 31);
        return bytes;
    }

    private static int Offset(int rva) => rva - 0xE00;

    private static byte[] Image(int length, bool subtract, bool unaligned = false, bool infinite = false, bool readFile = false)
    {
        const ulong imageBase = 0x180000000;
        byte[] image = new byte[0x3200];
        Endian.WriteUInt16(image, 0x5A4D);
        U32(0x3C, 0x80);
        U32(0x80, 0x4550);
        Endian.WriteUInt16(image.AsSpan(0x84), 0x8664);
        Endian.WriteUInt16(image.AsSpan(0x86), 1);
        Endian.WriteUInt16(image.AsSpan(0x94), 240);
        Endian.WriteUInt16(image.AsSpan(0x98), 0x20B);
        Endian.WriteUInt64(image.AsSpan(0xB0), imageBase);
        U32(0xD0, 0x4000);
        U32(0xD4, 0x200);
        U32(0x104, 16);
        U32(0x110, 0x2000);
        U32(0x114, 40);
        U32(0x120, 0x2200);
        U32(0x124, 12);
        U32(0x150, 0x2300);
        U32(0x154, 40);
        Endian.WriteUInt64(image.AsSpan(Offset(0x2300)), imageBase + 0x2380);
        Endian.WriteUInt64(image.AsSpan(Offset(0x2308)), imageBase + 0x2384);
        Endian.WriteUInt64(image.AsSpan(Offset(0x2310)), imageBase + 0x2458);
        U32(Offset(0x2320), 16);
        image[Offset(0x2380)] = 0x5A;
        U32(0x190, 0x3000);
        U32(0x194, 0x1000);
        U32(0x198, 0x3000);
        U32(0x19C, 0x200);
        U32(0x1AC, 0xE0000020);
        U32(Offset(0x2000), 0x2600);
        U32(Offset(0x2000) + 12, 0x2480);
        U32(Offset(0x2000) + 16, 0x2500);
        Encoding.ASCII.GetBytes("kernel32.dll\0").CopyTo(image, Offset(0x2480));
        Encoding.ASCII.GetBytes("Metadata\0global-metadata.dat\0").CopyTo(image, Offset(0x2400));
        string[] imports =
        [
            "GetFileSize",
            "CreateFileA",
            "CreateFileMappingW",
            "MapViewOfFile",
            "CloseHandle",
            "GetLastError",
            "GetProcessHeap",
            "HeapAlloc",
            "ReadFile",
            "SetFilePointerEx",
        ];
        for (int index = 0; index < imports.Length; index++)
        {
            Endian.WriteUInt64(image.AsSpan(Offset(0x2600) + index * 8), (ulong)(0x2700 + index * 64));
            Encoding.ASCII.GetBytes(imports[index] + '\0').CopyTo(image, Offset(0x2700 + index * 64) + 2);
        }
        List<byte> code = [0x53, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x40];
        List<int> failures = [];
        Emit(0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0, 0x48, 0x8B, 0, 0x80, 0x38, 0x5A);
        FailIf(0x85);
        Emit(0x48, 0x8D, 0x0D);
        I32(0x2400 - (0x1000 + code.Count + 4));
        Emit(0x48, 0x83, 0xC1, 9);
        Register(1, 0x80000000);
        Register(2, 1);
        Register(3, 0);
        StackArgument(0x20, -1);
        Emit(0xC7, 0x44, 0x24, 0x20);
        I32(3);
        StackArgument(0x28, 0);
        StackArgument(0x30, 0);
        Call(1);
        Emit(0x48, 0x89, 0xC6, 0x48, 0x89, 0xF1);
        Register(1, 0);
        Call(0);
        Emit(0x89, 0xC3);
        if (readFile)
        {
            Emit(0x48, 0x8B, 0x0D);
            I32(0x2450 - (0x1000 + code.Count + 4));
            Register(1, 0);
            Register(2, (ulong)length);
            Call(7);
            Emit(0x48, 0x89, 0xC7, 0x48, 0x89, 0xF1);
            Register(1, 16);
            Register(2, 0);
            Register(3, 2);
            Call(9);
            ReadFile(16);
            Emit(0x83, 0x7C, 0x24, 0x38, 0);
            FailIf(0x85);
            Emit(0x48, 0x89, 0xF1);
            Register(1, 0);
            Register(2, 0);
            Register(3, 0);
            Call(9);
            ReadFile((ulong)length);
            Emit(0x39, 0x5C, 0x24, 0x38);
            FailIf(0x85);
            Emit(0x48, 0x89, 0xF1);
            Call(4);
            Emit(0x48, 0x89, 0xFE);
        }
        else
        {
            Emit(0x48, 0x89, 0xF1);
            Register(1, 0);
            Register(2, 8);
            Register(3, 0);
            StackArgument(0x20, 0);
            StackArgument(0x28, 0);
            Call(2);
            Emit(0x48, 0x89, 0xC7, 0x48, 0x89, 0xF1);
            Call(4);
            Emit(0x48, 0x89, 0xF9);
            Register(1, 1);
            Register(2, 0);
            Register(3, unaligned ? 1UL : 0UL);
            StackArgument(0x20, 0);
            Call(3);
            Emit(0x48, 0x85, 0xC0);
            FailIf(0x84);
            Emit(0x48, 0x89, 0xC6, 0x48, 0x89, 0xF9);
            Call(4);
            Emit(0x48, 0x89, 0xF9);
            Call(4);
            Emit(0x85, 0xC0);
            FailIf(0x85);
            Call(5);
            Emit(0x83, 0xF8, 6);
            FailIf(0x85);
        }
        if (infinite)
        {
            Emit(0xEB, 0xFE);
        }
        Emit(0x89, 0xD9);
        int loop = code.Count;
        Emit(0xFF, 0xC9, 0x80, subtract ? (byte)0x2C : (byte)0x34, 0x0E, 73, 0x85, 0xC9, 0x75);
        code.Add(unchecked((byte)(loop - code.Count - 1)));
        Emit(0x48, 0x89, 0xF0, 0xEB, 2);
        int failure = code.Count;
        Emit(0x31, 0xC0, 0x48, 0x83, 0xC4, 0x40, 0x5F, 0x5E, 0x5B, 0xC3);
        byte[] native = [.. code];
        foreach (int position in failures)
        {
            Endian.WriteUInt32(native.AsSpan(position), (uint)(failure - position - 4));
        }
        native.CopyTo(image, Offset(0x1000));
        byte[] heapInitializer = new byte[24];
        new byte[] { 0xFF, 0x15 }.CopyTo(heapInitializer, 0);
        Endian.WriteUInt32(heapInitializer.AsSpan(2), 0x2500 + 6 * 8 - 0x1806);
        new byte[] { 0x48, 0x85, 0xC0, 0x48, 0x89, 0x05 }.CopyTo(heapInitializer, 6);
        Endian.WriteUInt32(heapInitializer.AsSpan(12), 0x2450 - 0x1810);
        heapInitializer[16] = 0xC3;
        heapInitializer.CopyTo(image, Offset(0x1800));
        U32(Offset(0x2200), 0x1000);
        U32(Offset(0x2200) + 4, (uint)(0x1000 + native.Length));
        return image;

        void U32(int offset, uint value) => Endian.WriteUInt32(image.AsSpan(offset), value);
        void Emit(params byte[] bytes) => code.AddRange(bytes);
        void I32(int value) => code.AddRange(BitConverter.GetBytes(value));
        void Register(int register, ulong value)
        {
            Emit(
                register < 2 ? (byte)0x48 : (byte)0x49,
                (byte)(
                    register switch
                    {
                        0 => 0xB9,
                        1 => 0xBA,
                        2 => 0xB8,
                        _ => 0xB9,
                    }
                )
            );
            code.AddRange(BitConverter.GetBytes(value));
        }
        void StackArgument(byte displacement, int value)
        {
            Emit(0x48, 0xC7, 0x44, 0x24, displacement);
            I32(value);
        }
        void Call(int index)
        {
            Emit(0xFF, 0x15);
            I32(0x2500 + index * 8 - (0x1000 + code.Count + 4));
        }
        void FailIf(byte condition)
        {
            Emit(0x0F, condition);
            failures.Add(code.Count);
            I32(0);
        }
        void ReadFile(ulong count)
        {
            Emit(0x48, 0x89, 0xF1, 0x48, 0x89, 0xFA);
            Register(2, count);
            Emit(0x4C, 0x8D, 0x4C, 0x24, 0x38);
            StackArgument(0x20, 0);
            Call(8);
        }
    }
}
