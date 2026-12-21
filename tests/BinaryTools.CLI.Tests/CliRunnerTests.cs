using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.CLI.Tests;

public sealed class CliRunnerTests
{
    private static readonly int[] AceMetadataFields =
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

    [Fact]
    public void DiscoversAllProvidersForUnifiedDispatch()
    {
        Assert.Equal(
            new[] { "ace-android", "ace-windows", "nprotect", "senbei" },
            UnpackerCatalog.Discover().Select(static unpacker => unpacker.Name)
        );
    }

    [Theory]
    [InlineData("ace-android", 1)]
    [InlineData("ace-windows", 0)]
    [InlineData("nprotect", 2)]
    [InlineData("senbei", 0)]
    public void RunsOnlySelectedToolAndIgnoresSubdirectories(string tool, int restoredCount)
    {
        using TempDirectory temp = new();
        byte[] acePlain = CreateAcePlainMetadata(0x400);
        byte[] nprotectPlain = [0xaf, 0x1b, 0xb1, 0xfa, 24, 0, 0, 0];
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "ace-metadata.dat"), EncryptAceMetadata(acePlain, 0xa5c37b19));
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "libtprt.so"), CreateAceLoader(0xa5c37b19));
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "global-metadata.dat"), CreateNProtectMetadata(nprotectPlain, false));
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "renamed.aei"), CreateNProtectMetadata(nprotectPlain, false));
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "plain", "global-metadata.dat"), nprotectPlain);
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "notes.i64"), "AEI"u8.ToArray());
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "nested", "renamed.aei"), CreateNProtectMetadata(nprotectPlain, false));
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "nested", "libtprt.so"), [1, 2, 3]);
        byte[] senbei = new byte[0x2000];
        Endian.WriteUInt16(senbei, 0x5a4d);
        Endian.WriteUInt32(senbei.AsSpan(60), 0x80);
        Endian.WriteUInt32(senbei.AsSpan(0x80), 0x4550);
        Endian.WriteUInt32(senbei.AsSpan(4096), 0x4e4e4f4b);
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "nested", "broken.dll"), senbei);
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "unpack", "ignored", "global-metadata.dat"), "AEI"u8.ToArray());
        (int code, string stdout, string stderr) = Invoke(tool, temp.Root, "--json", "-q");
        Assert.Equal(0, code);
        Assert.Equal(string.Empty, stderr);
        string outputRoot = Path.Combine(temp.Root, "unpack");
        if (tool == "ace-android")
        {
            Assert.Equal(acePlain, StorageFile.ReadAllBytes(Path.Combine(outputRoot, "ace-metadata.dat")));
        }
        else if (tool == "nprotect")
        {
            Assert.Equal(nprotectPlain, StorageFile.ReadAllBytes(Path.Combine(outputRoot, "global-metadata.dat")));
            Assert.Equal(nprotectPlain, StorageFile.ReadAllBytes(Path.Combine(outputRoot, "renamed.aei")));
        }
        using JsonDocument json = JsonDocument.Parse(stdout);
        Assert.True(json.RootElement.GetProperty("succeeded").GetBoolean());
        JsonElement result = Assert.Single(json.RootElement.GetProperty("results").EnumerateArray());
        Assert.Equal(tool, result.GetProperty("name").GetString());
        Assert.Equal(restoredCount, result.GetProperty("files").GetArrayLength());
        Assert.Equal(restoredCount, Directory.GetFiles(outputRoot).Length);
        Assert.False(Directory.Exists(Path.Combine(outputRoot, "nested")));
        Assert.False(Directory.Exists(Path.Combine(outputRoot, "plain")));
        Assert.False(File.Exists(Path.Combine(outputRoot, "notes.i64")));
        Assert.Equal(0, Invoke(tool, temp.Root, "-q").ExitCode);
    }

    [Fact]
    public void ContinuesAfterFailureAndReportsCauseAndStack()
    {
        using TempDirectory temp = new();
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "bad-metadata.dat"), "AEI"u8.ToArray());
        byte[] plain = [0xaf, 0x1b, 0xb1, 0xfa, 24, 0, 0, 0];
        AtomicFileWriter.WriteBytes(Path.Combine(temp.Root, "good-metadata.dat"), CreateNProtectMetadata(plain, false));
        (int code, string stdout, string stderr) = Invoke("nprotect", temp.Root, "--json", "-q");
        Assert.Equal(1, code);
        Assert.Contains("bad", stderr, StringComparison.Ordinal);
        Assert.Contains("   at ", stderr, StringComparison.Ordinal);
        Assert.Equal(plain, StorageFile.ReadAllBytes(Path.Combine(temp.Root, "unpack", "good-metadata.dat")));
        using JsonDocument json = JsonDocument.Parse(stdout);
        Assert.False(json.RootElement.GetProperty("succeeded").GetBoolean());
    }

    [Fact]
    public void RejectsFilesAndPropagatesCancellationAndRestoresWorkers()
    {
        using TempDirectory temp = new();
        string file = Path.Combine(temp.Root, "file.dll");
        AtomicFileWriter.WriteBytes(file, [1, 2, 3]);
        Assert.Equal(2, Invoke("nprotect", file).ExitCode);
        Assert.Equal(2, Invoke(temp.Root).ExitCode);
        int previous = ParallelWork.WorkerCount;
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();
        Assert.Equal(130, InvokeWithToken(cancellation.Token, "nprotect", temp.Root, "-j", "2").ExitCode);
        Assert.Equal(previous, ParallelWork.WorkerCount);
        Assert.Equal(0, Invoke("--help").ExitCode);
    }

    [Fact]
    public void MissingDirectoryReportsRuntimeFailure()
    {
        using TempDirectory temp = new();
        (int code, string stdout, string stderr) = Invoke("nprotect", Path.Combine(temp.Root, "missing"));
        Assert.Equal(1, code);
        Assert.Empty(stdout);
        Assert.Contains("does not exist", stderr, StringComparison.Ordinal);
    }

    private static (int ExitCode, string Stdout, string Stderr) Invoke(params string[] args) => InvokeWithToken(CancellationToken.None, args);

    private static (int ExitCode, string Stdout, string Stderr) InvokeWithToken(CancellationToken token, params string[] args)
    {
        using StringWriter stdout = new();
        using StringWriter stderr = new();
        int code = CliRunner.Run(args, stdout, stderr, isErrorInteractive: false, token);
        return (code, stdout.ToString(), stderr.ToString());
    }

    private static byte[] CreateAcePlainMetadata(int size)
    {
        byte[] bytes = new byte[size];
        for (int i = 0; i < size; i++)
        {
            bytes[i] = (byte)((i * 37) + 11);
        }
        Endian.WriteUInt32(bytes, 0xfab11baf);
        Endian.WriteUInt32(bytes.AsSpan(4), 24);
        foreach (int offset in AceMetadataFields)
        {
            Endian.WriteUInt32(bytes.AsSpan(offset), (uint)(0x108 + offset));
        }
        return bytes;
    }

    private static byte[] EncryptAceMetadata(byte[] plain, uint seed)
    {
        byte[] bytes = (byte[])plain.Clone();
        byte xor = (byte)(seed >> 16);
        xor = xor == 0 ? (byte)0x87 : xor;
        Endian.WriteUInt32(bytes, 0x12724394);
        bytes[5] = 0x4b;
        bytes[6] = 0x9e;
        bytes[7] = 0xec;
        for (int i = 8; i < bytes.Length; i++)
        {
            bytes[i] ^= xor;
        }
        return bytes;
    }

    private static byte[] CreateAceLoader(uint seed)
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

    private static byte[] CreateNProtectMetadata(byte[] plain, bool compressed)
    {
        byte[] key = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        byte[] packed = [.. plain];
        Array.Resize(ref packed, (packed.Length + 15) & ~15);
        byte[] input = new byte[31 + packed.Length];
        "AEI"u8.CopyTo(input);
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(3), (uint)plain.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(7), (uint)packed.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(11), compressed ? (uint)plain.Length : 0);
        byte[] wrapper = [0xB5, 0xC8, 0xC2, 0xCB, 0x9A, 0xA6, 0xF6, 0xE6, 0x8D, 0xCC, 0xD1, 0x79, 0xE1, 0x7B, 0x91, 0xA8];
        EncryptAesEcb(key, wrapper).CopyTo(input, 15);
        EncryptAesEcb(packed, key).CopyTo(input, 31);
        return input;
    }

    private static byte[] EncryptAesEcb(byte[] data, byte[] key)
    {
        using Aes aes = Aes.Create();
        aes.Key = key;
        return aes.EncryptEcb(data, PaddingMode.None);
    }

    private sealed class TempDirectory : IDisposable
    {
        internal string Root { get; }

        internal TempDirectory()
        {
            Root = Path.Combine(Path.GetTempPath(), "BinaryTools.CLI.Tests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Root);
        }

        public void Dispose()
        {
            if (Directory.Exists(Root))
            {
                Directory.Delete(Root, recursive: true);
            }
        }
    }
}
