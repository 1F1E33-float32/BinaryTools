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
    public void GlobalAndToolHelpWriteOnlyToStdoutAndExitZero()
    {
        (int code, string stdout, string stderr) = Invoke("--help");
        Assert.Equal(0, code);
        Assert.Contains("ace-android", stdout, StringComparison.Ordinal);
        Assert.Contains("ace-windows", stdout, StringComparison.Ordinal);
        Assert.Contains("nprotect", stdout, StringComparison.Ordinal);
        Assert.Contains("senbei", stdout, StringComparison.Ordinal);
        Assert.Equal(string.Empty, stderr);

        (int toolCode, string toolStdout, string toolStderr) = Invoke("senbei", "--help");
        Assert.Equal(0, toolCode);
        Assert.Contains("--inspect", toolStdout, StringComparison.Ordinal);
        Assert.Equal(string.Empty, toolStderr);
    }

    [Fact]
    public void ArgumentErrorWritesHintToStderrAndExitsTwo()
    {
        (int code, string stdout, string stderr) = Invoke("ace-android", "--bogus");
        Assert.Equal(2, code);
        Assert.Equal(string.Empty, stdout);
        Assert.Contains("Error:", stderr, StringComparison.Ordinal);
        Assert.Contains("--help", stderr, StringComparison.Ordinal);
    }

    [Fact]
    public void RuntimeFailureWritesConciseHeadlineAndFullStackTraceToStderrAndExitsOne()
    {
        string missing = Path.Combine(Path.GetTempPath(), "BinaryTools.CLI.Tests", Guid.NewGuid().ToString("N"), "does-not-exist.bin");
        (int code, string stdout, string stderr) = Invoke("senbei", missing);
        Assert.Equal(1, code);
        Assert.Equal(string.Empty, stdout);
        Assert.Contains("Error:", stderr, StringComparison.Ordinal);
        Assert.Contains(nameof(FileNotFoundException), stderr, StringComparison.Ordinal);
        Assert.Contains("   at ", stderr, StringComparison.Ordinal);
    }

    [Fact]
    public void CancellationExits130AndWritesCancelledToStderr()
    {
        using TempDirectory temp = new();
        string input = Path.Combine(temp.Root, "global-metadata.dat");
        AtomicFileWriter.WriteBytes(input, CreateNProtectMetadata([0xAF, 0x1B, 0xB1, 0xFA], compressed: false));
        using CancellationTokenSource cts = new();
        cts.Cancel();

        (int code, string stdout, string stderr) = InvokeWithToken(cts.Token, "nprotect", input);
        Assert.Equal(130, code);
        Assert.Equal(string.Empty, stdout);
        Assert.Contains("Cancelled.", stderr, StringComparison.Ordinal);
    }

    [Fact]
    public void AceAndroidSingleFileAndDirectoryRestoreMetadataAndEmitCleanJson()
    {
        using TempDirectory temp = new();
        const uint seed = 0xa5c37b19U;
        byte[] plain = CreateAcePlainMetadata(0x400);
        byte[] encrypted = EncryptAceMetadata(plain, seed);
        byte[] loader = CreateAceLoader(seed);

        string singleInput = Path.Combine(temp.Root, "single", "global-metadata.dat");
        string singleLoader = Path.Combine(temp.Root, "single", "libtprt.so");
        string singleOutput = Path.Combine(temp.Root, "single-out", "restored.dat");
        AtomicFileWriter.WriteBytes(singleInput, encrypted);
        AtomicFileWriter.WriteBytes(singleLoader, loader);

        (int singleCode, string singleStdout, string singleStderr) = Invoke(
            "ace-android",
            singleInput,
            "-l",
            singleLoader,
            "-o",
            singleOutput,
            "--json"
        );
        Assert.Equal(0, singleCode);
        Assert.Equal(plain, StorageFile.ReadAllBytes(singleOutput));
        Assert.Contains("[Restore ACE metadata]", singleStderr, StringComparison.Ordinal);
        using (JsonDocument doc = JsonDocument.Parse(singleStdout))
        {
            Assert.Equal("ace-android", doc.RootElement.GetProperty("tool").GetString());
            Assert.True(doc.RootElement.GetProperty("succeeded").GetBoolean());
            Assert.Equal(1, doc.RootElement.GetProperty("files").GetArrayLength());
            Assert.Equal("metadata", doc.RootElement.GetProperty("files")[0].GetProperty("kind").GetString());
        }

        string batchRoot = Path.Combine(temp.Root, "batch");
        string nestedMetadata = Path.Combine(batchRoot, "assets", "global-metadata.dat");
        string batchLoader = Path.Combine(batchRoot, "libtprt.so");
        string ignoredIda = Path.Combine(batchRoot, "assets", "notes.i64");
        AtomicFileWriter.WriteBytes(nestedMetadata, encrypted);
        AtomicFileWriter.WriteBytes(batchLoader, loader);
        AtomicFileWriter.WriteBytes(ignoredIda, encrypted);

        (int batchCode, string batchStdout, string _) = Invoke("ace-android", batchRoot, "--json", "-q");
        Assert.Equal(0, batchCode);
        string expectedBatchOutput = Path.Combine(batchRoot, "unpack", "assets", "global-metadata.dat");
        Assert.Equal(plain, StorageFile.ReadAllBytes(expectedBatchOutput));
        Assert.False(File.Exists(Path.Combine(batchRoot, "unpack", "assets", "notes.i64")));
        using (JsonDocument doc = JsonDocument.Parse(batchStdout))
        {
            Assert.True(doc.RootElement.GetProperty("succeeded").GetBoolean());
            Assert.Equal(1, doc.RootElement.GetProperty("files").GetArrayLength());
        }

        // Re-running on the same directory must skip unpack/ and succeed cleanly.
        (int rerunCode, _, _) = Invoke("ace-android", batchRoot, "-q");
        Assert.Equal(0, rerunCode);
    }

    [Fact]
    public void AceAndroidValidatesSingleFileVsDirectoryLoaderOptionAndReportsCorruptFile()
    {
        using TempDirectory temp = new();
        string file = Path.Combine(temp.Root, "module.so");
        string loader = Path.Combine(temp.Root, "libtprt.so");
        AtomicFileWriter.WriteBytes(file, [1, 2, 3, 4]);
        AtomicFileWriter.WriteBytes(loader, [5, 6, 7, 8]);

        (int missingLoaderCode, _, string missingLoaderErr) = Invoke("ace-android", file);
        Assert.Equal(2, missingLoaderCode);
        Assert.Contains("--loader", missingLoaderErr, StringComparison.Ordinal);

        (int dirLoaderCode, _, string dirLoaderErr) = Invoke("ace-android", temp.Root, "-l", loader);
        Assert.Equal(2, dirLoaderCode);
        Assert.Contains("--loader", dirLoaderErr, StringComparison.Ordinal);

        (int corruptCode, string corruptOut, string corruptErr) = Invoke("ace-android", file, "-l", loader);
        Assert.Equal(1, corruptCode);
        Assert.Equal(string.Empty, corruptOut);
        Assert.Contains("Error:", corruptErr, StringComparison.Ordinal);
        Assert.Contains("   at ", corruptErr, StringComparison.Ordinal);
    }

    [Fact]
    public void AceAndroidDirectoryReportsMissingAndAmbiguousLoaders()
    {
        using TempDirectory temp = new();
        byte[] encrypted = EncryptAceMetadata(CreateAcePlainMetadata(0x400), 0xa5c37b19U);
        string noLoaderDir = Path.Combine(temp.Root, "no-loader");
        AtomicFileWriter.WriteBytes(Path.Combine(noLoaderDir, "global-metadata.dat"), encrypted);

        (int missingCode, string missingOut, string missingErr) = Invoke("ace-android", noLoaderDir, "--json", "-q");
        Assert.Equal(1, missingCode);
        Assert.Contains("   at ", missingErr, StringComparison.Ordinal);
        using (JsonDocument doc = JsonDocument.Parse(missingOut))
        {
            Assert.False(doc.RootElement.GetProperty("succeeded").GetBoolean());
            Assert.Equal(1, doc.RootElement.GetProperty("failures").GetArrayLength());
        }

        string ambiguousDir = Path.Combine(temp.Root, "ambiguous");
        byte[] loaderBytes = CreateAceLoader(0xa5c37b19U);
        AtomicFileWriter.WriteBytes(Path.Combine(ambiguousDir, "global-metadata.dat"), encrypted);
        AtomicFileWriter.WriteBytes(Path.Combine(ambiguousDir, "libtprt.so"), loaderBytes);
        AtomicFileWriter.WriteBytes(Path.Combine(ambiguousDir, "libanort.so"), loaderBytes);

        (int ambiguousCode, string ambiguousOut, _) = Invoke("ace-android", ambiguousDir, "-q");
        Assert.Equal(1, ambiguousCode);
        Assert.Contains("FAILED", ambiguousOut, StringComparison.Ordinal);
        Assert.Contains("Ambiguous protection loaders", ambiguousOut, StringComparison.Ordinal);
    }

    [Fact]
    public void AceWindowsValidatesOptionsAndDirectoryPairingAndReportsErrorsWithStackTrace()
    {
        using TempDirectory temp = new();
        string emptyDir = Path.Combine(temp.Root, "empty");
        Directory.CreateDirectory(emptyDir);
        (int zeroPairsCode, string zeroOut, string zeroErr) = Invoke("ace-windows", emptyDir);
        Assert.Equal(1, zeroPairsCode);
        Assert.Equal(string.Empty, zeroOut);
        Assert.Contains("No matching '<name>.exe' and '<name>Base.dll' pair", zeroErr, StringComparison.Ordinal);
        Assert.Contains("   at ", zeroErr, StringComparison.Ordinal);

        string multiDir = Path.Combine(temp.Root, "multi");
        AtomicFileWriter.WriteBytes(Path.Combine(multiDir, "a.exe"), [0x4D, 0x5A]);
        AtomicFileWriter.WriteBytes(Path.Combine(multiDir, "aBase.dll"), [0x4D, 0x5A]);
        AtomicFileWriter.WriteBytes(Path.Combine(multiDir, "b.exe"), [0x4D, 0x5A]);
        AtomicFileWriter.WriteBytes(Path.Combine(multiDir, "bBase.dll"), [0x4D, 0x5A]);
        (int multiPairsCode, _, string multiErr) = Invoke("ace-windows", multiDir);
        Assert.Equal(1, multiPairsCode);
        Assert.Contains("Multiple matching", multiErr, StringComparison.Ordinal);
        Assert.Contains("   at ", multiErr, StringComparison.Ordinal);

        string exe = Path.Combine(multiDir, "a.exe");
        string protector = Path.Combine(multiDir, "aBase.dll");
        (int missingProtectorCode, _, string missingProtectorErr) = Invoke("ace-windows", exe);
        Assert.Equal(2, missingProtectorCode);
        Assert.Contains("--protector", missingProtectorErr, StringComparison.Ordinal);

        (int dirProtectorCode, _, string dirProtectorErr) = Invoke("ace-windows", multiDir, "-p", protector);
        Assert.Equal(2, dirProtectorCode);
        Assert.Contains("--protector", dirProtectorErr, StringComparison.Ordinal);

        (int corruptPeCode, string corruptPeOut, string corruptPeErr) = Invoke("ace-windows", exe, "-p", protector);
        Assert.Equal(1, corruptPeCode);
        Assert.Equal(string.Empty, corruptPeOut);
        Assert.Contains("Error:", corruptPeErr, StringComparison.Ordinal);
        Assert.Contains("   at ", corruptPeErr, StringComparison.Ordinal);
    }

    [Fact]
    public void NProtectRestoresSingleFileAndDirectoryAndReportsPartialBatchFailures()
    {
        using TempDirectory temp = new();
        byte[] plain = [0xAF, 0x1B, 0xB1, 0xFA, 0x24, 0, 0, 0];
        byte[] protectedMetadata = CreateNProtectMetadata(plain, compressed: false);

        string customFile = Path.Combine(temp.Root, "custom.aei");
        AtomicFileWriter.WriteBytes(customFile, protectedMetadata);

        (int unknownKindCode, _, string unknownKindErr) = Invoke("nprotect", customFile);
        Assert.Equal(2, unknownKindCode);
        Assert.Contains("--kind", unknownKindErr, StringComparison.Ordinal);

        string customOut = Path.Combine(temp.Root, "custom-restored.dat");
        (int singleCode, string singleOut, string singleErr) = Invoke("nprotect", customFile, "-k", "metadata", "-o", customOut, "--json");
        Assert.Equal(0, singleCode);
        Assert.Equal(plain, StorageFile.ReadAllBytes(customOut));
        Assert.Contains("[Restore nProtect binary]", singleErr, StringComparison.Ordinal);
        using (JsonDocument doc = JsonDocument.Parse(singleOut))
        {
            Assert.Equal("nprotect", doc.RootElement.GetProperty("tool").GetString());
            Assert.True(doc.RootElement.GetProperty("succeeded").GetBoolean());
            Assert.Equal(1, doc.RootElement.GetProperty("files").GetArrayLength());
        }

        string batchDir = Path.Combine(temp.Root, "batch");
        string goodMetadata = Path.Combine(batchDir, "good", "global-metadata.dat");
        string badMetadata = Path.Combine(batchDir, "bad", "global-metadata.dat");
        string skippedFile = Path.Combine(batchDir, "libunity.so");
        AtomicFileWriter.WriteBytes(goodMetadata, protectedMetadata);
        AtomicFileWriter.WriteBytes(badMetadata, [1, 2, 3]);
        AtomicFileWriter.WriteBytes(skippedFile, [9, 9, 9]);

        (int dirKindCode, _, _) = Invoke("nprotect", batchDir, "-k", "metadata");
        Assert.Equal(2, dirKindCode);

        (int partialCode, string partialOut, _) = Invoke("nprotect", batchDir, "--json", "-q");
        Assert.Equal(1, partialCode);
        Assert.Equal(plain, StorageFile.ReadAllBytes(Path.Combine(batchDir, "unpack", "good", "global-metadata.dat")));
        using (JsonDocument doc = JsonDocument.Parse(partialOut))
        {
            Assert.False(doc.RootElement.GetProperty("succeeded").GetBoolean());
            Assert.Equal(1, doc.RootElement.GetProperty("files").GetArrayLength());
            Assert.Equal(1, doc.RootElement.GetProperty("failures").GetArrayLength());
            Assert.Equal(1, doc.RootElement.GetProperty("skippedCount").GetInt32());
        }
    }

    [Fact]
    public void SenbeiInspectsRestoresAndReportsPackageErrors()
    {
        using TempDirectory temp = new();
        string inspectDir = Path.Combine(temp.Root, "inspect");
        AtomicFileWriter.WriteBytes(Path.Combine(inspectDir, "plain.dll"), new byte[0x2000]);

        (int inspectCode, string inspectOut, _) = Invoke("senbei", inspectDir, "--inspect", "--json", "-q");
        Assert.Equal(0, inspectCode);
        Assert.False(Directory.Exists(Path.Combine(inspectDir, "unpack")));
        using (JsonDocument doc = JsonDocument.Parse(inspectOut))
        {
            Assert.Equal("senbei", doc.RootElement.GetProperty("tool").GetString());
            Assert.Equal("inspect", doc.RootElement.GetProperty("mode").GetString());
            Assert.True(doc.RootElement.GetProperty("succeeded").GetBoolean());
            Assert.Equal(1, doc.RootElement.GetProperty("scan").GetProperty("skipped").GetInt32());
        }

        string brokenApk = Path.Combine(temp.Root, "broken.apk");
        byte[] truncatedZip = new byte[0x2000];
        BinaryPrimitives.WriteUInt32LittleEndian(truncatedZip, 0x04034B50U);
        AtomicFileWriter.WriteBytes(brokenApk, truncatedZip);

        (int brokenCode, string brokenOut, _) = Invoke("senbei", brokenApk, "--include-small-files", "--json", "-q");
        Assert.Equal(1, brokenCode);
        using (JsonDocument doc = JsonDocument.Parse(brokenOut))
        {
            Assert.False(doc.RootElement.GetProperty("succeeded").GetBoolean());
            Assert.Equal(1, doc.RootElement.GetProperty("packageErrors").GetArrayLength());
        }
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
