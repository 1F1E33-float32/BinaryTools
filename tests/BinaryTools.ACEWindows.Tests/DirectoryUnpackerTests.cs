using BinaryTools.ACEWindows;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEWindows.Tests;

public sealed class DirectoryUnpackerTests
{
    [Fact]
    public void RestoresImmediateExecutablePairsAndMetadataWithoutRequiringAnExecutablePair()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.ACEWindows.Tests", Guid.NewGuid().ToString("N"));
        try
        {
            AtomicFileWriter.WriteBytes(Path.Combine(root, "GameAssembly.dll"), MetadataTests.ResourceImage());
            foreach (string name in new[] { "first", "second" })
            {
                AtomicFileWriter.WriteBytes(Path.Combine(root, name + ".exe"), PeFixture.Create(true));
                AtomicFileWriter.WriteBytes(Path.Combine(root, name + "Base.dll"), PeFixture.Protector());
            }
            AtomicFileWriter.WriteBytes(Path.Combine(root, "fixture.dll"), PeFixture.Create());
            AtomicFileWriter.WriteBytes(Path.Combine(root, "nested", "game.exe"), PeFixture.Create(true));
            AtomicFileWriter.WriteBytes(Path.Combine(root, "nested", "gameBase.dll"), PeFixture.Protector());
            AtomicFileWriter.WriteBytes(Path.Combine(root, "nested", "GameAssembly.dll"), MetadataTests.ResourceImage());
            AtomicFileWriter.WriteBytes(Path.Combine(root, "unpack", "GameAssembly.dll"), [1, 2, 3]);
            AceDirectoryUnpacker unpacker = new();
            DirectoryUnpackResult result = unpacker.Unpack(root);
            Assert.Empty(result.Failures);
            Assert.Equal(3, result.Files.Count);
            Assert.False(Directory.Exists(Path.Combine(root, "unpack", "nested")));
            Assert.Equal(RustFixture.Read("embedded-metadata-plain"), StorageFile.ReadAllBytes(Path.Combine(root, "unpack", "global-metadata.dat")));
            Assert.Equal(new byte[] { 1, 2, 3 }, StorageFile.ReadAllBytes(Path.Combine(root, "unpack", "GameAssembly.dll")));
            Assert.Equal(3, unpacker.Unpack(root).Files.Count);
            string metadataOnly = Path.Combine(root, "metadata-only");
            AtomicFileWriter.WriteBytes(Path.Combine(metadataOnly, "GameAssembly.dll"), MetadataTests.ResourceImage());
            Assert.Single(unpacker.Unpack(metadataOnly).Files);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void DoesNotResolveExecutableImportsFromSubdirectories()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.ACEWindows.Tests", Guid.NewGuid().ToString("N"));
        try
        {
            AtomicFileWriter.WriteBytes(Path.Combine(root, "game.exe"), PeFixture.Create(true));
            AtomicFileWriter.WriteBytes(Path.Combine(root, "gameBase.dll"), PeFixture.Protector());
            AtomicFileWriter.WriteBytes(Path.Combine(root, "nested", "fixture.dll"), PeFixture.Create());
            AceDirectoryUnpacker unpacker = new();
            DirectoryUnpackResult missing = unpacker.Unpack(root);
            Assert.Empty(missing.Files);
            Assert.Contains("unresolved module hash", Assert.Single(missing.Failures).Error, StringComparison.Ordinal);
            Assert.False(File.Exists(Path.Combine(root, "unpack", "game.exe")));

            AtomicFileWriter.WriteBytes(Path.Combine(root, "fixture.dll"), PeFixture.Create());
            DirectoryUnpackResult restored = unpacker.Unpack(root);
            Assert.Empty(restored.Failures);
            Assert.Equal(Path.Combine(root, "unpack", "game.exe"), Assert.Single(restored.Files).OutputPath);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void ResolvesWindowsDependenciesAndApiSetsWithoutOverridingLocalDlls()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.ACEWindows.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            const string symbol = "GetCurrentProcessId";
            const string api = "api-ms-win-core-processthreads-l1-1-0.dll";
            Assert.Equal(0xd741accff080d006UL, ImportResolver.Hash("kernel32.dll"));
            using (ModuleDirectoryScanner scanner = new(AceDirectoryUnpacker.DefaultModuleDirectories(root), default))
            {
                ImportRecord[] records =
                [
                    new(ImportResolver.Hash(symbol), 0, 0x2000, ImportResolver.Hash("kernel32.dll"), 14UL << 32),
                    new(ImportResolver.Hash(symbol), 0, 0x2008, ImportResolver.Hash(api), (ulong)(api.Length + 2) << 32),
                ];
                IReadOnlyList<ResolvedImport> imports = ImportResolver.Resolve(records, scanner.Sources, 0x8664, default);
                Assert.Equal(new[] { "kernel32.dll", api }, imports.Select(static import => import.Module));
                Assert.All(imports, static import => Assert.Equal(symbol, import.Name));
            }
            AtomicFileWriter.WriteBytes(Path.Combine(root, "kernel32.dll"), PeFixture.Exports("LocalOnly"));
            using ModuleDirectoryScanner local = new(AceDirectoryUnpacker.DefaultModuleDirectories(root), default);
            ImportRecord record = new(ImportResolver.Hash("LocalOnly"), 0, 0x2000, ImportResolver.Hash("kernel32.dll"), 14UL << 32);
            Assert.Equal("LocalOnly", Assert.Single(ImportResolver.Resolve([record], local.Sources, 0x8664, default)).Name);
            Assert.Throws<InvalidDataException>(() =>
                ImportResolver.Resolve([record with { NameHash = ImportResolver.Hash(symbol) }], local.Sources, 0x8664, default)
            );
            Assert.False(Directory.Exists(Path.Combine(root, "unpack")));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void ExecutableFailureDoesNotPreventIndependentMetadataExtraction()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.ACEWindows.Tests", Guid.NewGuid().ToString("N"));
        try
        {
            AtomicFileWriter.WriteBytes(Path.Combine(root, "game.exe"), [0x4d, 0x5a]);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "gameBase.dll"), [0x4d, 0x5a]);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "GameAssembly.dll"), MetadataTests.ResourceImage());
            DirectoryUnpackResult result = new AceDirectoryUnpacker().Unpack(root);
            Assert.Single(result.Files);
            UnpackFailure failure = Assert.Single(result.Failures);
            Assert.Contains("game.exe", failure.Error, StringComparison.Ordinal);
            Assert.Contains("   at ", failure.Details, StringComparison.Ordinal);
            Assert.False(File.Exists(Path.Combine(root, "unpack", "game.exe")));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }
}
