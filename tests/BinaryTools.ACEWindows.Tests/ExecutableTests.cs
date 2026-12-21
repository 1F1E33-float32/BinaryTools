using BinaryTools.ACEWindows;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEWindows.Tests;

public sealed class ExecutableTests
{
    [Fact]
    public void RestoresCompleteExecutableFromSuppliedModules()
    {
        string directory = Path.Combine(Path.GetTempPath(), "BinaryTools.ACEWindows.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string input = Path.Combine(directory, "game.exe");
            string protector = Path.Combine(directory, "gameBase.dll");
            AtomicFileWriter.WriteBytes(input, PeFixture.Create(protectedCode: true));
            AtomicFileWriter.WriteBytes(protector, PeFixture.Protector());
            List<StageProgress> progress = [];
            WindowsRestoreResult result = AceExecutableRestorer.Restore(
                input,
                protector,
                Path.Combine(directory, "output"),
                [new AceModuleSource("fixture.dll", BinaryData.FromBytes(PeFixture.Create()))],
                progress.Add
            );
            using BinarySourceReader source = BinarySourceReader.Open(result.ExecutablePath);
            PeImage image = new(source.Data, default);
            Assert.Equal(0x1000U, image.EntryPoint);
            Assert.Equal(".aceimp", image.Sections[^1].Name);
            Assert.Equal([.. Enumerable.Repeat((byte)0x90, 511), (byte)0xc3], image.Read(0x1000, 512).ReadBytes());
            Assert.Equal("overlay"u8.ToArray(), source.Data.Slice(source.Length - 7, 7).ReadBytes());
            Assert.Equal((0x2000U, 33U * 8), image.Directory(12));
            for (uint i = 0; i < 32; i++)
            {
                Assert.Equal(0x8000000000000000 | (i + 1), image.Read(0x2000 + (i * 8), 8).ReadUInt64(0));
            }
            Assert.Equal((0U, 0U), image.Directory(5));
            Assert.Null(result.ModulePath);
            Assert.NotEmpty(progress);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void RestoresFromLazyModuleDirectoriesAndIgnoresUnreferencedFiles()
    {
        string directory = Path.Combine(Path.GetTempPath(), "BinaryTools.ACEWindows.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string input = Path.Combine(directory, "game.exe");
            string protector = Path.Combine(directory, "gameBase.dll");
            string moduleDirectory = Path.Combine(directory, "modules");
            string nested = Path.Combine(moduleDirectory, "nested");
            Directory.CreateDirectory(nested);
            AtomicFileWriter.WriteBytes(input, PeFixture.Create(protectedCode: true));
            AtomicFileWriter.WriteBytes(protector, PeFixture.Protector());
            AtomicFileWriter.WriteBytes(Path.Combine(moduleDirectory, "fixture.dll"), PeFixture.Create());
            AtomicFileWriter.WriteBytes(Path.Combine(nested, "fixture.dll"), "not-a-pe"u8.ToArray());
            AtomicFileWriter.WriteBytes(Path.Combine(nested, "broken.dll"), "not-a-pe"u8.ToArray());
            AtomicFileWriter.WriteBytes(Path.Combine(nested, "非ASCII.dll"), "not-a-pe"u8.ToArray());
            using MemoryFile executable = new();
            AceExecutableRestorer.RestoreExecutable(input, protector, executable, [new AceModuleDirectory(moduleDirectory, Recursive: true)]);
            Assert.False(Directory.Exists(Path.Combine(directory, "output")));
            using BinarySourceReader memory = new(executable, leaveOpen: true);
            WindowsRestoreResult result = AceExecutableRestorer.Restore(
                input,
                protector,
                Path.Combine(directory, "output"),
                [new AceModuleDirectory(moduleDirectory, Recursive: true)]
            );
            using BinarySourceReader source = BinarySourceReader.Open(result.ExecutablePath);
            Assert.Equal(source.Data.ReadBytes(), memory.Data.ReadBytes());
            PeImage image = new(source.Data, default);
            Assert.Equal(0x1000U, image.EntryPoint);
            Assert.Throws<DirectoryNotFoundException>(() =>
                AceExecutableRestorer.Restore(
                    input,
                    protector,
                    Path.Combine(directory, "output"),
                    [new AceModuleDirectory(Path.Combine(directory, "missing"))]
                )
            );
            Assert.Throws<ArgumentException>(() =>
                AceExecutableRestorer.Restore(input, protector, Path.Combine(directory, "output"), Array.Empty<AceModuleDirectory>())
            );
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void MissingImportsAndCancellationDoNotPublishOutput()
    {
        string directory = Path.Combine(Path.GetTempPath(), "BinaryTools.ACEWindows.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string input = Path.Combine(directory, "game.exe");
            string protector = Path.Combine(directory, "base.dll");
            string outputRoot = Path.Combine(directory, "output");
            string output = Path.Combine(outputRoot, "game.exe");
            AtomicFileWriter.WriteBytes(input, PeFixture.Create(true));
            AtomicFileWriter.WriteBytes(protector, PeFixture.Protector());
            AtomicFileWriter.WriteBytes(output, [1, 2, 3]);
            InvalidDataException error = Assert.Throws<InvalidDataException>(() =>
                AceExecutableRestorer.Restore(input, protector, outputRoot, Array.Empty<AceModuleSource>())
            );
            Assert.Contains("unresolved module hash", error.Message);
            Assert.Contains(input, error.Message);
            using CancellationTokenSource cancellation = new();
            Assert.Throws<OperationCanceledException>(() =>
                AceExecutableRestorer.Restore(
                    input,
                    protector,
                    outputRoot,
                    Array.Empty<AceModuleSource>(),
                    _ => cancellation.Cancel(),
                    cancellation.Token
                )
            );
            using BinarySourceReader existing = BinarySourceReader.Open(output);
            Assert.Equal(new byte[] { 1, 2, 3 }, existing.Data.ReadBytes());
            Assert.False(File.Exists(output + AtomicFileWriter.TemporarySuffix));
            Assert.Throws<ArgumentException>(() => AceExecutableRestorer.Restore(input, protector, directory, Array.Empty<AceModuleSource>()));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void ResolvesNamesWithArchitectureAndCallerPriority()
    {
        byte[] otherArchitecture = PeFixture.Exports("WrongArchitecture");
        PeFixture.U16(otherArchitecture, 0x84, 0x14c);
        PeFixture.U16(otherArchitecture, 0x98, 0x10b);
        AceModuleSource[] modules =
        [
            new("fixture.dll", BinaryData.FromBytes(otherArchitecture)),
            new("fixture.dll", BinaryData.FromBytes(PeFixture.Exports("Expected"))),
            new("fixture.dll", BinaryData.FromBytes(PeFixture.Exports("Later"))),
        ];
        ImportRecord record = new(ImportResolver.Hash("Expected"), 0, 0x2000, ImportResolver.Hash("fixture.dll"), 13UL << 32);
        ResolvedImport import = Assert.Single(ImportResolver.Resolve([record], modules, 0x8664, default));
        Assert.Equal("Expected", import.Name);
        Assert.Throws<InvalidDataException>(() =>
            ImportResolver.Resolve([record with { NameHash = ImportResolver.Hash("Later") }], modules, 0x8664, default)
        );
    }

    [Fact]
    public void ReadsOnlyReferencedHostsInBulkAndReusesTheirExportTables()
    {
        using CountingReadStream host = new(PeFixture.Exports("Expected"));
        using CountingReadStream unrelated = new([1, 2, 3]);
        using BinarySourceReader source = new(host, leaveOpen: true);
        using BinarySourceReader unused = new(unrelated, leaveOpen: true);
        AceModuleSource[] modules = [new("fixture.dll", source.Data), new("unrelated.dll", unused.Data)];
        ImportRecord first = new(ImportResolver.Hash("Expected"), 0, 0x2000, ImportResolver.Hash("fixture.dll"), 13UL << 32);
        IReadOnlyList<ResolvedImport> imports = ImportResolver.Resolve([first, first with { Slot = 0x2008 }], modules, 0x8664, default);
        Assert.Equal(2, imports.Count);
        Assert.All(imports, static import => Assert.Equal("Expected", import.Name));
        Assert.InRange(host.ReadCalls, 1, 8);
        Assert.Equal(0, unrelated.ReadCalls);
    }

    [Fact]
    public void ValidatesRecipeIntegrityBeforeReturningImports()
    {
        PeImage image = new(BinaryData.FromBytes(PeFixture.Create(true)), default);
        IatShape iat = ImportRecipeReader.Walk(image, default);
        Assert.Equal(32, iat.Slots.Count);
        byte[] decoded = WrapperDecoder.Decode(BinaryData.FromBytes(PeFixture.RecipeWrapper), 0, 1 << 26, default);
        Assert.Equal(32, ImportRecipeReader.Decode(BinaryData.FromBytes(decoded), iat, default).Count);
        decoded[0x64] ^= 1;
        Assert.Throws<InvalidDataException>(() => ImportRecipeReader.Decode(BinaryData.FromBytes(decoded), iat, default));
        Assert.Throws<InvalidDataException>(() => ImportRecipeReader.Decode(BinaryData.FromBytes(decoded[..0x400]), iat, default));
    }

    private sealed class CountingReadStream(byte[] bytes) : MemoryStream(bytes)
    {
        internal int ReadCalls { get; private set; }

        public override int Read(Span<byte> buffer)
        {
            ReadCalls++;
            return base.Read(buffer);
        }
    }
}
