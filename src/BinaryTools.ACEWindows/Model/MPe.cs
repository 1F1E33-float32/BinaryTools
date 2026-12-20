using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal sealed record PeSection(int Index, string Name, uint VirtualSize, uint Address, uint RawSize, uint Offset, uint Flags);

/// <summary>A named PE image supplied by the caller. Data borrows its source, which must remain alive during restoration.</summary>
public sealed class AceModuleSource
{
    private readonly string? _path;
    private BinarySourceReader? _source;
    private BinaryData? _data;
    private bool _closed;

    public string Name { get; }

    public BinaryData Data
    {
        get
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            if (_data is null)
            {
                _source = BinarySourceReader.Open(_path ?? throw new InvalidOperationException("ACE module source has no file path."));
                _data = _source.Data;
            }
            return _data;
        }
    }

    public AceModuleSource(string name, BinaryData data)
    {
        Name = name;
        _data = data;
    }

    internal AceModuleSource(string path)
    {
        _path = path;
        Name = Path.GetFileName(path);
    }

    internal void Close()
    {
        _closed = true;
        _source?.Dispose();
        _source = null;
        _data = null;
    }
}

/// <summary>One directory searched for Windows PE modules; recursive searches visit root files before subdirectories.</summary>
public sealed record AceModuleDirectory(string Path, bool Recursive = false);

internal sealed record ImportRecord(ulong NameHash, uint Ordinal, uint Slot, ulong ModuleHash, ulong Metadata);

internal sealed record ResolvedImport(uint Slot, string Module, string? Name, uint Ordinal);

internal sealed record CodeRegion(uint Address, uint Size);

internal sealed record CompressedChunk(long Input, uint Span, uint Output, uint Size);

internal sealed record CodeLayout(
    uint Size,
    uint? XorSeed,
    IReadOnlyList<CodeRegion> Regions,
    IReadOnlyList<CompressedChunk> Chunks,
    uint Dictionary,
    AuthenticatedArchive? Authenticated = null
);

internal sealed record TailTarget(string Module, uint Address, uint Size);

internal sealed record ImageMetadata(uint EntryPoint, CodeLayout Code, TailTarget? Tail, BinaryData? Fragments);

internal sealed record IatShape(IReadOnlyList<(uint Address, uint Ordinal)> Slots, int Groups);

/// <summary>Paths of the restored executable and optional TVM module.</summary>
public sealed record WindowsRestoreResult(string ExecutablePath, string? ModulePath);
