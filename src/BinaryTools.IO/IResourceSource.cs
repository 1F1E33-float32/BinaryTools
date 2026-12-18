namespace BinaryTools.IO;

/// <summary>Virtual file metadata and demand-opened, seekable payloads.</summary>
public interface IResourceSource
{
    IEnumerable<ResourceFile> Files(string prefix);
    bool Exists(string path);

    /// <summary>Supports concurrent calls; each returned stream has an independent cursor.</summary>
    Stream OpenRead(string path);

    /// <summary>The file ranges <see cref="OpenRead"/> reads for <paramref name="path"/>, to read them ahead; none when unknown.</summary>
    IEnumerable<DiskRead> Reads(string path) => [];
}
