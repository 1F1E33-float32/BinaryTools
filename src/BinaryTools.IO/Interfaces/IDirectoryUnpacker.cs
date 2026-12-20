namespace BinaryTools.IO;

/// <summary>Restores recognized files recursively into the input directory's unpack subdirectory.</summary>
public interface IDirectoryUnpacker
{
    /// <summary>The stable format name reported by the command-line host.</summary>
    string Name { get; }

    /// <summary>Processes supported inputs, preserving relative paths and reporting individual failures.</summary>
    DirectoryUnpackResult Unpack(string inputDirectory, Action<StageProgress>? progress = null, CancellationToken cancellationToken = default);
}
