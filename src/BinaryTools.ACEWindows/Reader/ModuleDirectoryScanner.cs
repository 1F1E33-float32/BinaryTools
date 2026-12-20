using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal sealed class ModuleDirectoryScanner : IDisposable
{
    internal List<AceModuleSource> Sources { get; } = [];

    internal ModuleDirectoryScanner(IReadOnlyList<AceModuleDirectory> directories, CancellationToken cancellationToken, string? excludedRoot = null)
    {
        if (directories.Count == 0)
        {
            throw new ArgumentException("At least one ACE module directory is required.", nameof(directories));
        }
        foreach (AceModuleDirectory directory in directories)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(directory.Path))
            {
                throw new ArgumentException("ACE module directory path must not be empty.", nameof(directories));
            }
            string root = Path.GetFullPath(directory.Path);
            if (!Directory.Exists(root))
            {
                throw new DirectoryNotFoundException($"ACE module directory does not exist: '{root}'.");
            }
            EnumerationOptions options = new() { RecurseSubdirectories = directory.Recursive, AttributesToSkip = FileAttributes.ReparsePoint };
            IEnumerable<string> files = Directory
                .EnumerateFiles(root, "*", options)
                .Where(path =>
                    excludedRoot is null
                    || (
                        !SafePath.IsUnder(path, excludedRoot)
                        && !Path.GetRelativePath(root, path)
                            .Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                            .Any(static part => part.Equals("unpack", StringComparison.OrdinalIgnoreCase))
                    )
                )
                .Where(static path =>
                    Path.GetExtension(path).Equals(".dll", StringComparison.OrdinalIgnoreCase) && IsAsciiFileName(Path.GetFileName(path))
                )
                .OrderBy(path => Depth(root, path))
                .ThenBy(static path => path, StringComparer.Ordinal);
            foreach (string file in files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Sources.Add(new(file));
            }
        }
    }

    public void Dispose()
    {
        foreach (AceModuleSource source in Sources)
        {
            source.Close();
        }
    }

    private static bool IsAsciiFileName(string name)
    {
        if (name.Length == 0)
        {
            return false;
        }
        foreach (char character in name)
        {
            if (character is <= ' ' or > '\u007f' or '\\' or '/' or ':')
            {
                return false;
            }
        }
        return true;
    }

    private static int Depth(string root, string path)
    {
        string relative = Path.GetRelativePath(root, path);
        return relative.Count(static character => character is '\\' or '/');
    }
}
