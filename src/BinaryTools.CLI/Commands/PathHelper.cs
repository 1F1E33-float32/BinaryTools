using BinaryTools.IO;

namespace BinaryTools.CLI.Commands;

internal static class PathHelper
{
    internal static StringComparison PathComparison => OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    internal static string NormalizeDirectory(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));

    internal static string ResolveSingleFileOutput(string inputFile, string? outputOption)
    {
        string normalizedInput = Path.GetFullPath(inputFile);
        if (outputOption is null)
        {
            string parent = Path.GetDirectoryName(normalizedInput) ?? normalizedInput;
            return SafePath.CombineUnder(Path.Combine(parent, "unpack"), Path.GetFileName(normalizedInput));
        }
        if (Directory.Exists(outputOption) || Path.EndsInDirectorySeparator(outputOption))
        {
            return SafePath.CombineUnder(NormalizeDirectory(outputOption), Path.GetFileName(normalizedInput));
        }
        return Path.GetFullPath(outputOption);
    }

    internal static string ResolveOutputDirectory(string inputPath, bool inputIsDirectory, string? outputOption)
    {
        string defaultParent = inputIsDirectory ? NormalizeDirectory(inputPath) : (Path.GetDirectoryName(Path.GetFullPath(inputPath)) ?? inputPath);
        string outputDir = outputOption is null ? Path.Combine(defaultParent, "unpack") : NormalizeDirectory(outputOption);
        if (File.Exists(outputDir))
        {
            throw new IOException($"Output path '{outputDir}' is an existing file; expected a directory.");
        }
        if (inputIsDirectory && string.Equals(outputDir, NormalizeDirectory(inputPath), PathComparison))
        {
            throw new InvalidDataException($"Output directory '{outputDir}' must differ from input directory '{inputPath}'.");
        }
        return outputDir;
    }

    internal static void EnsureNotReparsePoint(string path)
    {
        if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException($"Refusing to overwrite symbolic link or reparse point '{path}'.");
        }
    }

    internal static void EnsureDistinctFile(string inputFile, string outputFile)
    {
        if (string.Equals(Path.GetFullPath(inputFile), Path.GetFullPath(outputFile), PathComparison))
        {
            throw new InvalidDataException($"Output file '{outputFile}' aliases input file '{inputFile}'.");
        }
    }
}
