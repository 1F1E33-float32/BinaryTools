namespace BinaryTools.IO;

public static class SafePath
{
    public static string CombineUnder(string root, string relative)
    {
        string normalized = relative.Replace('\\', '/');
        if (Path.IsPathRooted(normalized) || normalized.Split('/').Any(p => p is ".." or "." || p.Contains(':')))
        {
            throw new InvalidDataException($"Invalid relative resource path: {relative}");
        }
        string fullRoot = Path.GetFullPath(root);
        string full = Path.GetFullPath(Path.Combine(fullRoot, normalized));
        if (!IsBelow(full, fullRoot))
        {
            throw new InvalidDataException($"Resource path escapes output: {relative}");
        }
        return full;
    }

    /// <summary>Whether <paramref name="path"/> is <paramref name="root"/> itself or lies below it.</summary>
    public static bool IsUnder(string path, string root)
    {
        string full = Path.GetFullPath(path);
        string fullRoot = Path.GetFullPath(root);
        return Path.TrimEndingDirectorySeparator(full).Equals(Path.TrimEndingDirectorySeparator(fullRoot), Comparison) || IsBelow(full, fullRoot);
    }

    private static StringComparison Comparison => OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private static bool IsBelow(string full, string fullRoot)
    {
        string prefix = Path.EndsInDirectorySeparator(fullRoot) ? fullRoot : fullRoot + Path.DirectorySeparatorChar;
        return full.Length > prefix.Length && full.StartsWith(prefix, Comparison);
    }
}
