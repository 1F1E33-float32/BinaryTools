using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Enumerates and reads native libraries and IL2CPP metadata in Android package archives.</summary>
public static class AndroidPackageReader
{
    private const string Manifest = "AndroidManifest.xml";
    private const string Metadata = "global-metadata.dat";
    private const long MaxEntryBytes = 2L << 30;
    private const long MaxNestedBytes = 8L << 30;
    private const int MaxEntries = 100_000;

    /// <summary>Inventories native libraries and IL2CPP metadata without reading candidate payloads.</summary>
    public static IReadOnlyList<AndroidPackageEntry> Inspect(string packagePath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);
        cancellationToken.ThrowIfCancellationRequested();
        string path = Path.GetFullPath(packagePath);
        try
        {
            bool bundle = IsBundle(path);
            using BinarySourceReader source = BinarySourceReader.Open(path);
            IReadOnlyDictionary<string, ZipEntry> entries = ZipDirectoryReader.Read(source.Data, cancellationToken);
            List<AndroidPackageEntry> results = [];
            if (!bundle)
            {
                InspectApk(entries, null, results, path, cancellationToken);
                return results.AsReadOnly();
            }

            if (entries.Count > MaxEntries)
            {
                throw new InvalidDataException($"Android package '{path}' exceeds the ZIP entry count limit.");
            }
            long nestedBytes = 0;
            int totalEntries = entries.Count;
            int apks = 0;
            foreach (ZipEntry entry in entries.Values)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!entry.Name.EndsWith(".apk", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                ValidateEntryName(entry.Name, path);
                nestedBytes += entry.Size;
                if (nestedBytes > MaxNestedBytes)
                {
                    throw new InvalidDataException($"Nested APK '{entry.Name}' exceeds the aggregate decode limit.");
                }
                using Stream apkStream = OpenApk(entry, cancellationToken);
                using BinarySourceReader apk = new(apkStream, leaveOpen: true);
                IReadOnlyDictionary<string, ZipEntry> nested;
                try
                {
                    nested = ZipDirectoryReader.Read(apk.Data, cancellationToken);
                }
                catch (Exception error) when (error is IOException or InvalidDataException)
                {
                    throw new InvalidDataException($"Invalid nested APK '{entry.Name}'. {ErrorMessage.DescribeCauses(error)}", error);
                }
                if (nested.Count > MaxEntries - totalEntries)
                {
                    throw new InvalidDataException($"Nested APK '{entry.Name}' exceeds the aggregate ZIP entry count limit.");
                }
                totalEntries += nested.Count;
                apks++;
                InspectApk(nested, entry.Name, results, path, cancellationToken);
            }
            if (apks == 0)
            {
                throw new InvalidDataException("The Android package contains no nested APK.");
            }
            return results.AsReadOnly();
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            throw new InvalidDataException($"Cannot inspect Android package '{path}'. {ErrorMessage.DescribeCauses(error)}", error);
        }
    }

    /// <summary>Copies one listed entry to a caller-owned stream and validates its declared size and CRC32.</summary>
    public static void CopyEntry(string packagePath, AndroidPackageEntry entry, Stream output, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);
        cancellationToken.ThrowIfCancellationRequested();
        string path = Path.GetFullPath(packagePath);
        try
        {
            bool bundle = IsBundle(path);
            string? apkName = entry.Apk;
            if (bundle != (apkName is not null) || !IsCandidate(entry.Name))
            {
                throw new InvalidDataException("The requested Android candidate does not match the package type.");
            }
            ValidateEntryName(entry.Name, path);
            using BinarySourceReader source = BinarySourceReader.Open(path);
            IReadOnlyDictionary<string, ZipEntry> entries = ZipDirectoryReader.Read(source.Data, cancellationToken);
            using Stream? apkStream = apkName is not null ? OpenApk(FindEntry(entries, apkName, path), cancellationToken) : null;
            using BinarySourceReader? apk = apkStream is not null ? new(apkStream, leaveOpen: true) : null;
            if (apk is not null)
            {
                entries = ZipDirectoryReader.Read(apk.Data, cancellationToken);
            }
            ZipEntry candidate = FindEntry(entries, entry.Name, path);
            if (candidate.Size != entry.Size)
            {
                throw new InvalidDataException($"Android candidate '{entry.Name}' size differs from the inspected size.");
            }
            using ZipPayloadReader payload = new(candidate, MaxEntryBytes, cancellationToken);
            BinaryCopy.Copy(payload, output, payload.Length, cancellationToken);
            payload.VerifyEnd();
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            throw new InvalidDataException(
                $"Cannot read '{entry.Name}' from Android package '{path}' (APK '{entry.Apk}'). {ErrorMessage.DescribeCauses(error)}",
                error
            );
        }
    }

    private static void InspectApk(
        IReadOnlyDictionary<string, ZipEntry> entries,
        string? apk,
        List<AndroidPackageEntry> results,
        string packagePath,
        CancellationToken cancellationToken
    )
    {
        if (entries.Count > MaxEntries)
        {
            throw new InvalidDataException($"APK '{apk ?? packagePath}' exceeds the ZIP entry count limit.");
        }
        AndroidPackageIdentity? identity = ReadManifest(entries, cancellationToken);
        foreach (ZipEntry entry in entries.Values)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (IsCandidate(entry.Name))
            {
                ValidateEntryName(entry.Name, packagePath);
                results.Add(
                    new AndroidPackageEntry(apk, entry.Name, entry.Size) { Application = identity?.Package, VersionCode = identity?.Version }
                );
            }
        }
    }

    private static AndroidPackageIdentity? ReadManifest(IReadOnlyDictionary<string, ZipEntry> entries, CancellationToken token)
    {
        const int limit = 4 * 1024 * 1024;
        if (!entries.TryGetValue(Manifest, out ZipEntry? manifest) || manifest.Size == 0 || manifest.Size > limit)
        {
            return null;
        }
        using ZipPayloadReader source = new(manifest, limit, token);
        byte[] bytes = new byte[manifest.Size];
        source.ReadExactly(bytes);
        source.VerifyEnd();
        return AndroidManifestReader.Read(bytes, token);
    }

    private static void ValidateEntryName(string name, string packagePath) =>
        _ = SafePath.CombineUnder(Path.GetDirectoryName(packagePath) ?? packagePath, name);

    private static ZipEntry FindEntry(IReadOnlyDictionary<string, ZipEntry> entries, string name, string path)
    {
        ValidateEntryName(name, path);
        return entries.TryGetValue(name, out ZipEntry? entry)
            ? entry
            : throw new InvalidDataException($"Android package has no entry named '{name}'.");
    }

    private static Stream OpenApk(ZipEntry entry, CancellationToken cancellationToken)
    {
        if (entry.Size > MaxEntryBytes || !entry.Name.EndsWith(".apk", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException($"Nested APK '{entry.Name}' has an invalid name or exceeds the decode limit.");
        }
        return entry.Method == 0 ? entry.Compressed.OpenRead(64 * 1024) : new ZipPayloadReader(entry, MaxEntryBytes, cancellationToken);
    }

    private static bool IsCandidate(string name)
    {
        ReadOnlySpan<char> fileName = name.AsSpan(name.AsSpan().LastIndexOfAny('/', '\\') + 1);
        return fileName.EndsWith(".so", StringComparison.OrdinalIgnoreCase) || fileName.Equals(Metadata, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsBundle(string path) =>
        Path.GetExtension(path).ToLowerInvariant() switch
        {
            ".apk" => false,
            ".apks" or ".xapk" => true,
            _ => throw new NotSupportedException($"Android package '{path}' must be an APK, APKS or XAPK."),
        };
}
