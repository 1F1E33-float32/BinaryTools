using System.Buffers;
using System.Security.Cryptography;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Restores protected libraries and IL2CPP metadata from APKs or split package archives.</summary>
public static class AndroidPackageRestorer
{
    /// <summary>Restores one APK, APKS or XAPK into the named output directory.</summary>
    public static IReadOnlyList<AndroidRecoveryResult> Restore(
        string package,
        string outputRoot,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    ) => Restore([package], outputRoot, progress, cancellationToken);

    /// <summary>Restores a set of packages, binding split APKs by their manifest application and version.</summary>
    public static IReadOnlyList<AndroidRecoveryResult> Restore(
        IEnumerable<string> packages,
        string outputRoot,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputRoot);
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope outer = ProgressTracker.Begin("Restore Senbei Android packages", progress);
        string output = Path.GetFullPath(outputRoot);
        List<Candidate> candidates = [];
        const string inventoryStage = "Inspect Senbei Android packages";
        string[] paths =
        [
            .. packages
                .Select(static value => Path.GetFullPath(value))
                .Distinct(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal),
        ];
        HashSet<string> destinations = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (string path in ProgressTracker.Track(paths, inventoryStage, paths.Length, progress))
        {
            foreach (Candidate candidate in Inventory(path, SafePath.CombineUnder(output, Path.GetFileName(path)), cancellationToken))
            {
                if (candidate.Destination is string destination && !destinations.Add(destination))
                {
                    throw new InvalidDataException($"Android package entries map to the same output '{candidate.Destination}'.");
                }
                candidates.Add(candidate);
            }
        }
        IReadOnlyList<AndroidRecoveryResult> results = RestoreCandidates(candidates, progress, cancellationToken);
        outer.Complete();
        return results;
    }

    internal static IEnumerable<Candidate> Inventory(string path, string? root, CancellationToken token)
    {
        foreach (AndroidPackageEntry entry in AndroidPackageReader.Inspect(path, token))
        {
            token.ThrowIfCancellationRequested();
            string scopePath = entry.Apk is null ? Path.GetDirectoryName(path) ?? path : path;
            Application scope =
                entry.Application is string package && entry.VersionCode is ulong version
                    ? new(scopePath, package, version)
                    : new(path, entry.Apk ?? string.Empty, null);
            string? destination = null;
            if (root is not null)
            {
                string apkRoot = entry.Apk is null ? root : SafePath.CombineUnder(root, entry.Apk);
                destination = OutputName(SafePath.CombineUnder(apkRoot, entry.Name));
            }
            yield return new(path, entry, scope, destination, entry.Name.EndsWith(".so", StringComparison.OrdinalIgnoreCase), Archived: true);
        }
    }

    internal static string OutputName(string path) => Path.ChangeExtension(path, ".unpack" + Path.GetExtension(path));

    internal static IReadOnlyList<AndroidRecoveryResult> RestoreCandidates(
        IReadOnlyList<Candidate> candidates,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken,
        bool automatic = false
    )
    {
        const string restoreStage = "Restore Senbei Android entries";
        Dictionary<string, ReadOnlyMemory<byte>> libraries = new(StringComparer.Ordinal);
        Dictionary<Application, Dictionary<string, ReadOnlyMemory<byte>>> modules = [];
        Dictionary<(string Digest, string? Module), MetadataRecovery> metadata = [];
        List<AndroidRecoveryResult> results = [];
        long total = 0;
        const long maxPackageBytes = 8L << 30;
        Dictionary<Application, int> remaining = candidates.Where(static item => !item.Library).CountBy(static item => item.Scope).ToDictionary();
        foreach (
            Candidate candidate in ProgressTracker.Track(
                candidates.OrderByDescending(static item => item.Library),
                restoreStage,
                candidates.Count,
                progress
            )
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!candidate.Library && libraries.Count != 0)
            {
                // Only the library pass needs digest-to-module bindings across applications.
                libraries.Clear();
            }
            try
            {
                using MemoryFile? extracted = candidate.Archived ? new() : null;
                if (extracted is not null)
                {
                    if (candidate.Entry.Size > maxPackageBytes - total)
                    {
                        throw new InvalidDataException($"Android package candidates exceed their aggregate {maxPackageBytes}-byte decode limit.");
                    }
                    total += candidate.Entry.Size;
                    AndroidPackageReader.CopyEntry(candidate.Path, candidate.Entry, extracted, cancellationToken);
                }
                using BinarySourceReader source = extracted is null ? BinarySourceReader.Open(candidate.Path) : new(extracted, leaveOpen: true);
                results.Add(candidate.Library ? RestoreLibrary(candidate, source.Data, extracted) : RestoreMetadata(candidate, source.Data));
            }
            catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException or UnauthorizedAccessException)
            {
                string context = candidate.Archived
                    ? $"Android package '{candidate.Path}', APK '{candidate.Entry.Apk}', entry '{candidate.Entry.Name}'"
                    : $"Android entry '{candidate.Path}'";
                results.Add(
                    new(candidate.Path, candidate.Entry, AndroidRecoveryStatus.Failed, Error: $"{context}. {ErrorMessage.DescribeCauses(error)}")
                );
            }
            finally
            {
                if (!candidate.Library && --remaining[candidate.Scope] == 0)
                {
                    modules.Remove(candidate.Scope);
                }
            }
        }
        return results.AsReadOnly();

        AndroidRecoveryResult RestoreLibrary(Candidate candidate, BinaryData source, MemoryFile? extracted)
        {
            if (source.Length < 64 || source.ReadUInt32(0) != 0x464C457F || source.ReadUInt16(18) != 183)
            {
                return new(candidate.Path, candidate.Entry, AndroidRecoveryStatus.NotTarget);
            }
            try
            {
                AndroidElfDecoder.DecodeLoader(source, Stream.Null, cancellationToken: cancellationToken);
            }
            catch (Exception error) when (error is InvalidDataException or NotSupportedException)
            {
                return new(candidate.Path, candidate.Entry, AndroidRecoveryStatus.NotTarget);
            }
            string digest = Digest(source, cancellationToken);
            if (libraries.TryGetValue(digest, out ReadOnlyMemory<byte> module))
            {
                BindModule(candidate.Scope, module);
                return new(candidate.Path, candidate.Entry, AndroidRecoveryStatus.Duplicate);
            }
            using MemoryFile restored = new();
            (ReadOnlyMemory<byte> decoded, BinaryIntegrityReport integrity) = AndroidElfRestorer.RestoreWithModule(
                source,
                restored,
                maxPackageBytes,
                progress,
                cancellationToken
            );
            extracted?.SetLength(0);
            string? embeddedDestination = Path.GetDirectoryName(candidate.Destination) is string directory
                ? SafePath.CombineUnder(directory, "global-metadata.unpack.dat")
                : null;
            using BinarySourceReader rebuilt = new(restored, leaveOpen: true);
            using MemoryFile? embeddedOutput = embeddedDestination is null ? null : new();
            bool embedded = MetadataRestorer.TryExtractEmbeddedMetadata(rebuilt.Data, embeddedOutput ?? Stream.Null, progress, cancellationToken);
            if (candidate.Destination is string destination)
            {
                restored.Save(destination, cancellationToken);
            }
            restored.SetLength(0);
            if (embedded && embeddedDestination is not null)
            {
                embeddedOutput?.Save(embeddedDestination, cancellationToken);
            }
            libraries.Add(digest, decoded);
            BindModule(candidate.Scope, decoded);
            return new(
                candidate.Path,
                candidate.Entry,
                AndroidRecoveryStatus.Restored,
                candidate.Destination,
                EmbeddedMetadataPath: embedded ? embeddedDestination : null,
                Integrity: integrity,
                HasEmbeddedMetadata: embedded
            );
        }

        AndroidRecoveryResult RestoreMetadata(Candidate candidate, BinaryData source)
        {
            if (MetadataRestorer.Identify(source) is not uint version)
            {
                return new(candidate.Path, candidate.Entry, AndroidRecoveryStatus.NotTarget);
            }
            if (automatic && version is not (24 or 29 or 31 or 39))
            {
                return new(candidate.Path, candidate.Entry, AndroidRecoveryStatus.NotTarget);
            }
            string? context = null;
            ReadOnlyMemory<byte> module = ReadOnlyMemory<byte>.Empty;
            if (version == 24)
            {
                if (!modules.TryGetValue(candidate.Scope, out Dictionary<string, ReadOnlyMemory<byte>>? profiles) || profiles.Count != 1)
                {
                    if (automatic && (profiles is null || profiles.Count == 0))
                    {
                        return new(candidate.Path, candidate.Entry, AndroidRecoveryStatus.NotTarget);
                    }
                    throw new InvalidDataException(
                        $"Android v24.1 metadata requires exactly one decoded module 0x0C for its application; found {profiles?.Count ?? 0}."
                    );
                }
                (context, module) = profiles.Single();
            }
            (string, string?) key = (Digest(source, cancellationToken), context);
            if (metadata.TryGetValue(key, out MetadataRecovery? previously))
            {
                return new(candidate.Path, candidate.Entry, AndroidRecoveryStatus.Duplicate, Metadata: previously);
            }
            MetadataRecovery result;
            if (candidate.Destination is string destination)
            {
                using MemoryFile restored = new();
                result = MetadataRestorer.RestoreAndroid(source, restored, module.Span, progress, cancellationToken);
                if (result.ChangedMethods != 0)
                {
                    restored.Save(destination, cancellationToken);
                }
            }
            else
            {
                result = MetadataRestorer.RestoreAndroid(source, Stream.Null, module.Span, progress, cancellationToken);
            }
            metadata.Add(key, result);
            return new(
                candidate.Path,
                candidate.Entry,
                result.ChangedMethods != 0 ? AndroidRecoveryStatus.Restored : AndroidRecoveryStatus.Unchanged,
                result.ChangedMethods != 0 ? candidate.Destination : null,
                result
            );
        }

        void BindModule(Application scope, ReadOnlyMemory<byte> data)
        {
            if (data.IsEmpty || !remaining.ContainsKey(scope))
            {
                return;
            }
            if (!modules.TryGetValue(scope, out Dictionary<string, ReadOnlyMemory<byte>>? profiles))
            {
                profiles = new(StringComparer.Ordinal);
                modules.Add(scope, profiles);
            }
            profiles.TryAdd(Convert.ToHexString(SHA256.HashData(data.Span)), data);
        }
    }

    private static string Digest(BinaryData source, CancellationToken token)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] scratch = ArrayPool<byte>.Shared.Rent(128 * 1024);
        try
        {
            using Stream stream = source.OpenRead();
            int read;
            while ((read = stream.Read(scratch)) != 0)
            {
                token.ThrowIfCancellationRequested();
                hash.AppendData(scratch.AsSpan(0, read));
            }
            return Convert.ToHexString(hash.GetHashAndReset());
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(scratch, clearArray: true);
        }
    }

    internal sealed record Application(string Scope, string Name, ulong? Version);

    internal sealed record Candidate(string Path, AndroidPackageEntry Entry, Application Scope, string? Destination, bool Library, bool Archived);
}
