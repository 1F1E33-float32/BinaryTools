namespace BinaryTools.Senbei;

/// <summary>Result of restoring one Android package entry.</summary>
public sealed record AndroidRecoveryResult(
    string PackagePath,
    AndroidPackageEntry Entry,
    AndroidRecoveryStatus Status,
    string? OutputPath = null,
    MetadataRecovery? Metadata = null,
    string? EmbeddedMetadataPath = null,
    string? Error = null,
    BinaryIntegrityReport? Integrity = null,
    bool HasEmbeddedMetadata = false
);

/// <summary>Outcome of examining or restoring an Android package entry.</summary>
public enum AndroidRecoveryStatus
{
    Restored,
    Duplicate,
    Unchanged,
    NotTarget,
    Failed,
}
