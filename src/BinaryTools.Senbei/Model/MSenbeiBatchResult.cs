namespace BinaryTools.Senbei;

/// <summary>A file recognized by the static input probe.</summary>
public sealed record SenbeiInput(string Path, SenbeiInputKind Kind, long Size);

/// <summary>Binary formats handled by the recovery library.</summary>
public enum SenbeiInputKind
{
    NotTarget,
    WindowsPe,
    AndroidLibrary,
    AndroidPackage,
    Il2CppMetadata,
}

/// <summary>File or directory access that could not be completed during a batch.</summary>
public sealed record SenbeiInputError(string Path, string Error);

/// <summary>The recognized files, clean skips and access failures from an input scan.</summary>
public sealed record SenbeiScanResult(IReadOnlyList<SenbeiInput> Inputs, int Skipped, IReadOnlyList<SenbeiInputError> Errors);

/// <summary>Restoration result for one Windows image, including the static report when recovery produced bytes.</summary>
public sealed record PeRecoveryResult(string InputPath, string? OutputPath, BinaryIntegrityReport? Integrity, string? Error);

/// <summary>Results of restoring one file or a tree of protected binaries.</summary>
public sealed record SenbeiBatchResult(
    SenbeiScanResult Scan,
    IReadOnlyList<PeRecoveryResult> Windows,
    IReadOnlyList<AndroidRecoveryResult> Android,
    IReadOnlyList<SenbeiInputError> PackageErrors
);
