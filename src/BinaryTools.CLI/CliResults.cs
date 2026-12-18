using System.Text.Json;
using System.Text.Json.Serialization;
using BinaryTools.NProtect;
using BinaryTools.Senbei;

namespace BinaryTools.CLI;

internal abstract record CliCommandResult(string Tool, bool Succeeded)
{
    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    internal abstract void WriteHumanReadable(TextWriter writer);

    internal void WriteJson(TextWriter writer) => writer.WriteLine(JsonSerializer.Serialize(this, GetType(), JsonOptions));
}

internal sealed record CliFileFailure(string InputPath, string Error);

internal sealed record AceAndroidRestoredFile(
    string Kind,
    string InputPath,
    string OutputPath,
    string LoaderPath,
    int? RestoredSymbols = null,
    IReadOnlyList<string>? RestoredHooks = null,
    IReadOnlyList<string>? Warnings = null,
    IReadOnlyList<string>? LoaderImports = null,
    int? LoaderRelocationCount = null
);

internal sealed record AceAndroidCliResult(
    string InputPath,
    string OutputPath,
    IReadOnlyList<AceAndroidRestoredFile> Files,
    IReadOnlyList<CliFileFailure> Failures
) : CliCommandResult("ace-android", Failures.Count == 0)
{
    internal override void WriteHumanReadable(TextWriter writer)
    {
        foreach (AceAndroidRestoredFile file in Files)
        {
            if (file.Kind == "metadata")
            {
                writer.WriteLine($"OK [metadata] {file.InputPath} -> {file.OutputPath}");
            }
            else
            {
                int hooks = file.RestoredHooks?.Count ?? 0;
                int warnings = file.Warnings?.Count ?? 0;
                writer.WriteLine(
                    $"OK [module] {file.InputPath} -> {file.OutputPath} (symbols={file.RestoredSymbols ?? 0}, hooks={hooks}, warnings={warnings})"
                );
            }
        }
        foreach (CliFileFailure failure in Failures)
        {
            writer.WriteLine($"FAILED {failure.InputPath}: {failure.Error}");
        }
        writer.WriteLine($"ace-android: restored {Files.Count} file(s), failed {Failures.Count} -> {OutputPath}");
    }
}

internal sealed record AceWindowsCliResult(string InputPath, string ProtectorPath, string OutputPath, string ExecutablePath, string? ModulePath)
    : CliCommandResult("ace-windows", true)
{
    internal override void WriteHumanReadable(TextWriter writer)
    {
        writer.WriteLine($"OK [executable] {InputPath} -> {ExecutablePath}");
        if (ModulePath is not null)
        {
            writer.WriteLine($"OK [tvm] {ModulePath}");
        }
        writer.WriteLine($"ace-windows: restored to {OutputPath}");
    }
}

internal sealed record NProtectRestoredFile(string InputPath, string OutputPath, NProtectFileKind Kind, int OutputBytes);

internal sealed record NProtectCliResult(
    string InputPath,
    string OutputPath,
    IReadOnlyList<NProtectRestoredFile> Files,
    int SkippedCount,
    IReadOnlyList<CliFileFailure> Failures
) : CliCommandResult("nprotect", Failures.Count == 0)
{
    internal override void WriteHumanReadable(TextWriter writer)
    {
        foreach (NProtectRestoredFile file in Files)
        {
            writer.WriteLine($"OK [{file.Kind.ToString().ToLowerInvariant()}] {file.InputPath} -> {file.OutputPath} ({file.OutputBytes} bytes)");
        }
        foreach (CliFileFailure failure in Failures)
        {
            writer.WriteLine($"FAILED {failure.InputPath}: {failure.Error}");
        }
        writer.WriteLine($"nprotect: restored {Files.Count}, failed {Failures.Count}, skipped {SkippedCount} -> {OutputPath}");
    }
}

internal sealed record SenbeiScanSummary(int Targets, int Skipped, IReadOnlyList<SenbeiInputError> Errors);

internal sealed record SenbeiWindowsSummary(
    string InputPath,
    string? OutputPath,
    IReadOnlyList<BinaryFinding> Findings,
    bool HasFatal,
    string? Error
);

internal sealed record SenbeiAndroidSummary(
    string PackagePath,
    string? Apk,
    string EntryName,
    AndroidRecoveryStatus Status,
    string? OutputPath,
    MetadataRecovery? Metadata,
    string? EmbeddedMetadataPath,
    bool HasEmbeddedMetadata,
    IReadOnlyList<BinaryFinding> Findings,
    bool HasFatal,
    string? Error
);

internal sealed record SenbeiCliResult(
    string Mode,
    string InputPath,
    string? OutputPath,
    SenbeiScanSummary Scan,
    IReadOnlyList<SenbeiWindowsSummary> Windows,
    IReadOnlyList<SenbeiAndroidSummary> Android,
    IReadOnlyList<SenbeiInputError> PackageErrors,
    bool Succeeded
) : CliCommandResult("senbei", Succeeded)
{
    internal override void WriteHumanReadable(TextWriter writer)
    {
        int peSucceeded = Windows.Count(static item => item.Error is null);
        int peFailed = Windows.Count - peSucceeded;
        int androidRestored = Android.Count(static item => item.Status == AndroidRecoveryStatus.Restored);
        int androidFailed = Android.Count(static item => item.Status == AndroidRecoveryStatus.Failed);
        foreach (SenbeiWindowsSummary item in Windows)
        {
            if (item.Error is not null)
            {
                writer.WriteLine($"FAILED [pe] {item.InputPath}: {item.Error}");
            }
            else if (item.OutputPath is not null)
            {
                writer.WriteLine($"OK [pe] {item.InputPath} -> {item.OutputPath} (findings={item.Findings.Count})");
            }
            else
            {
                writer.WriteLine($"INSPECT [pe] {item.InputPath} (findings={item.Findings.Count}, fatal={item.HasFatal})");
            }
        }
        foreach (SenbeiAndroidSummary item in Android)
        {
            string entry = item.Apk is null ? item.EntryName : $"{item.Apk}!{item.EntryName}";
            if (item.Status == AndroidRecoveryStatus.Failed)
            {
                writer.WriteLine($"FAILED [android] {item.PackagePath} ({entry}): {item.Error}");
            }
            else if (item.OutputPath is not null)
            {
                writer.WriteLine($"OK [android:{item.Status.ToString().ToLowerInvariant()}] {item.PackagePath} ({entry}) -> {item.OutputPath}");
            }
            else
            {
                writer.WriteLine($"INSPECT [android:{item.Status.ToString().ToLowerInvariant()}] {item.PackagePath} ({entry})");
            }
        }
        foreach (SenbeiInputError error in Scan.Errors)
        {
            writer.WriteLine($"FAILED [scan] {error.Path}: {error.Error}");
        }
        foreach (SenbeiInputError error in PackageErrors)
        {
            writer.WriteLine($"FAILED [package] {error.Path}: {error.Error}");
        }
        string target = OutputPath is null ? InputPath : OutputPath;
        writer.WriteLine(
            $"senbei ({Mode}): targets={Scan.Targets}, skipped={Scan.Skipped}, pe={peSucceeded}/{Windows.Count} (failed={peFailed}), android_restored={androidRestored}, android_failed={androidFailed}, scan_errors={Scan.Errors.Count}, package_errors={PackageErrors.Count} -> {target}"
        );
    }
}
