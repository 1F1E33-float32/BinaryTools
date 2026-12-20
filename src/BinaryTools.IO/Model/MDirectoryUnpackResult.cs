namespace BinaryTools.IO;

/// <summary>A successfully published restored file.</summary>
public sealed record UnpackedFile(string InputPath, string OutputPath, string Kind);

/// <summary>A failed input with a concise cause and complete diagnostic details.</summary>
public sealed record UnpackFailure(string InputPath, string Error, string? Details = null);

/// <summary>The outputs and failures of a directory unpacker.</summary>
public sealed record DirectoryUnpackResult(string Name, IReadOnlyList<UnpackedFile> Files, IReadOnlyList<UnpackFailure> Failures)
{
    public bool Succeeded => Failures.Count == 0;
}
