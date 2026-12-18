namespace BinaryTools.NProtect;

/// <summary>Recovery results for a directory tree. One failed file does not stop the remaining files.</summary>
public sealed record NProtectBatchResult(IReadOnlyList<NProtectFileResult> Files, int SkippedCount) : IDisposable
{
    /// <summary>True when every selected file was restored.</summary>
    public bool Succeeded => Files.All(static file => file.Error is null);

    public void Dispose()
    {
        foreach (NProtectFileResult file in Files)
        {
            file.Dispose();
        }
    }
}

/// <summary>Input path, caller-owned restored bytes and any recovery failure for one selected file.</summary>
public sealed record NProtectFileResult(string InputPath, byte[]? Data, string? Error) : IDisposable
{
    public byte[]? Data { get; private set; } = Data;

    public void Dispose()
    {
        if (Data is byte[] bytes)
        {
            Array.Clear(bytes);
            Data = null;
        }
    }
}
