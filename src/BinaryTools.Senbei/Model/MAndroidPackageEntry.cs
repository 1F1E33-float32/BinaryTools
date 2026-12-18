namespace BinaryTools.Senbei;

/// <summary>A native library or IL2CPP metadata entry, with the nested APK name when applicable.</summary>
public sealed record AndroidPackageEntry(string? Apk, string Name, long Size)
{
    /// <summary>Application ID from the root manifest when it also has a valid version code.</summary>
    public string? Application { get; init; }

    /// <summary>Combined versionCodeMajor and versionCode from the root manifest.</summary>
    public ulong? VersionCode { get; init; }
}
