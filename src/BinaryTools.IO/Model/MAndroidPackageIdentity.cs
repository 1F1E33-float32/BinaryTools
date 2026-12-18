namespace BinaryTools.IO;

/// <summary>Package and split identity declared by an Android manifest; Version combines the major and low version codes.</summary>
public sealed record AndroidPackageIdentity(string Package, ulong Version, string VersionName, string Split);
