namespace BinaryTools.Senbei;

/// <summary>File and working-image bounds declared by a PE protection header.</summary>
public sealed record PeProtectedPayload(
    long FileOffset,
    uint DestinationRva,
    uint Length,
    uint EncryptedPrefixLength,
    uint AnchorRva,
    uint ImageLength
);
