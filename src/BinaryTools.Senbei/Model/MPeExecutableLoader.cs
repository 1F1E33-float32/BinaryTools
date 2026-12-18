namespace BinaryTools.Senbei;

/// <summary>Verified PE32+ executable loader stages and its section-table layout.</summary>
public sealed record PeExecutableLoader(
    long ConfigurationRva,
    uint FirstStageRva,
    uint SecondStageRva,
    uint ThirdStageRva,
    uint FourthStageRva,
    uint FifthStageRva,
    bool HasSectionMarker
);
