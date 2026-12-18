namespace BinaryTools.Senbei;

/// <summary>Counts of method records and changed fields after a validated metadata recovery.</summary>
public sealed record MetadataRecovery(uint Version, int Methods, int ChangedMethods);
