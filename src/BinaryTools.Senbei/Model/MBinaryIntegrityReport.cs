namespace BinaryTools.Senbei;

/// <summary>One structurally verified defect in a PE or ELF binary.</summary>
public sealed record BinaryFinding(BinaryFindingSeverity Severity, string Message);

/// <summary>Severity used when validating a recovered image.</summary>
public enum BinaryFindingSeverity
{
    Warning,
    Fatal,
}

/// <summary>Results of inspecting a binary without loading or executing it.</summary>
public sealed record BinaryIntegrityReport(IReadOnlyList<BinaryFinding> Findings)
{
    /// <summary>Whether validation found a defect that makes a candidate layout unusable.</summary>
    public bool HasFatal => Findings.Any(static finding => finding.Severity == BinaryFindingSeverity.Fatal);
}
