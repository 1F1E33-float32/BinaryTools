namespace BinaryTools.IO;

/// <summary>
/// Stage counters with an optional transfer rate; file counters can carry a rate without being byte counters. <see cref="Parent"/> names
/// the enclosing stage when the stage runs inside an active <see cref="ProgressScope"/>.
/// </summary>
public sealed record StageProgress(string Stage, long Current, long Total, double? BytesPerSecond = null, bool IsBytes = false, string? Parent = null)
{
    /// <summary>The enclosing path of <see cref="Parent"/>, from its immediate parent outward. Null means Parent is a root stage.</summary>
    public StagePath? Ancestors { get; init; }
}
