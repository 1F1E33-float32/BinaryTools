namespace BinaryTools.IO;

/// <summary>A stage's enclosing path; equal names in different branches remain distinct.</summary>
public sealed record StagePath(string Stage, StagePath? Parent = null);
