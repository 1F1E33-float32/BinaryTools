namespace BinaryTools.ACEWindows;

internal sealed record PackedBlock(long Offset, uint Address);

internal sealed record PackedModulePlan(byte[] Properties, IReadOnlyList<PackedBlock> Blocks);
