namespace BinaryTools.Senbei;

/// <summary>COFF and optional-header details for a Windows executable or library.</summary>
public sealed record PeInspection(
    bool IsPe32Plus,
    ushort Machine,
    bool IsDll,
    bool IsManaged,
    bool HasProtectionHeader,
    uint EntryPoint,
    ulong ImageBase,
    IReadOnlyList<PeSection> Sections
);

/// <summary>File and virtual ranges of a PE section.</summary>
public sealed record PeSection(string Name, uint VirtualAddress, uint VirtualSize, uint FileOffset, uint FileSize, uint Characteristics);
