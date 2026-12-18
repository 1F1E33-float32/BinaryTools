namespace BinaryTools.Senbei;

/// <summary>A decoded Android module with its optional metadata and entry point offsets.</summary>
public sealed record AndroidModule(ReadOnlyMemory<byte> Image, ReadOnlyMemory<byte> Metadata, uint EntryPoint);
