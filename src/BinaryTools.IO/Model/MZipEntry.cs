namespace BinaryTools.IO;

/// <summary>A ZIP entry whose compressed bytes borrow the source owner; keep that owner alive while using the entry.</summary>
public sealed record ZipEntry(string Name, long Size, uint Crc, ushort Method, BinaryData Compressed);
