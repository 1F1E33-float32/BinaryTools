using System.IO.Compression;

namespace BinaryTools.Tests.Fixtures;

internal static class ZipFixture
{
    public static byte[] Zip(IEnumerable<(string Name, byte[] Bytes)> files, CompressionLevel compression = CompressionLevel.Optimal)
    {
        using MemoryStream stream = new();
        using (ZipArchive archive = new(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach ((string name, byte[] bytes) in files)
            {
                using Stream destination = archive.CreateEntry(name, compression).Open();
                destination.Write(bytes);
            }
        }
        return stream.ToArray();
    }
}
