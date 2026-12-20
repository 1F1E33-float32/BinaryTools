using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class MetadataResourceReader
{
    internal static BinaryData Read(PeImage image, CancellationToken token) =>
        TryRead(image, token) ?? throw new InvalidDataException("ACE CFG/130 embedded metadata resource is absent.");

    internal static BinaryData? TryRead(PeImage image, CancellationToken token)
    {
        (uint address, uint size) = image.Directory(2);
        if (address == 0 && size == 0)
        {
            return null;
        }
        BinaryData directory = image.Read(address, size);
        if (Find(directory, 0, "CFG", null, token) is not uint type || Find(directory, type, null, 130, token) is not uint resource)
        {
            return null;
        }
        BinaryData languages = directory.Slice(resource, 16);
        int count = languages.ReadUInt16(12) + languages.ReadUInt16(14);
        BinaryData entries = directory.Slice(resource + 16L, count * 8L);
        BinaryData? result = null;
        for (int i = 0; i < count; i++)
        {
            token.ThrowIfCancellationRequested();
            uint entry = entries.ReadUInt32((i * 8L) + 4);
            if ((entry & 0x80000000) != 0)
            {
                throw new InvalidDataException("ACE CFG/130 language entry is not a resource leaf.");
            }
            BinaryData leaf = directory.Slice(entry, 16);
            BinaryData data = image.Read(leaf.ReadUInt32(0), leaf.ReadUInt32(4));
            if (result is not null && !result.ReadBytes().AsSpan().SequenceEqual(data.ReadBytes()))
            {
                throw new InvalidDataException("ACE image contains conflicting CFG/130 metadata resources.");
            }
            result = data;
        }
        return result ?? throw new InvalidDataException("ACE CFG/130 metadata resource has no language entry.");
    }

    private static uint? Find(BinaryData directory, uint offset, string? name, uint? id, CancellationToken token)
    {
        BinaryData header = directory.Slice(offset, 16);
        int count = header.ReadUInt16(12) + header.ReadUInt16(14);
        BinaryData entries = directory.Slice(offset + 16L, count * 8L);
        uint? found = null;
        for (int i = 0; i < count; i++)
        {
            token.ThrowIfCancellationRequested();
            uint key = entries.ReadUInt32(i * 8L);
            bool matches = id is uint number && key == number;
            if (name is not null && (key & 0x80000000) != 0)
            {
                uint text = key & 0x7fffffff;
                ushort length = directory.ReadUInt16(text);
                matches = Encoding.Unicode.GetString(directory.Slice(text + 2L, length * 2L).ReadBytes()) == name;
            }
            if (!matches)
            {
                continue;
            }
            uint child = entries.ReadUInt32((i * 8L) + 4);
            if ((child & 0x80000000) == 0 || found is not null)
            {
                throw new InvalidDataException("ACE metadata resource directory is malformed or duplicated.");
            }
            found = child & 0x7fffffff;
        }
        return found;
    }
}
