using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class PackedModuleRestorer
{
    internal static bool Restore(PeImage image, MemoryFile output, CancellationToken token)
    {
        PackedModuleReader reader = new(image, token);
        if (!reader.IsPacked())
        {
            return false;
        }
        PackedModulePlan plan = reader.Read();
        uint size = image.Data.ReadUInt32(image.Optional + 56);
        uint headers = image.Data.ReadUInt32(image.Optional + 60);
        if (size == 0 || headers > size || headers > image.Data.Length || headers < image.SectionTable + (image.Sections.Count * 40L))
        {
            throw new InvalidDataException("ACE VMP image or header size is invalid.");
        }
        output.SetLength(size);
        Copy(image.Data.Slice(0, headers), output, token);
        using BinaryDataWriter writer = new(output, leaveOpen: true);
        foreach (PeSection section in image.Sections)
        {
            token.ThrowIfCancellationRequested();
            if (section.RawSize != 0 && section.Offset != 0)
            {
                if (section.Address + (ulong)section.RawSize > size)
                {
                    throw new InvalidDataException($"ACE VMP raw section '{section.Name}' exceeds the mapped image.");
                }
                output.Position = section.Address;
                Copy(image.Data.Slice(section.Offset, section.RawSize), output, token);
            }
            writer.Position = image.SectionTable + (section.Index * 40) + 20;
            writer.WriteUInt32(section.Address);
            if (section.VirtualSize != 0)
            {
                writer.Position = image.SectionTable + (section.Index * 40) + 16;
                writer.WriteUInt32(section.VirtualSize);
            }
        }
        foreach (PackedBlock block in plan.Blocks)
        {
            token.ThrowIfCancellationRequested();
            if (block.Address >= size)
            {
                throw new InvalidDataException($"ACE VMP block destination 0x{block.Address:X} exceeds the mapped image.");
            }
            output.Position = block.Address;
            long written = WrapperDecoder.DecodeBlock(image.Data, block.Offset, plan.Properties, output, size - block.Address, token);
            if (written == 0)
            {
                throw new InvalidDataException($"ACE VMP block at 0x{block.Offset:X} produced no data.");
            }
        }
        output.Flush();
        return true;
    }

    private static void Copy(BinaryData data, Stream output, CancellationToken token)
    {
        using Stream source = data.OpenRead();
        byte[] buffer = new byte[0x10000];
        for (int read = source.Read(buffer); read != 0; read = source.Read(buffer))
        {
            token.ThrowIfCancellationRequested();
            output.Write(buffer, 0, read);
        }
    }
}
