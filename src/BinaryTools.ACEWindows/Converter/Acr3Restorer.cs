using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class Acr3Restorer
{
    internal static void Restore(PeImage image, AuthenticatedArchive archive, CancellationToken token)
    {
        List<byte[]> decoded = [];
        foreach (AuthenticatedRegion region in archive.Regions)
        {
            if (region.Size > Array.MaxLength)
            {
                throw new InvalidDataException("ACE ACR3 region exceeds the managed output limit.");
            }
            byte[] bytes = new byte[region.Size];
            int position = 0;
            for (int i = 0; i < region.Chunks.Count; i++)
            {
                token.ThrowIfCancellationRequested();
                AuthenticatedChunk chunk = region.Chunks[i];
                try
                {
                    byte[] plain = Acr3Cipher.Decrypt(
                        archive.Algorithm,
                        region.Key,
                        region.Seed,
                        (uint)i,
                        Aad(archive, region, (uint)i, chunk),
                        image.Read(chunk.Source, chunk.PackedSize + 16L).ReadBytes()
                    );
                    byte[] output = chunk.Compression switch
                    {
                        0 => plain,
                        1 => DecodeWrapper(plain, chunk.Size, token),
                        2 => AplibReader.Decode(plain, chunk.Size, token),
                        _ => throw new InvalidDataException("ACE ACR3 compression is unsupported."),
                    };
                    if (output.LongLength != chunk.Size)
                    {
                        throw new InvalidDataException("ACE ACR3 decoded block length mismatch.");
                    }
                    output.CopyTo(bytes, position);
                    position += output.Length;
                }
                catch (InvalidDataException ex)
                {
                    throw new InvalidDataException($"ACE ACR3 region {region.Id} block {i}: {ex.Message}", ex);
                }
            }
            decoded.Add(bytes);
        }
        // Decode all sources before materialization moves any raw file offsets.
        foreach (int section in archive.Regions.Select(r => r.Section).Distinct())
        {
            token.ThrowIfCancellationRequested();
            image.Materialize(section);
        }
        for (int i = 0; i < archive.Regions.Count; i++)
        {
            token.ThrowIfCancellationRequested();
            image.Write(image.Map(archive.Regions[i].Address, decoded[i].Length), decoded[i]);
        }
    }

    private static byte[] DecodeWrapper(byte[] plain, uint size, CancellationToken token)
    {
        BinaryData data = BinaryData.FromBytes(plain);
        if (WrapperDecoder.Sizes(data, 0) != (size, plain.Length - 16L))
        {
            throw new InvalidDataException("ACE ACR3 WWWT declared extent mismatch.");
        }
        return WrapperDecoder.Decode(data, 0, 1 << 26, token);
    }

    private static byte[] Aad(AuthenticatedArchive archive, AuthenticatedRegion region, uint index, AuthenticatedChunk chunk)
    {
        using MemoryStream stream = new(60);
        using BinaryDataWriter writer = new(stream, leaveOpen: true);
        writer.Write("ACR3"u8);
        writer.WriteUInt16(1);
        writer.WriteUInt32(archive.Algorithm);
        writer.Write(archive.Build);
        writer.WriteUInt32(region.Id);
        writer.WriteByte(region.Kind);
        foreach (uint value in new[] { region.Seed, index, chunk.Address, chunk.Size, chunk.PackedSize })
        {
            writer.WriteUInt32(value);
        }
        writer.WriteByte(chunk.Compression);
        writer.WriteUInt32(chunk.Offset);
        writer.WriteByte(region.Storage);
        writer.Write(new byte[3]);
        return stream.ToArray();
    }
}
