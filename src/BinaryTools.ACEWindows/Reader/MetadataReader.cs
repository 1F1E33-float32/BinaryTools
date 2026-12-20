using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class MetadataReader
{
    internal static ImageMetadata Recover(PeImage image, PeImage protector, CancellationToken token)
    {
        List<long> offsets = [];
        foreach (PeSection section in image.Sections)
        {
            uint encoded = image.Data.ReadUInt32(image.SectionTable + (section.Index * 40) + 28);
            if (encoded != 0)
            {
                offsets.Add(image.Map(encoded ^ 0x829d619c, 16));
            }
        }
        if (offsets.Count != 0)
        {
            if (offsets.Count != 1)
            {
                throw new InvalidDataException("ACE executable contains multiple metadata wrapper references.");
            }
            return Decode(image, BinaryData.FromBytes(WrapperDecoder.Decode(image.Data, offsets[0], 1 << 26, token)), token, protector);
        }
        ImageMetadata? result = null;
        foreach (PeSection section in protector.Sections)
        {
            token.ThrowIfCancellationRequested();
            if (section.RawSize == 0 || WrapperDecoder.Sizes(protector.Data, section.Offset) is null)
            {
                continue;
            }
            BinaryData blob = BinaryData.FromBytes(WrapperDecoder.Decode(protector.Data, section.Offset, 1 << 26, token));
            if (blob.Length < 4 || blob.ReadUInt32(0) != 0x9856d69a)
            {
                continue;
            }
            if (result is not null)
            {
                throw new InvalidDataException("ACE protector contains multiple metadata wrappers.");
            }
            result = Decode(image, blob, token, protector);
        }
        return result ?? throw new InvalidDataException("ACE metadata was not found in the executable or protector section headers.");
    }

    internal static ImageMetadata Decode(PeImage image, BinaryData data, CancellationToken token, PeImage? protector = null)
    {
        BinaryDataReader reader = new(data);
        if (unchecked((reader.ReadUInt32() ^ 0xbdcd2853) + 0xda640137) != 0)
        {
            throw new InvalidDataException("ACE metadata record magic is invalid.");
        }
        uint count = unchecked((reader.ReadUInt32() ^ 0xeca953dc) + 0xb6208be5);
        if (count > reader.Remaining / 8)
        {
            throw new InvalidDataException("ACE metadata directory is truncated.");
        }
        List<(uint Id, uint Size)> directory = [];
        HashSet<uint> seen = [];
        for (uint i = 0; i < count; i++)
        {
            token.ThrowIfCancellationRequested();
            uint id = unchecked((reader.ReadUInt32() ^ 0x9a50c090) + 0x129dc4e3);
            uint size = unchecked((reader.ReadUInt32() ^ 0x00670c3d) + 0x3ca1095a);
            if (!seen.Add(id))
            {
                throw new InvalidDataException($"ACE metadata duplicates record {id}.");
            }
            directory.Add((id, size));
        }
        Dictionary<uint, BinaryData> records = [];
        foreach ((uint id, uint size) in directory)
        {
            records.Add(id, reader.ReadData(size));
        }
        reader.RequireEnd();
        BinaryData Record(uint id) =>
            records.TryGetValue(id, out BinaryData? value) ? value : throw new InvalidDataException($"ACE metadata record {id} is absent.");
        if (!records.ContainsKey(1))
        {
            return new(FlatEntry(Record(5)), Layout(image, Record(3), false, null, 1 << 24, token), null, null);
        }
        BinaryData configuration = Record(2);
        bool hasTail = records.ContainsKey(5);
        ulong? seed;
        uint entry;
        TailTarget? tail;
        if (configuration.Length >= 4 && configuration.ReadUInt32(0) == 0x32534353)
        {
            if (protector is null)
            {
                throw new InvalidDataException("ACE SCS2 requires the matching Base key program.");
            }
            BinaryData? plain = null;
            Scs2KeyWrapper? selected = null;
            InvalidDataException? lastError = null;
            foreach (Scs2KeyWrapper wrapper in Scs2KeyWrapper.Read(protector, token))
            {
                BinaryData decoded;
                try
                {
                    decoded = Scs2Cipher.Decrypt(configuration, wrapper, token);
                }
                catch (InvalidDataException ex)
                {
                    lastError = ex;
                    continue;
                }
                if (selected is not null)
                {
                    throw new InvalidDataException("ACE SCS2 matches multiple authenticated Base key programs.");
                }
                plain = decoded;
                selected = wrapper;
            }
            if (selected is null || plain is null)
            {
                throw new InvalidDataException($"ACE SCS2 does not match any Base key program: {lastError?.Message}", lastError);
            }
            (seed, entry, tail) = ConfigurationReader.ReadScs2(plain, hasTail, selected, token);
            BinaryData layout = Record(1);
            if (layout.Length >= 4 && layout.ReadUInt32(0) == 0x33524341)
            {
                AuthenticatedArchive archive = Acr3Reader.Read(layout, Record(12), selected, image, token);
                return new(entry, new(0, null, [], [], 1 << 26, archive), tail, tail is not null ? Record(5) : null);
            }
        }
        else
        {
            (seed, entry, tail) = ConfigurationReader.Read(ConfigurationCipher.Decrypt(configuration, token), hasTail, token);
        }
        CodeLayout? xor = null;
        CodeLayout? compressed = null;
        InvalidDataException? xorError = null;
        try
        {
            xor = Layout(image, Record(1), true, seed, 1 << 26, token);
        }
        catch (InvalidDataException ex)
        {
            xorError = ex;
        }
        try
        {
            compressed = Layout(image, Record(1), false, seed, 1 << 26, token);
        }
        catch (InvalidDataException ex) when (xor is null)
        {
            throw new InvalidDataException(
                $"ACE code layout is neither an encrypted-record list nor a compressed-chunk list: {xorError?.Message}; {ex.Message}",
                ex
            );
        }
        catch (InvalidDataException)
        {
            // The checked encrypted-record serialization already matched.
        }
        if (xor is not null && compressed is not null)
        {
            throw new InvalidDataException("ACE code region serialization is ambiguous.");
        }
        return new(
            entry,
            xor ?? compressed ?? throw new InvalidDataException("ACE code layout is absent."),
            tail,
            tail is not null ? Record(5) : null
        );
    }

    internal static uint FlatEntry(BinaryData image)
    {
        if (image.Length != 0x240)
        {
            throw new InvalidDataException("ACE flat image information must contain 0x240 bytes.");
        }
        uint encoded = image.ReadUInt32(0xc0);
        if ((image.ReadUInt32(0x24) ^ encoded) != image.ReadUInt32(0x64))
        {
            throw new InvalidDataException("ACE flat image entry integrity mismatch.");
        }
        unchecked
        {
            uint value = (~encoded + 0x551b54a4) ^ 0xbee75cf5;
            return (~value + 0x02f03f96) ^ 0x28c6c119;
        }
    }

    private static CodeLayout Layout(PeImage image, BinaryData data, bool encrypted, ulong? seed, uint dictionary, CancellationToken token)
    {
        BinaryDataReader reader = new(data);
        uint count = reader.ReadUInt32();
        if (count > reader.Remaining / 16)
        {
            throw new InvalidDataException("ACE code section list is truncated.");
        }
        CodeLayout? selected = null;
        for (uint i = 0; i < count; i++)
        {
            token.ThrowIfCancellationRequested();
            uint address = reader.ReadUInt32();
            uint size = reader.ReadUInt32();
            uint block = reader.ReadUInt32();
            uint length = reader.ReadUInt32();
            if (length > reader.Remaining / (encrypted ? 8 : 4) || length > int.MaxValue || (encrypted && block == 0))
            {
                throw new InvalidDataException("ACE code record count or block size is invalid.");
            }
            List<CodeRegion> regions = [];
            List<uint> chunks = [];
            for (uint j = 0; j < length; j++)
            {
                token.ThrowIfCancellationRequested();
                uint value = reader.ReadUInt32();
                if (encrypted)
                {
                    uint extent = reader.ReadUInt32();
                    if (extent > block)
                    {
                        throw new InvalidDataException("ACE encrypted record exceeds its declared block size.");
                    }
                    regions.Add(new(value, extent));
                }
                else
                {
                    chunks.Add(value);
                }
            }
            if (address != image.Sections[0].Address)
            {
                continue;
            }
            if (selected is not null)
            {
                throw new InvalidDataException("ACE metadata duplicates the first code section.");
            }
            if (encrypted && (seed is null or ulong.MaxValue))
            {
                throw new InvalidDataException("ACE encrypted code seed is absent or invalid.");
            }
            selected = encrypted
                ? new(size, (uint)(seed ?? 0), regions.OrderBy(r => r.Address).ToArray(), [], dictionary)
                : new(size, null, [], SectionRestorer.Plan(image, size, block, chunks, token), dictionary);
        }
        reader.RequireEnd();
        return selected ?? throw new InvalidDataException("ACE metadata has no layout for the first code section.");
    }
}
