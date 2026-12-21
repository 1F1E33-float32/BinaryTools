using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class ImportResolver
{
    // Native name hashing at sub_1802BAC10: FNV-1 in the high word, polynomial 131 in the low word.
    internal static ulong Hash(string name)
    {
        uint fnv = 0x811c9dc5;
        uint polynomial = 0;
        foreach (char value in name)
        {
            if (value > 127)
            {
                throw new InvalidDataException($"ACE import name '{name}' is not ASCII.");
            }
            fnv = unchecked((fnv * 0x01000193) ^ value);
            polynomial = unchecked((polynomial * 131) + value);
        }
        return ((ulong)fnv << 32) | polynomial;
    }

    internal static IReadOnlyList<ResolvedImport> Resolve(
        IReadOnlyList<ImportRecord> records,
        IReadOnlyList<AceModuleSource> modules,
        ushort machine,
        CancellationToken token
    )
    {
        List<(string Name, string Host)> candidates = [];
        bool schemaRead = false;
        foreach (AceModuleSource source in modules)
        {
            token.ThrowIfCancellationRequested();
            ValidateName(source.Name);
            if (!schemaRead && source.Name.Equals("apisetschema.dll", StringComparison.OrdinalIgnoreCase))
            {
                PeImage image = new(source.Data, token);
                if (image.Sections.FirstOrDefault(s => s.Name == ".apiset") is PeSection section)
                {
                    candidates.AddRange(ApiSets(BinaryData.FromBytes(source.Data.Slice(section.Offset, section.RawSize).ReadBytes()), token));
                    schemaRead = true;
                }
            }
        }
        candidates.AddRange(modules.Select(m => (m.Name.ToLowerInvariant(), m.Name.ToLowerInvariant())));
        Dictionary<ulong, List<(string Name, string Host)>> pool = [];
        foreach ((string name, string host) in candidates)
        {
            ulong hash = Hash(name.ToLowerInvariant());
            if (!pool.TryGetValue(hash, out List<(string Name, string Host)>? list))
            {
                list = [];
                pool.Add(hash, list);
            }
            list.Add((name.ToLowerInvariant(), host.ToLowerInvariant()));
        }
        Dictionary<string, Dictionary<ulong, string>> exportCache = new(StringComparer.OrdinalIgnoreCase);
        List<ResolvedImport> result = [];
        HashSet<uint> slots = [];
        foreach (ImportRecord record in records)
        {
            token.ThrowIfCancellationRequested();
            if (!slots.Add(record.Slot))
            {
                throw new InvalidDataException($"ACE recipe repeats IAT slot 0x{record.Slot:X}.");
            }
            uint encodedLength = (uint)(record.Metadata >> 32);
            (string Name, string Host)? selected = null;
            if (encodedLength >= 2 && pool.TryGetValue(record.ModuleHash, out List<(string Name, string Host)>? choices))
            {
                foreach ((string name, string host) in choices)
                {
                    if (name.Length == encodedLength - 2)
                    {
                        selected = (name, host);
                        break;
                    }
                }
            }
            if (selected is not (string dll, string hostName))
            {
                throw new InvalidDataException($"ACE IAT slot 0x{record.Slot:X} has unresolved module hash 0x{record.ModuleHash:X16}.");
            }
            if (!exportCache.TryGetValue(hostName, out Dictionary<ulong, string>? exports))
            {
                PeImage? host = null;
                foreach (AceModuleSource source in modules.Where(m => m.Name.Equals(hostName, StringComparison.OrdinalIgnoreCase)))
                {
                    if (
                        source.Data.Length >= 64
                        && source.Data.ReadUInt16(0) == 0x5a4d
                        && source.Data.ReadUInt16(source.Data.ReadUInt32(60) + 4L) != machine
                    )
                    {
                        continue;
                    }
                    // Export tables and names require many small reads. Load only this referenced host once,
                    // rather than issuing a file read for each header field and export name.
                    PeImage candidate = new(BinaryData.FromBytes(source.Data.ReadBytes()), token);
                    if (candidate.Machine == machine)
                    {
                        host = candidate;
                        break;
                    }
                }
                if (host is null)
                {
                    throw new InvalidDataException($"ACE import module '{hostName}' has no supplied PE image for machine 0x{machine:X4}.");
                }
                using MemoryFile unpacked = new();
                try
                {
                    if (PackedModuleRestorer.Restore(host, unpacked, token))
                    {
                        using BinarySourceReader source = new(unpacked, leaveOpen: true);
                        exports = Exports(new(source.Data, token), token);
                    }
                    else
                    {
                        exports = Exports(host, token);
                    }
                }
                catch (Exception ex) when (ex is IOException or InvalidDataException or NotSupportedException)
                {
                    throw new InvalidDataException($"Cannot read ACE import exports from '{hostName}': {ErrorMessage.DescribeCauses(ex)}", ex);
                }
                exportCache.Add(hostName, exports);
            }
            if (record.Ordinal != 0)
            {
                result.Add(new(record.Slot, dll, null, record.Ordinal));
                continue;
            }
            if (!exports.TryGetValue(record.NameHash, out string? symbol))
            {
                throw new InvalidDataException(
                    $"ACE IAT slot 0x{record.Slot:X} references missing export hash 0x{record.NameHash:X16} in '{hostName}'."
                );
            }
            result.Add(new(record.Slot, dll, symbol, 0));
        }
        return result;
    }

    internal static void ValidateName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || !Ascii.IsValid(name) || name.IndexOfAny(['/', '\\', ':', '\0']) >= 0 || name is "." or "..")
        {
            throw new InvalidDataException($"ACE module name '{name}' must be a plain ASCII file name.");
        }
    }

    private static Dictionary<ulong, string> Exports(PeImage image, CancellationToken token)
    {
        (uint address, uint size) = image.Directory(0);
        if (address == 0 && size == 0)
        {
            return [];
        }
        if (address == 0 || size < 40)
        {
            throw new InvalidDataException("ACE import source has no valid export directory.");
        }
        BinaryData directory = image.Read(address, 40);
        uint functions = directory.ReadUInt32(20);
        uint count = directory.ReadUInt32(24);
        BinaryData names = image.Read(directory.ReadUInt32(32), count * 4L);
        BinaryData ordinals = image.Read(directory.ReadUInt32(36), count * 2L);
        BinaryData addresses = image.Read(directory.ReadUInt32(28), functions * 4L);
        Dictionary<ulong, string> result = [];
        for (long i = 0; i < count; i++)
        {
            token.ThrowIfCancellationRequested();
            ushort ordinal = ordinals.ReadUInt16(i * 2);
            if (ordinal >= functions || addresses.ReadUInt32(ordinal * 4L) == 0)
            {
                throw new InvalidDataException($"ACE import source export {i} has an invalid function ordinal.");
            }
            string name = image.Text(names.ReadUInt32(i * 4));
            ulong hash = Hash(name);
            if (result.TryGetValue(hash, out string? existing) && existing != name)
            {
                throw new InvalidDataException($"ACE export hash 0x{hash:X16} is ambiguous between '{existing}' and '{name}'.");
            }
            result[hash] = name;
        }
        return result;
    }

    internal static IReadOnlyList<(string Name, string Host)> ApiSets(BinaryData input, CancellationToken token)
    {
        if (input.Length < 28 || input.ReadUInt32(0) != 6)
        {
            throw new NotSupportedException("ACE API set schema requires namespace version 6.");
        }
        BinaryData data = input.Slice(0, input.ReadUInt32(4));
        uint count = data.ReadUInt32(12);
        BinaryData entries = data.Slice(data.ReadUInt32(16), count * 24L);
        string Text(uint offset, uint size)
        {
            if (size % 2 != 0)
            {
                throw new InvalidDataException("ACE API set string has an odd UTF-16 length.");
            }
            return Encoding.Unicode.GetString(data.Slice(offset, size).ReadBytes());
        }
        List<(string Name, string Host)> result = [];
        List<(string Name, string Host)> compatible = [];
        for (long i = 0; i < count; i++)
        {
            token.ThrowIfCancellationRequested();
            long entry = i * 24;
            uint nameOffset = entries.ReadUInt32(entry + 4);
            uint nameSize = entries.ReadUInt32(entry + 8);
            string name = Text(nameOffset, nameSize);
            ValidateName(name);
            uint values = entries.ReadUInt32(entry + 20);
            BinaryData hosts = data.Slice(entries.ReadUInt32(entry + 16), values * 20L);
            string? host = null;
            for (long j = 0; j < values; j++)
            {
                string alias = Text(hosts.ReadUInt32((j * 20) + 4), hosts.ReadUInt32((j * 20) + 8));
                string target = Text(hosts.ReadUInt32((j * 20) + 12), hosts.ReadUInt32((j * 20) + 16));
                if (alias.Length == 0 && target.Length != 0)
                {
                    ValidateName(target);
                    host = target;
                }
            }
            uint hashed = entries.ReadUInt32(entry + 12);
            if (hashed > nameSize)
            {
                throw new InvalidDataException("ACE API set hashed length exceeds its namespace name.");
            }
            string prefix = Text(nameOffset, hashed);
            result.Add((name + ".dll", host ?? name + ".dll"));
            if (
                name.StartsWith(prefix, StringComparison.Ordinal)
                && name.Length == prefix.Length + 2
                && name[prefix.Length] == '-'
                && char.IsAsciiDigit(name[^1])
            )
            {
                for (char previous = '0'; previous < name[^1]; previous++)
                {
                    string alias = $"{prefix}-{previous}.dll";
                    compatible.Add((alias, host ?? alias));
                }
            }
        }
        result.AddRange(compatible);
        return result;
    }
}
