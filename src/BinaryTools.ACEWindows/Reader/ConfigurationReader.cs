using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal sealed class ConfigurationReader
{
    // Native typed-property IDs: image parameters, TVM target and sealed property archive.
    private const ulong Root = 0x48a151668018010c;
    private const ulong Image = 0xdd0dc94a202541e0;
    private const ulong Tail = 0x76cb8d3b8516e54f;
    private const ulong Module = 0x29b5533182ef7d79;
    private const ulong TailRva = 0x526dbbe53bdbaca0;
    private const ulong TailSize = 0x30e933cf27fd9ebe;
    private const ulong SealedData = 0x5e777148b746d0ff;
    private const ulong SealedKey = 0x5e777148becee7e1;
    private const ulong Seed = 0xe765f77f5e6df18d;
    private const ulong Entry = 0x5c4327630fa3f742;
    private const ulong AlternateEntry = 0x61e0fb3d42b4473d;
    private readonly Dictionary<ulong, ulong> _integers = [];
    private string? _module;
    private byte[]? _sealed;
    private byte[]? _key;
    private readonly CancellationToken _token;
    private readonly bool _hasTail;

    private ConfigurationReader(bool hasTail, CancellationToken token)
    {
        _hasTail = hasTail;
        _token = token;
    }

    internal static (ulong? Seed, uint Entry, TailTarget? Tail) Read(BinaryData data, bool hasTail, CancellationToken token)
    {
        BinaryDataReader header = new(data);
        if (header.ReadUInt32() != 0x2be438e4 || header.ReadUInt32() != 0x10000001)
        {
            throw new NotSupportedException("ACE configuration uses an unsupported property header or version.");
        }
        header.Skip(0x108);
        BinaryData properties = header.ReadData(header.ReadUInt32());
        header.RequireEnd();
        return ReadProperties(properties, hasTail, token);
    }

    internal static (ulong? Seed, uint Entry, TailTarget? Tail) ReadScs2(
        BinaryData data,
        bool hasTail,
        Scs2KeyWrapper wrapper,
        CancellationToken token
    ) => ReadProperties(data, hasTail, token, wrapper);

    private static (ulong? Seed, uint Entry, TailTarget? Tail) ReadProperties(
        BinaryData data,
        bool hasTail,
        CancellationToken token,
        Scs2KeyWrapper? wrapper = null
    )
    {
        BinaryDataReader reader = new(data);
        ConfigurationReader result = new(hasTail, token);
        result.Value(reader);
        reader.RequireEnd();
        if (result._sealed is not null)
        {
            if (result._key?.Length != 32)
            {
                throw new InvalidDataException("ACE sealed configuration key record must contain 32 bytes.");
            }
            byte[] archiveKey = wrapper is not null ? wrapper.Unwrap(result._key) : ConfigurationCipher.DefaultKey.ToArray();
            result.ReadSealed(ConfigurationCipher.OpenSealed(BinaryData.FromBytes(result._sealed), archiveKey, token), archiveKey);
        }
        bool first = result._integers.TryGetValue(Entry, out ulong entry);
        bool second = result._integers.TryGetValue(AlternateEntry, out ulong alternate);
        if (first == second || (first ? entry : alternate) == ulong.MaxValue)
        {
            throw new InvalidDataException("ACE configuration must contain exactly one valid original entry point.");
        }
        TailTarget? tail = hasTail
            ? new(
                result._module ?? throw new InvalidDataException("ACE TVM module property is absent."),
                (uint)result.Require(TailRva),
                (uint)result.Require(TailSize)
            )
            : null;
        return (result._integers.TryGetValue(Seed, out ulong seed) ? seed : null, (uint)(first ? entry : alternate), tail);
    }

    private ulong Require(ulong field) =>
        _integers.TryGetValue(field, out ulong value) ? value : throw new InvalidDataException($"ACE configuration property 0x{field:X} is absent.");

    private static bool ImageField(ulong field) => field is Seed or Entry or AlternateEntry or TailRva or TailSize;

    private abstract record ParseFrame;

    private sealed record ValueFrame(int Scope, ulong? Field, bool RequireObject = false) : ParseFrame;

    private sealed record DictionaryFrame(int Scope, int Remaining, HashSet<ulong> Seen) : ParseFrame;

    private sealed record ArrayFrame(int Remaining, bool Objects) : ParseFrame;

    private void Value(BinaryDataReader reader)
    {
        Stack<ParseFrame> frames = new();
        frames.Push(new ValueFrame(0, null));
        while (frames.TryPop(out ParseFrame? frame))
        {
            _token.ThrowIfCancellationRequested();
            if (frame is DictionaryFrame dictionary)
            {
                if (dictionary.Remaining == 0)
                {
                    continue;
                }
                ulong key = reader.ReadUInt64();
                if (!dictionary.Seen.Add(key))
                {
                    throw new InvalidDataException($"ACE configuration duplicates property 0x{key:X}.");
                }
                int scope = dictionary.Scope;
                int next = (scope, key) switch
                {
                    (0, Root) => 1,
                    (1, Image) => 2,
                    (1, Tail) => 3,
                    _ => 4,
                };
                ulong? field =
                    (scope == 2 && ImageField(key)) || (_hasTail && scope == 3 && key == Module) || (scope == 1 && key is SealedData or SealedKey)
                        ? key
                        : null;
                frames.Push(dictionary with { Remaining = dictionary.Remaining - 1 });
                frames.Push(new ValueFrame(next, field));
                continue;
            }
            if (frame is ArrayFrame array)
            {
                if (array.Remaining != 0)
                {
                    frames.Push(array with { Remaining = array.Remaining - 1 });
                    frames.Push(new ValueFrame(4, null, array.Objects));
                }
                continue;
            }
            ValueFrame value = (ValueFrame)frame;
            uint kind = reader.ReadUInt32();
            if (value.RequireObject && kind != 9)
            {
                throw new InvalidDataException("ACE object array contains a non-object value.");
            }
            if (
                value.Field is ulong selected
                && kind
                    != (
                        selected == Module ? 1
                        : selected is SealedData or SealedKey ? 12
                        : 6
                    )
            )
            {
                throw new InvalidDataException($"ACE configuration property 0x{selected:X} has unexpected type {kind}.");
            }
            switch (kind)
            {
                case 1:
                    byte[] text = String(reader);
                    if (value.Field == Module)
                    {
                        _module = Utf8(text);
                    }
                    break;
                case 6:
                case 7:
                    ulong first = reader.ReadUInt64();
                    ulong second = reader.ReadUInt64();
                    if (value.Field is ulong integer)
                    {
                        _integers[integer] = DecodeInteger(first, second);
                    }
                    break;
                case 8:
                    reader.Skip(2);
                    break;
                case 9:
                    frames.Push(new DictionaryFrame(value.Scope, Count(reader, 12), []));
                    break;
                case 10:
                case 11:
                    if (kind == 11)
                    {
                        reader.Skip(1);
                    }
                    frames.Push(new ArrayFrame(Count(reader, 4), kind == 11));
                    break;
                case 12:
                    _ = String(reader);
                    byte[] bytes = String(reader);
                    if (value.Field == SealedData)
                    {
                        _sealed = bytes;
                    }
                    else if (value.Field == SealedKey)
                    {
                        _key = bytes;
                    }
                    break;
                default:
                    throw new NotSupportedException($"ACE configuration value type {kind} is unsupported.");
            }
        }
    }

    private static int Count(BinaryDataReader reader, int minimum)
    {
        ulong count = reader.ReadUInt64();
        return count <= (ulong)(reader.Remaining / minimum) && count <= int.MaxValue
            ? (int)count
            : throw new InvalidDataException("ACE configuration count exceeds its enclosing record.");
    }

    private static byte[] String(BinaryDataReader reader)
    {
        ulong size = reader.ReadUInt64();
        byte key = (byte)reader.ReadUInt64();
        if (size > (ulong)reader.Remaining)
        {
            throw new InvalidDataException("ACE configuration string exceeds its enclosing record.");
        }
        byte[] data = reader.ReadData((long)size).ReadBytes();
        for (int i = 0; i < data.Length; i++)
        {
            data[i] = (byte)(((data[i] >> 3) | (data[i] << 5)) ^ key ^ 0x95);
        }
        return data;
    }

    private static string Utf8(byte[] bytes)
    {
        try
        {
            return new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (DecoderFallbackException ex)
        {
            throw new InvalidDataException("ACE TVM module name is not valid UTF-8.", ex);
        }
    }

    internal static ulong DecodeInteger(ulong first, ulong second)
    {
        Span<byte> bytes = stackalloc byte[8];
        Endian.WriteUInt64(bytes, first ^ second ^ 0x75148367abcdef12);
        bytes[0] = unchecked((byte)(bytes[0] - (bytes[7] * 2)));
        for (int i = 7; i >= 1; i--)
        {
            bytes[i] = unchecked((byte)(bytes[i] - (bytes[i - 1] * 2)));
        }
        return Endian.ReadUInt64(bytes);
    }

    private void ReadSealed(BinaryData data, ReadOnlySpan<byte> key)
    {
        BinaryDataReader reader = new(data);
        if (reader.ReadUInt32() != 0x46434c53 || reader.ReadUInt32() != 1)
        {
            throw new NotSupportedException("ACE sealed property archive has an unsupported signature or version.");
        }
        int count = Count(reader, 33);
        Dictionary<(ulong Namespace, ulong Field), (uint Kind, byte[] Data)> selected = [];
        for (int i = 0; i < count; i++)
        {
            _token.ThrowIfCancellationRequested();
            int depth = reader.ReadByte();
            if (depth is < 1 or > 6)
            {
                throw new InvalidDataException("ACE sealed property path depth is outside 1..6.");
            }
            ulong[] path = new ulong[depth];
            for (int j = 0; j < depth; j++)
            {
                path[j] = reader.ReadUInt64();
            }
            uint kind = reader.ReadUInt32();
            uint size = reader.ReadUInt32();
            byte[] nonce = reader.ReadData(12).ReadBytes();
            if (reader.ReadUInt32() != size || !(kind is 1 or 12 || (kind is 6 or 7 && size == 8) || (kind == 8 && size == 1)))
            {
                throw new InvalidDataException("ACE sealed property type or ciphertext length is invalid.");
            }
            byte[] bytes = reader.ReadData(size).ReadBytes();
            ConfigurationCipher.ChaCha(bytes, key, nonce, _token);
            if (depth == 2)
            {
                // The native flat archive overwrites earlier entries at the same path.
                selected[(path[0], path[1])] = (kind, bytes);
            }
        }
        reader.RequireEnd();
        foreach (((ulong scope, ulong field), (uint kind, byte[] bytes)) in selected)
        {
            if (scope == Image && ImageField(field))
            {
                if (kind != 6)
                {
                    throw new InvalidDataException("ACE sealed image property must be an integer.");
                }
                _integers[field] = Endian.ReadUInt64(bytes);
            }
            else if (_hasTail && scope == Tail && field == Module)
            {
                if (kind != 1)
                {
                    throw new InvalidDataException("ACE sealed TVM module property must be a string.");
                }
                _module = Utf8(bytes);
            }
        }
    }
}
