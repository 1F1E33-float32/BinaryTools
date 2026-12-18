using System.Text;
using System.Text.Json;

namespace BinaryTools.IO;

/// <summary>Reads bounded MessagePack primitives. Views returned by ReadBinary borrow the input source.</summary>
public sealed class MessagePackReader(BinaryData data)
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly BinaryDataReader _reader = new(data, ByteOrder.BigEndian);

    public int ReadArrayLength() => ReadCount(_reader.ReadByte(), false);

    public int ReadMapLength() => ReadCount(_reader.ReadByte(), true);

    public bool TryNull()
    {
        Span<byte> tag = stackalloc byte[1];
        data.ReadExactly(_reader.Position, tag);
        if (tag[0] != 0xc0)
        {
            return false;
        }
        _reader.Skip(1);
        return true;
    }

    public long ReadInteger()
    {
        byte tag = _reader.ReadByte();
        if (tag <= 0x7f)
        {
            return tag;
        }
        if (tag >= 0xe0)
        {
            return unchecked((sbyte)tag);
        }
        return tag switch
        {
            0xcc => _reader.ReadByte(),
            0xcd => _reader.ReadUInt16(),
            0xce => _reader.ReadUInt32(),
            0xcf => ToInt64(_reader.ReadUInt64()),
            0xd0 => _reader.ReadSByte(),
            0xd1 => _reader.ReadInt16(),
            0xd2 => _reader.ReadInt32(),
            0xd3 => _reader.ReadInt64(),
            _ => throw InvalidTag(tag, "integer"),
        };
    }

    public string ReadString()
    {
        byte tag = _reader.ReadByte();
        long length = tag switch
        {
            >= 0xa0 and <= 0xbf => tag & 31,
            0xd9 => _reader.ReadByte(),
            0xda => _reader.ReadUInt16(),
            0xdb => _reader.ReadUInt32(),
            _ => throw InvalidTag(tag, "string"),
        };
        try
        {
            return StrictUtf8.GetString(_reader.ReadData(length).ReadBytes());
        }
        catch (DecoderFallbackException error)
        {
            throw new InvalidDataException("Invalid MessagePack UTF-8 string.", error);
        }
    }

    public BinaryData ReadBinary()
    {
        byte tag = _reader.ReadByte();
        long length = tag switch
        {
            0xc4 => _reader.ReadByte(),
            0xc5 => _reader.ReadUInt16(),
            0xc6 => _reader.ReadUInt32(),
            _ => throw InvalidTag(tag, "binary"),
        };
        return _reader.ReadData(length);
    }

    /// <summary>Returns the encoded next value, borrowing the input source, after validating its bounds.</summary>
    public BinaryData ReadValue(CancellationToken cancellationToken)
    {
        long start = _reader.Position;
        Skip(cancellationToken);
        return data.Slice(start, _reader.Position - start);
    }

    public void Skip(CancellationToken cancellationToken, int depth = 0)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (depth >= 64)
        {
            throw new InvalidDataException("MessagePack nesting exceeds 64 levels.");
        }
        byte tag = _reader.ReadByte();
        if (tag <= 0x7f || tag >= 0xe0 || tag is 0xc0 or 0xc2 or 0xc3)
        {
            return;
        }
        if (tag is >= 0x80 and <= 0x9f or 0xdc or 0xdd or 0xde or 0xdf)
        {
            bool map = tag is >= 0x80 and <= 0x8f or 0xde or 0xdf;
            int count = ReadCount(tag, map);
            for (long i = 0, total = (long)count * (map ? 2 : 1); i < total; i++)
            {
                Skip(cancellationToken, depth + 1);
            }
            return;
        }
        long length = tag switch
        {
            >= 0xa0 and <= 0xbf => tag & 31,
            0xc4 or 0xd9 => _reader.ReadByte(),
            0xc5 or 0xda => _reader.ReadUInt16(),
            0xc6 or 0xdb => _reader.ReadUInt32(),
            0xc7 => 1L + _reader.ReadByte(),
            0xc8 => 1L + _reader.ReadUInt16(),
            0xc9 => 1L + _reader.ReadUInt32(),
            0xcc or 0xd0 => 1,
            0xcd or 0xd1 or 0xd4 => 2,
            0xd5 => 3,
            0xca or 0xce or 0xd2 => 4,
            0xd6 => 5,
            0xcb or 0xcf or 0xd3 => 8,
            0xd7 => 9,
            0xd8 => 17,
            _ => throw InvalidTag(tag, "value"),
        };
        _reader.Skip(length);
    }

    public void RequireEnd() => _reader.RequireEnd();

    /// <summary>Reads one value into a JSON writer, representing binary values as Base64 strings.</summary>
    internal void WriteJsonValue(Utf8JsonWriter writer, CancellationToken cancellationToken, int depth = 0)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (depth >= 64)
        {
            throw new InvalidDataException("MessagePack nesting exceeds 64 levels.");
        }
        Span<byte> peek = stackalloc byte[1];
        data.ReadExactly(_reader.Position, peek);
        byte tag = peek[0];
        if (tag is >= 0x80 and <= 0x8f or 0xde or 0xdf)
        {
            int count = ReadMapLength();
            writer.WriteStartObject();
            HashSet<string> names = new(StringComparer.Ordinal);
            for (int i = 0; i < count; i++)
            {
                string name = ReadString();
                if (!names.Add(name))
                {
                    throw new InvalidDataException($"Duplicate MessagePack map field: {name}.");
                }
                writer.WritePropertyName(name);
                WriteJsonValue(writer, cancellationToken, depth + 1);
            }
            writer.WriteEndObject();
        }
        else if (tag is >= 0x90 and <= 0x9f or 0xdc or 0xdd)
        {
            int count = ReadArrayLength();
            writer.WriteStartArray();
            for (int i = 0; i < count; i++)
            {
                WriteJsonValue(writer, cancellationToken, depth + 1);
            }
            writer.WriteEndArray();
        }
        else if (tag is >= 0xa0 and <= 0xbf or 0xd9 or 0xda or 0xdb)
        {
            writer.WriteStringValue(ReadString());
        }
        else if (tag is 0xc4 or 0xc5 or 0xc6)
        {
            writer.WriteBase64StringValue(ReadBinary().ReadBytes());
        }
        else if (tag is 0xc0 or 0xc2 or 0xc3)
        {
            _reader.Skip(1);
            if (tag == 0xc0)
            {
                writer.WriteNullValue();
            }
            else
            {
                writer.WriteBooleanValue(tag == 0xc3);
            }
        }
        else if (tag is 0xca or 0xcb)
        {
            _reader.Skip(1);
            double value = tag == 0xca ? _reader.ReadSingle() : _reader.ReadDouble();
            if (!double.IsFinite(value))
            {
                throw new InvalidDataException("Non-finite MessagePack number.");
            }
            writer.WriteNumberValue(value);
        }
        else
        {
            writer.WriteNumberValue(ReadInteger());
        }
    }

    private int ReadCount(byte tag, bool map)
    {
        uint count = tag switch
        {
            >= 0x80 and <= 0x8f when map => (uint)(tag & 15),
            >= 0x90 and <= 0x9f when !map => (uint)(tag & 15),
            0xdc when !map => _reader.ReadUInt16(),
            0xdd when !map => _reader.ReadUInt32(),
            0xde when map => _reader.ReadUInt16(),
            0xdf when map => _reader.ReadUInt32(),
            _ => throw InvalidTag(tag, map ? "map" : "array"),
        };
        return _reader.ValidateCount(count, map ? 2 : 1);
    }

    private static long ToInt64(ulong value) =>
        value <= long.MaxValue ? (long)value : throw new InvalidDataException("MessagePack integer exceeds Int64.");

    private static InvalidDataException InvalidTag(byte tag, string expected) => new($"Invalid MessagePack tag 0x{tag:X2}; expected {expected}.");
}
