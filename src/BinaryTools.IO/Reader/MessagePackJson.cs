using System.Text;
using System.Text.Json;

namespace BinaryTools.IO;

/// <summary>Converts JSON-compatible MessagePack and extracts encoded map fields using bounded readers.</summary>
public static class MessagePackJson
{
    /// <summary>Reads one complete JSON-compatible value.</summary>
    public static JsonDocument Read(byte[] bytes, CancellationToken cancellationToken)
    {
        MessagePackReader reader = new(BinaryData.FromBytes(bytes));
        using MemoryStream json = new();
        using (Utf8JsonWriter writer = new(json))
        {
            reader.WriteJsonValue(writer, cancellationToken);
        }
        reader.RequireEnd();
        return JsonDocument.Parse(json.ToArray());
    }

    /// <summary>Separates an encoded payload from a response map and decodes the remaining header fields.</summary>
    public static (JsonDocument Header, byte[] Payload) ReadEnvelope(byte[] bytes, string payloadField, CancellationToken cancellationToken)
    {
        MessagePackReader reader = new(BinaryData.FromBytes(bytes));
        int count = reader.ReadMapLength();
        byte[]? payload = null;
        HashSet<string> names = new(StringComparer.Ordinal);
        using MemoryStream json = new();
        using (Utf8JsonWriter writer = new(json))
        {
            writer.WriteStartObject();
            for (int i = 0; i < count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string name = reader.ReadString();
                if (!names.Add(name))
                {
                    throw new InvalidDataException($"Duplicate MessagePack response field: {name}.");
                }
                if (name == payloadField)
                {
                    payload = reader.ReadValue(cancellationToken).ReadBytes();
                }
                else
                {
                    writer.WritePropertyName(name);
                    reader.WriteJsonValue(writer, cancellationToken);
                }
            }
            writer.WriteEndObject();
        }
        reader.RequireEnd();
        if (payload is null)
        {
            throw new InvalidDataException($"Missing MessagePack response field: {payloadField}.");
        }
        return (JsonDocument.Parse(json.ToArray()), payload);
    }

    /// <summary>Extracts an encoded field, validating map fields and complete consumption.</summary>
    public static byte[] ReadMapField(byte[] bytes, string field, CancellationToken cancellationToken)
    {
        MessagePackReader reader = new(BinaryData.FromBytes(bytes));
        int count = reader.ReadMapLength();
        byte[]? list = null;
        HashSet<string> names = new(StringComparer.Ordinal);
        for (int i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string name = reader.ReadString();
            if (!names.Add(name))
            {
                throw new InvalidDataException($"Duplicate MessagePack map field: {name}.");
            }
            if (name == field)
            {
                list = reader.ReadValue(cancellationToken).ReadBytes();
            }
            else
            {
                reader.Skip(cancellationToken);
            }
        }
        reader.RequireEnd();
        return list ?? throw new InvalidDataException($"Missing MessagePack map field: {field}.");
    }

    /// <summary>Encodes JSON maps, arrays and integer-valued primitives as MessagePack.</summary>
    public static byte[] Write(JsonElement value)
    {
        using MemoryStream stream = new();
        using BinaryDataWriter writer = new(stream, ByteOrder.BigEndian, leaveOpen: true);
        WriteValue(value);
        return stream.ToArray();

        void WriteValue(JsonElement element)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.Object:
                    writer.WriteByte(0xde);
                    writer.WriteUInt16(checked((ushort)element.EnumerateObject().Count()));
                    foreach (JsonProperty property in element.EnumerateObject())
                    {
                        WriteString(property.Name);
                        WriteValue(property.Value);
                    }
                    break;
                case JsonValueKind.Array:
                    writer.WriteByte(0xdd);
                    writer.WriteUInt32(checked((uint)element.GetArrayLength()));
                    foreach (JsonElement item in element.EnumerateArray())
                    {
                        WriteValue(item);
                    }
                    break;
                case JsonValueKind.String:
                    WriteString(element.GetString() ?? "");
                    break;
                case JsonValueKind.Number:
                    writer.WriteByte(0xd3);
                    writer.WriteInt64(element.GetInt64());
                    break;
                case JsonValueKind.True:
                    writer.WriteByte(0xc3);
                    break;
                case JsonValueKind.False:
                    writer.WriteByte(0xc2);
                    break;
                case JsonValueKind.Null:
                    writer.WriteByte(0xc0);
                    break;
                default:
                    throw new InvalidDataException("Unsupported MessagePack JSON field; expected an integer, string, map, array, boolean or null.");
            }
        }

        void WriteString(string text)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(text);
            writer.WriteByte(0xdb);
            writer.WriteUInt32(checked((uint)bytes.Length));
            writer.Write(bytes);
        }
    }
}
