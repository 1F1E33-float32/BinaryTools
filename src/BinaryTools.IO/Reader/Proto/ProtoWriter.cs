using System.Text;

namespace BinaryTools.IO.Proto;

/// <summary>
/// Minimal protobuf writer that emits fields in call order with canonical encoding, so a message
/// written in schema order is byte-comparable with one written by a client serializer.
/// </summary>
public sealed class ProtoWriter
{
    private readonly MemoryStream _stream;

    public ProtoWriter()
        : this(new MemoryStream()) { }

    public ProtoWriter(MemoryStream stream)
    {
        _stream = stream;
    }

    public byte[] ToArray()
    {
        return _stream.ToArray();
    }

    public void WriteTag(int fieldNumber, ProtoWireType wireType)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(fieldNumber, 1);

        WriteVarint(((ulong)fieldNumber << 3) | (ulong)wireType);
    }

    public void WriteVarint(ulong value)
    {
        while (value >= 0x80)
        {
            _stream.WriteByte((byte)(value | 0x80));
            value >>= 7;
        }

        _stream.WriteByte((byte)value);
    }

    /// <summary>Writes a varint field, skipping protobuf's implicit default value.</summary>
    public void WriteInt32(int fieldNumber, int value, bool writeDefault = false)
    {
        if (value == 0 && !writeDefault)
        {
            return;
        }

        WriteTag(fieldNumber, ProtoWireType.Varint);
        WriteVarint(unchecked((ulong)(long)value));
    }

    public void WriteInt64(int fieldNumber, long value, bool writeDefault = false)
    {
        if (value == 0 && !writeDefault)
        {
            return;
        }

        WriteTag(fieldNumber, ProtoWireType.Varint);
        WriteVarint(unchecked((ulong)value));
    }

    public void WriteString(int fieldNumber, string? value, bool writeDefault = false)
    {
        if (string.IsNullOrEmpty(value) && !writeDefault)
        {
            return;
        }

        byte[] bytes = Encoding.UTF8.GetBytes(value ?? "");
        WriteTag(fieldNumber, ProtoWireType.LengthDelimited);
        WriteVarint((ulong)bytes.Length);
        _stream.Write(bytes, 0, bytes.Length);
    }

    public void WriteBytes(int fieldNumber, ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
        {
            return;
        }

        WriteTag(fieldNumber, ProtoWireType.LengthDelimited);
        WriteVarint((ulong)value.Length);
        _stream.Write(value);
    }

    /// <summary>Writes a nested message, buffering it to learn its length first.</summary>
    public void WriteMessage(int fieldNumber, Action<ProtoWriter> writeBody)
    {
        ProtoWriter nested = new();
        writeBody(nested);
        WriteBytes(fieldNumber, nested._stream.GetBuffer().AsSpan(0, (int)nested._stream.Length));
    }
}
