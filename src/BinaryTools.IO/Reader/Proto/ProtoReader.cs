using System.Buffers.Binary;
using System.Text;

namespace BinaryTools.IO.Proto;

/// <summary>
/// Minimal forward-only protobuf reader. The schemas read by the toolset are flat and well known, so a
/// hand-rolled reader keeps it free of a protobuf runtime dependency.
/// </summary>
public ref struct ProtoReader
{
    private readonly ReadOnlySpan<byte> _buffer;

    private int _position;

    public ProtoReader(ReadOnlySpan<byte> buffer)
    {
        _buffer = buffer;
    }

    public readonly int Position => _position;

    public readonly bool HasMore => _position < _buffer.Length;

    /// <summary>Reads the next tag. Returns false at the end of the buffer.</summary>
    public bool TryReadTag(out int fieldNumber, out ProtoWireType wireType)
    {
        if (!HasMore)
        {
            fieldNumber = 0;
            wireType = ProtoWireType.Varint;
            return false;
        }

        int tagOffset = _position;
        ulong tag = ReadVarint();
        if ((tag >> 3) > 0x1FFFFFFF)
        {
            throw new InvalidDataException("Protobuf field number exceeds its 29-bit limit.");
        }
        fieldNumber = (int)(tag >> 3);
        wireType = (ProtoWireType)(tag & 0x7);
        if (fieldNumber == 0)
        {
            throw new InvalidDataException($"Invalid protobuf field number 0 at offset {tagOffset}.");
        }

        if (wireType is not (ProtoWireType.Varint or ProtoWireType.Fixed64 or ProtoWireType.LengthDelimited or ProtoWireType.Fixed32))
        {
            throw new InvalidDataException($"Unsupported protobuf wire type {(int)wireType} on field {fieldNumber} at offset {tagOffset}.");
        }

        return true;
    }

    public ulong ReadVarint()
    {
        ulong result = 0;
        int shift = 0;
        while (true)
        {
            if (_position >= _buffer.Length)
            {
                throw new InvalidDataException("Truncated protobuf varint.");
            }

            byte value = _buffer[_position++];
            if (shift == 63 && value > 1)
            {
                throw new InvalidDataException("Protobuf varint exceeds 64 bits.");
            }
            result |= (ulong)(value & 0x7F) << shift;
            if ((value & 0x80) == 0)
            {
                return result;
            }

            shift += 7;
            if (shift >= 64)
            {
                throw new InvalidDataException("Protobuf varint exceeds 64 bits.");
            }
        }
    }

    /// <summary>Reads a <c>int32</c> field, which protobuf sign-extends into a 64 bit varint.</summary>
    public int ReadInt32()
    {
        return unchecked((int)ReadVarint());
    }

    public long ReadInt64()
    {
        return unchecked((long)ReadVarint());
    }

    public float ReadSingle()
    {
        return BitConverter.UInt32BitsToSingle(ReadFixed32());
    }

    private uint ReadFixed32()
    {
        if (_position + 4 > _buffer.Length)
        {
            throw new InvalidDataException("Truncated protobuf fixed32.");
        }

        uint value = BinaryPrimitives.ReadUInt32LittleEndian(_buffer[_position..]);
        _position += 4;
        return value;
    }

    public ulong ReadFixed64()
    {
        if (_position + 8 > _buffer.Length)
        {
            throw new InvalidDataException("Truncated protobuf fixed64.");
        }

        ulong value = BinaryPrimitives.ReadUInt64LittleEndian(_buffer[_position..]);
        _position += 8;
        return value;
    }

    /// <summary>Reads a length-delimited field and returns its payload as a sub-span.</summary>
    public ReadOnlySpan<byte> ReadLengthDelimited()
    {
        ulong rawLength = ReadVarint();
        if (rawLength > (ulong)(_buffer.Length - _position))
        {
            throw new InvalidDataException($"Protobuf length-delimited field of {rawLength} bytes overruns the buffer.");
        }
        int length = (int)rawLength;

        ReadOnlySpan<byte> payload = _buffer.Slice(_position, length);
        _position += length;
        return payload;
    }

    public string ReadString()
    {
        return Encoding.UTF8.GetString(ReadLengthDelimited());
    }

    /// <summary>Skips a field of any supported wire type, so unknown fields survive parsing.</summary>
    public void SkipField(ProtoWireType wireType)
    {
        switch (wireType)
        {
            case ProtoWireType.Varint:
                ReadVarint();
                break;
            case ProtoWireType.Fixed64:
                ReadFixed64();
                break;
            case ProtoWireType.LengthDelimited:
                ReadLengthDelimited();
                break;
            case ProtoWireType.Fixed32:
                ReadFixed32();
                break;
            default:
                throw new InvalidDataException($"Unsupported protobuf wire type {(int)wireType}.");
        }
    }
}
