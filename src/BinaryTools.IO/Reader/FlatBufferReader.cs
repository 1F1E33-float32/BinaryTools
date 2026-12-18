using System.Text;

namespace BinaryTools.IO;

/// <summary>Bounds-checked reader for little-endian FlatBuffers buffers.</summary>
/// <remarks>Field offsets must lie inside their table's inline object and strings must carry the trailing NUL the format requires.</remarks>
public sealed class FlatBufferReader(byte[] bytes)
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public BinaryData Data { get; } = BinaryData.FromBytes(bytes);
    public long Root => Data.ReadUInt32(0);

    /// <summary>The root table, validated eagerly.</summary>
    public FlatBufferTable RootTable => Table(Root);

    public long Indirect(long slot) => checked(slot + Data.ReadUInt32(slot));

    /// <summary>Validates the vtable and inline object of <paramref name="table"/>.</summary>
    public FlatBufferTable Table(long table)
    {
        _ = Layout(table);
        return new(this, table);
    }

    /// <summary>Absolute position of a present field, or null when the vtable omits it.</summary>
    public long? Field(long table, int index) => Field(table, index, 1);

    internal long? Field(long table, int index, int size)
    {
        (long vtable, int length, int objectSize) = Layout(table);
        int slot = 4 + (index * 2);
        if (slot + 2 > length)
        {
            return null;
        }
        int relative = Data.ReadUInt16(vtable + slot);
        if (relative == 0)
        {
            return null;
        }
        if (relative < 4 || relative > objectSize - size)
        {
            throw new InvalidDataException($"Invalid FlatBuffers field {index}.");
        }
        return checked(table + relative);
    }

    /// <summary>Reads an <c>int</c> field; an absent field has the schema default 0.</summary>
    public int Int32(long table, int index) => Field(table, index, 4) is long position ? Data.ReadInt32(position) : 0;

    /// <summary>Reads a <c>uint</c> field; an absent field has the schema default 0.</summary>
    public uint UInt32(long table, int index) => Field(table, index, 4) is long position ? Data.ReadUInt32(position) : 0;

    /// <summary>Reads a <c>long</c> field; an absent field has the schema default 0.</summary>
    public long Int64(long table, int index) => Field(table, index, 8) is long position ? Data.ReadInt64(position) : 0;

    public (long Start, int Count) Vector(long? slot)
    {
        if (slot is null)
        {
            return (0, 0);
        }
        long vector = Indirect(slot.Value);
        uint length = Data.ReadUInt32(vector);
        if (length > int.MaxValue)
        {
            throw new InvalidDataException($"Invalid FlatBuffers vector count: {length}.");
        }
        int count = (int)length;
        _ = Data.Slice(vector + 4, checked((long)count * 4)); // Rejects a count larger than the buffer before callers allocate for it.
        return (vector + 4, count);
    }

    /// <summary>Tables referenced by the vector at <paramref name="slot"/>, in order; empty when the vector is absent.</summary>
    public IEnumerable<long> Tables(long? slot)
    {
        (long start, int count) = Vector(slot);
        for (int i = 0; i < count; i++)
        {
            yield return Indirect(start + (4L * i));
        }
    }

    /// <summary>Reads a string field; an absent field reads as empty.</summary>
    public string String(long? slot) => slot is null ? "" : ReadString(slot.Value);

    internal string ReadString(long slot)
    {
        long value = Indirect(slot);
        int size = checked((int)Data.ReadUInt32(value));
        BinaryData text = Data.Slice(value + 4, checked(size + 1L));
        byte[] content = text.ReadBytes();
        if (content[size] != 0)
        {
            throw new InvalidDataException("Unterminated FlatBuffers string.");
        }
        return StrictUtf8.GetString(content, 0, size);
    }

    private (long VTable, int Length, int ObjectSize) Layout(long table)
    {
        long vtable = checked(table - Data.ReadInt32(table)); // Shared vtables can sit after the table.
        int length = Data.ReadUInt16(vtable);
        int objectSize = Data.ReadUInt16(vtable + 2);
        if (length < 4 || (length & 1) != 0 || objectSize < 4)
        {
            throw new InvalidDataException("Invalid FlatBuffers vtable.");
        }
        if (vtable < 0 || table < 0 || vtable > Data.Length - length || table > Data.Length - objectSize)
        {
            throw new InvalidDataException("FlatBuffers table lies outside the buffer.");
        }
        return (vtable, length, objectSize);
    }
}

/// <summary>One table of a FlatBuffers buffer; absent scalar fields read as the schema default and absent strings as null.</summary>
public readonly record struct FlatBufferTable(FlatBufferReader Reader, long Offset)
{
    public int Int32(int index) => Reader.Int32(Offset, index);

    public uint UInt32(int index) => Reader.UInt32(Offset, index);

    public long Int64(int index) => Reader.Int64(Offset, index);

    public bool Bool(int index)
    {
        if (Reader.Field(Offset, index, 1) is not long position)
        {
            return false;
        }
        Span<byte> value = stackalloc byte[1];
        Reader.Data.ReadExactly(position, value);
        return value[0] != 0;
    }

    public string? String(int index) => Reader.Field(Offset, index, 4) is long position ? Reader.ReadString(position) : null;
}
