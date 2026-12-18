using BinaryTools.IO;
using Xunit;

namespace BinaryTools.IO.Tests;

public sealed class BinaryDataTests
{
    [Fact]
    public void SlicesCannotReadTheirParentsBytesAndFailedReadsDoNotAdvance()
    {
        using BinarySourceReader source = new(new MemoryStream(new byte[16]));
        BinaryData data = source.Data.Slice(4, 4);
        Assert.Throws<InvalidDataException>(() => data.Slice(-1, 1));
        Assert.Throws<InvalidDataException>(() => data.Slice(0, 5));
        Assert.Throws<InvalidDataException>(() => data.ReadUInt32(1));
        BinaryDataReader reader = new(data);
        Assert.Throws<InvalidDataException>(() => reader.ReadData(5));
        Assert.Equal(0, reader.Position);
        Assert.Equal(2, reader.ReadData(2).Length);
        Assert.Equal(2, reader.Position);
        Assert.Throws<InvalidDataException>(() => reader.ReadUInt32());
        Assert.Equal(2, reader.Position);
        reader.ReadData(2);
        reader.RequireEnd();
    }
}
