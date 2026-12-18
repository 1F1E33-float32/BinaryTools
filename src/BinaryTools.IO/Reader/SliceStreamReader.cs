namespace BinaryTools.IO;

internal sealed class SliceStreamReader(BinaryData data) : ReadOnlySeekableStreamReader(data.Length)
{
    protected override void ReadAt(long position, Span<byte> buffer) => data.ReadExactly(position, buffer);
}
