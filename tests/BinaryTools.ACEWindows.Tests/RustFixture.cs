using BinaryTools.ACEWindows;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows.Tests;

internal static class RustFixture
{
    internal static byte[] Read(string name) =>
        Convert.FromHexString(
            string.Concat(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", name + ".hex")).Where(c => !char.IsWhiteSpace(c)))
        );

    internal static PeImage Protector => new(BinaryData.FromBytes(Pe(Read("scs2-key-program"), 4096)), default);

    internal static byte[] Pe(byte[] raw, uint virtualSize)
    {
        int rawSize = (Math.Max(raw.Length, 1) + 0x1ff) & ~0x1ff;
        byte[] bytes = new byte[0x400 + rawSize];
        PeFixture.Create().AsSpan(0, 0x400).CopyTo(bytes);
        PeFixture.U16(bytes, 0x86, 1);
        bytes.AsSpan(0x188, 120).Clear();
        PeFixture.Section(bytes, 0, ".text", virtualSize, 0x1000, (uint)rawSize, 0x400, 0x60000020);
        PeFixture.U32(bytes, 0xd0, 0x1000 + ((virtualSize + 0xfff) & ~0xfffU));
        PeFixture.U32(bytes, 0xa8, 0x1000);
        raw.CopyTo(bytes, 0x400);
        return bytes;
    }
}
