using System.Text;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Inspects Windows PE headers and prepares the matching external payload when a separate companion is present.</summary>
public static class PeInspector
{
    /// <summary>Checks executable entry points, PE directories and managed metadata in a recovered image.</summary>
    public static BinaryIntegrityReport CheckIntegrity(BinaryData data, CancellationToken cancellationToken = default) =>
        PeIntegrityReader.Check(data, cancellationToken);

    /// <summary>Reads the protection header's payload bounds and verifies its file and virtual ranges.</summary>
    public static PeProtectedPayload InspectProtectedPayload(BinaryData data, CancellationToken cancellationToken = default) =>
        WindowsWorkingImage.ReadPayload(data, cancellationToken).Payload;

    /// <summary>Decodes the PE32+ executable loader and returns the validated stage addresses and section layout.</summary>
    public static PeExecutableLoader InspectExecutableLoader(
        BinaryData data,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        if (!Inspect(data, cancellationToken).IsPe32Plus)
        {
            throw new NotSupportedException("PE executable loader stage inspection requires PE32+.");
        }
        WindowsWorkingImage image = WindowsWorkingImage.Load(data, cancellationToken);
        return WindowsExecutableStages.Decode(image, progress, cancellationToken).Layout;
    }

    private const int ProtectionOffset = 0x1000;
    private const int ProtectionLength = 32;
    private const uint ProtectionMagic = 0x4E4E4F4B;

    /// <summary>Reads PE32 or PE32+ headers and classifies the protection marker independently from the CLR data directory.</summary>
    public static PeInspection Inspect(BinaryData data, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (data.Length < 0x40 || data.ReadUInt16(0) != 0x5A4D)
        {
            throw new InvalidDataException("PE DOS signature or header is missing.");
        }
        uint offset = data.ReadUInt32(0x3C);
        if (offset < 0x40 || offset + 24L > data.Length || data.ReadUInt32(offset) != 0x00004550)
        {
            throw new InvalidDataException($"PE signature or COFF header is invalid at 0x{offset:X}.");
        }

        ushort machine = data.ReadUInt16(offset + 4L);
        ushort count = data.ReadUInt16(offset + 6L);
        ushort optionalSize = data.ReadUInt16(offset + 20L);
        bool dll = (data.ReadUInt16(offset + 22L) & 0x2000) != 0;
        long optionalOffset = offset + 24L;
        long sectionOffset = optionalOffset + optionalSize;
        if (optionalSize < 2 || sectionOffset + count * 40L > data.Length)
        {
            throw new InvalidDataException($"PE optional header or section table is truncated at 0x{optionalOffset:X}.");
        }
        ushort magic = data.ReadUInt16(optionalOffset);
        if (magic is not (0x10B or 0x20B))
        {
            throw new NotSupportedException($"PE optional header has unsupported magic 0x{magic:X}.");
        }
        bool plus = magic == 0x20B;
        int directoryStart = plus ? 112 : 96;
        if (optionalSize < directoryStart)
        {
            throw new InvalidDataException($"PE optional header at 0x{optionalOffset:X} is smaller than {directoryStart} bytes.");
        }
        uint directoryCount = data.ReadUInt32(optionalOffset + directoryStart - 4);
        if (directoryCount > (optionalSize - directoryStart) / 8)
        {
            throw new InvalidDataException($"PE directory count {directoryCount} exceeds the optional header at 0x{optionalOffset:X}.");
        }
        bool managed = directoryCount > 14 && data.ReadUInt32(optionalOffset + directoryStart + 14 * 8) != 0;
        uint entry = data.ReadUInt32(optionalOffset + 16);
        ulong imageBase = plus ? data.ReadUInt64(optionalOffset + 24) : data.ReadUInt32(optionalOffset + 28);
        PeSection[] sections = new PeSection[count];
        Span<byte> record = stackalloc byte[40];
        for (int index = 0; index < sections.Length; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            data.ReadExactly(sectionOffset + index * record.Length, record);
            ReadOnlySpan<byte> name = record[..8];
            int zero = name.IndexOf((byte)0);
            sections[index] = new(
                Encoding.ASCII.GetString(zero < 0 ? name : name[..zero]),
                Endian.ReadUInt32(record[12..]),
                Endian.ReadUInt32(record[8..]),
                Endian.ReadUInt32(record[20..]),
                Endian.ReadUInt32(record[16..]),
                Endian.ReadUInt32(record[36..])
            );
        }

        return new(plus, machine, dll, managed, HasProtectionHeader(data), entry, imageBase, Array.AsReadOnly(sections));
    }

    /// <summary>Writes the loader prefix and external payload after checking their complete protection headers against each other.</summary>
    public static void JoinCompanion(BinaryData stub, BinaryData companion, Stream output, CancellationToken cancellationToken = default)
    {
        if (!Inspect(stub, cancellationToken).HasProtectionHeader || companion.Length < ProtectionLength)
        {
            throw new InvalidDataException("The PE loader or its external payload has no complete protection header.");
        }
        if (!PeCompanion.Matches(stub, companion))
        {
            throw new InvalidDataException("The PE external payload does not match the loader's protection header.");
        }

        using Stream prefix = stub.Slice(0, ProtectionOffset).OpenRead();
        BinaryCopy.Copy(prefix, output, ProtectionOffset, cancellationToken);
        using Stream payload = companion.OpenRead();
        BinaryCopy.Copy(payload, output, companion.Length, cancellationToken);
    }

    /// <summary>Checks whether the loader's entry record declares a separate companion suffix.</summary>
    public static bool RequiresCompanion(BinaryData stub, CancellationToken cancellationToken = default) =>
        PeCompanion.IsDeclared(stub, Inspect(stub, cancellationToken), cancellationToken);

    private static bool HasProtectionHeader(BinaryData data) =>
        data.Length >= ProtectionOffset + ProtectionLength
        && (data.ReadUInt32(ProtectionOffset) ^ data.ReadUInt32(ProtectionOffset + 4)) == ProtectionMagic;
}
