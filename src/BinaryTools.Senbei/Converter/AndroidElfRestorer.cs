using System.Runtime.InteropServices;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Restores protected AArch64 Android shared libraries from their embedded loader records.</summary>
public static partial class AndroidElfRestorer
{
    private const string LayoutStage = "Validate Senbei ELF load layout";
    private const string RestoreStage = "Restore Senbei ELF load segments";
    private const string CleanStage = "Rebuild Senbei ELF section directory";

    /// <summary>Restores the load image and dynamic linker tables into a separate read-write, seekable stream.</summary>
    public static BinaryIntegrityReport Restore(
        BinaryData image,
        Stream output,
        long maxDecodedBytes = 8L << 30,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    ) => RestoreWithModule(image, output, maxDecodedBytes, progress, cancellationToken).Integrity;

    internal static (ReadOnlyMemory<byte> Module, BinaryIntegrityReport Integrity) RestoreWithModule(
        BinaryData image,
        Stream output,
        long maxDecodedBytes,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        using ProgressScope outer = ProgressTracker.Begin("Restore Senbei Android ELF", progress);
        Recovery recovery = Prepare(image, output, maxDecodedBytes, progress, cancellationToken);
        WritePrimary(image, output, recovery, maxDecodedBytes, progress, cancellationToken);
        long dataEnd = RebuildDynamic(image, output, recovery, maxDecodedBytes, progress, cancellationToken);
        FinishElf(image, output, recovery.Layout, dataEnd, maxDecodedBytes, progress, cancellationToken);
        using BinarySourceReader restored = new(output, leaveOpen: true);
        BinaryIntegrityReport report = ElfInspector.CheckIntegrity(restored.Data, cancellationToken);
        output.Position = output.Length;
        ReadOnlyMemory<byte> module = recovery.Artifacts.Modules.TryGetValue(0x0C, out AndroidModule? entry)
            ? entry.Image
            : ReadOnlyMemory<byte>.Empty;
        outer.Complete();
        return (module, report);
    }

    /// <summary>
    /// Restores the primary load image and rebuilds the section directory. Use a separate, readable, writable and seekable output
    /// stream. Auxiliary dynamic-linker records are left in their original layout.
    /// </summary>
    public static void RestorePrimary(
        BinaryData image,
        Stream output,
        long maxDecodedBytes = 8L << 30,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        using ProgressScope outer = ProgressTracker.Begin("Restore Senbei Android ELF", progress);
        Recovery recovery = Prepare(image, output, maxDecodedBytes, progress, cancellationToken);
        WritePrimary(image, output, recovery, maxDecodedBytes, progress, cancellationToken);
        FinishElf(image, output, recovery.Layout, recovery.Layout.PrivateOffset, maxDecodedBytes, progress, cancellationToken);
        outer.Complete();
    }

    private static Recovery Prepare(
        BinaryData image,
        Stream output,
        long maxDecodedBytes,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxDecodedBytes);
        if (!output.CanRead || !output.CanWrite || !output.CanSeek)
        {
            throw new ArgumentException("ELF restoration requires a readable, writable and seekable output stream.", nameof(output));
        }
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope stageScope = ProgressTracker.Begin(LayoutStage, progress);
        ElfOutputLayout layout = ElfOutputLayout.Read(image, cancellationToken);
        if (layout.PrivateOffset > maxDecodedBytes || layout.LoadEnd > uint.MaxValue)
        {
            throw new InvalidDataException("ELF load image exceeds the restoration size limit or descriptor address space.");
        }
        stageScope.Complete();
        AndroidElfDecoder.AndroidArtifacts artifacts = AndroidElfDecoder.ReadArtifacts(image, maxDecodedBytes, progress, cancellationToken);
        AndroidModuleCipher cipher = AndroidModuleCipher.Read(artifacts.RequireModule(0x9B).Image.Span, embedded: false);
        if (!artifacts.Direct.TryGetValue(0x9D, out BinaryData? payload))
        {
            // Decoded module images already own an array. The container views borrow it until reconstruction finishes.
            if (!MemoryMarshal.TryGetArray(artifacts.RequireModule(0x9D).Image, out ArraySegment<byte> segment) || segment.Array is null)
            {
                throw new InvalidDataException("Android module 0x9D has no decoded image buffer.");
            }
            payload = BinaryData.FromBytes(segment.Array).Slice(segment.Offset, segment.Count);
        }
        AndroidPayloadDescriptor descriptor = AndroidPayloadDescriptor.Read(payload, cipher.HeaderSeed);
        if (descriptor.PrimarySize != layout.LoadEnd || descriptor.AuxiliarySize > maxDecodedBytes)
        {
            throw new InvalidDataException("Android payload primary size or auxiliary size does not match the ELF bounds.");
        }
        AndroidContainerReader decoder = new(cipher, cancellationToken);
        BinaryData primaryData = payload.Slice(descriptor.PrimaryOffset, descriptor.AuxiliaryOffset - descriptor.PrimaryOffset);
        AndroidContainerReader.Container primary = decoder.Read(primaryData, descriptor.PrimarySize, maxDecodedBytes);
        if (primary.EncodedEnd != primaryData.Length)
        {
            throw new InvalidDataException("Android payload primary and auxiliary containers are not contiguous.");
        }
        AndroidContainerReader.Container auxiliary = decoder.Read(
            payload.Slice(descriptor.AuxiliaryOffset, payload.Length - descriptor.AuxiliaryOffset),
            descriptor.AuxiliarySize,
            maxDecodedBytes
        );
        return new(layout, artifacts, decoder, primary, auxiliary);
    }

    private static void WritePrimary(
        BinaryData image,
        Stream output,
        Recovery recovery,
        long maxDecodedBytes,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        using ProgressScope progressScope = ProgressTracker.Begin(RestoreStage, progress);
        ElfOutputLayout layout = recovery.Layout;
        output.SetLength(0);
        output.Position = 0;
        using Stream prefix = image.Slice(0, layout.PrivateOffset).OpenRead();
        BinaryCopy.Copy(prefix, output, prefix.Length, cancellationToken);
        recovery.Decoder.Write(recovery.Primary, Validate, Write, maxDecodedBytes);
        progressScope.Complete();

        void Validate(long target, int length)
        {
            ulong start = (ulong)target;
            ulong end = start + (uint)length;
            ulong covered = 0;
            foreach (ElfLoadSegment segment in layout.Segments)
            {
                ulong overlapStart = Math.Max(start, segment.Address);
                ulong overlapEnd = Math.Min(end, segment.Address + segment.MemorySize);
                if (overlapStart < overlapEnd)
                {
                    covered += overlapEnd - overlapStart;
                }
            }
            if (covered != (uint)length)
            {
                throw new InvalidDataException($"ELF writer address 0x{target:X} with size 0x{length:X} is outside the PT_LOAD memory ranges.");
            }
        }

        void Write(ReadOnlySpan<byte> bytes, long target)
        {
            ulong start = (ulong)target;
            ulong end = start + (uint)bytes.Length;
            foreach (ElfLoadSegment segment in layout.Segments)
            {
                ulong overlapStart = Math.Max(start, segment.Address);
                ulong overlapEnd = Math.Min(end, segment.Address + (ulong)segment.FileSize);
                if (overlapStart < overlapEnd)
                {
                    output.Position = segment.FileOffset + (long)(overlapStart - segment.Address);
                    output.Write(bytes.Slice((int)(overlapStart - start), (int)(overlapEnd - overlapStart)));
                }
            }
        }
    }

    private static void FinishElf(
        BinaryData image,
        Stream output,
        ElfOutputLayout layout,
        long dataEnd,
        long limit,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        using ProgressScope stageScope2 = ProgressTracker.Begin(CleanStage, progress);
        output.Position = dataEnd;
        Span<byte> record = stackalloc byte[64];
        for (int index = 0; index < layout.Sections.Length; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ElfOutputLayout.Section section = layout.Sections[index];
            if (section.Type == 8 || (section.Flags & 2) != 0 || section.Size == 0)
            {
                continue;
            }
            AlignOutput(output, Math.Max(1, section.Alignment), limit, cancellationToken);
            if (section.Size > limit - output.Position)
            {
                throw new InvalidDataException($"ELF section '{section.Name}' would exceed the output size limit.");
            }
            layout.Sections[index] = section with { Offset = output.Position };
            using Stream source = image.Slice(section.Offset, section.Size).OpenRead();
            BinaryCopy.Copy(source, output, source.Length, cancellationToken);
        }
        AlignOutput(output, 8, limit, cancellationToken);
        long sectionTable = output.Position;
        if (layout.Sections.Length * 64L > limit - sectionTable)
        {
            throw new InvalidDataException("ELF section directory would exceed the output size limit.");
        }
        foreach (ElfOutputLayout.Section section in layout.Sections)
        {
            cancellationToken.ThrowIfCancellationRequested();
            section.Write(record);
            output.Write(record);
        }
        output.SetLength(output.Position);
        output.Position = 0;
        output.ReadExactly(record);
        Endian.WriteUInt64(record[24..], 0);
        Endian.WriteUInt64(record[40..], (ulong)sectionTable);
        Endian.WriteUInt16(record[60..], (ushort)layout.Sections.Length);
        Endian.WriteUInt16(record[62..], layout.NameIndex);
        output.Position = 0;
        output.Write(record);
        output.Flush();

        using BinarySourceReader restored = new(output, leaveOpen: true);
        _ = ElfInspector.Inspect(restored.Data, cancellationToken);
        output.Position = output.Length;
        stageScope2.Complete();
    }

    private static void AlignOutput(Stream output, long alignment, long limit, CancellationToken cancellationToken)
    {
        long padding = (alignment - output.Position % alignment) % alignment;
        if (padding > limit - output.Position)
        {
            throw new InvalidDataException("ELF section alignment exceeds the output size limit.");
        }
        Span<byte> zeroes = stackalloc byte[256];
        zeroes.Clear();
        while (padding != 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int next = (int)Math.Min(padding, zeroes.Length);
            output.Write(zeroes[..next]);
            padding -= next;
        }
    }

    private sealed record Recovery(
        ElfOutputLayout Layout,
        AndroidElfDecoder.AndroidArtifacts Artifacts,
        AndroidContainerReader Decoder,
        AndroidContainerReader.Container Primary,
        AndroidContainerReader.Container Auxiliary
    );
}
