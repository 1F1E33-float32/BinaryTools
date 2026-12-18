using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Statically restores PE images from their protected payloads.</summary>
public static partial class PeRestorer
{
    /// <summary>Restores a protected PE using its executable or dedicated DLL loader layout.</summary>
    public static BinaryIntegrityReport Restore(
        BinaryData source,
        Stream output,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    ) => Restore(source, companion: null, output, progress, cancellationToken);

    /// <summary>Restores a protected PE, optionally splicing a matching external companion payload before decoding it.</summary>
    public static BinaryIntegrityReport Restore(
        BinaryData source,
        BinaryData? companion,
        Stream output,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        using ProgressScope scope = ProgressTracker.Begin("Restore Senbei PE image", progress);
        PeInspection pe = PeInspector.Inspect(source, cancellationToken);
        if (pe.HasProtectionHeader && companion is not null && PeCompanion.Matches(source, companion))
        {
            using PeCompanion.JoinedStream stream = new(source, companion);
            using BinarySourceReader joined = new(stream, leaveOpen: true);
            byte[] restored = RestoreExecutableImage(joined.Data, pe, progress, cancellationToken);
            RestoreCompanionRegions(source, pe, restored, cancellationToken);
            BinaryIntegrityReport report = WriteResult(restored, output, cancellationToken);
            scope.Complete();
            return report;
        }
        if (PeCompanion.IsDeclared(source, pe, cancellationToken))
        {
            throw new InvalidDataException(
                companion is null
                    ? "PE loader declares a required external ._ companion."
                    : "PE external ._ companion does not match the loader's protection header."
            );
        }
        if (pe.IsDll && pe.IsPe32Plus)
        {
            byte[] result;
            BinaryIntegrityReport integrity;
            try
            {
                result = RestoreDedicatedDll(source, pe, progress, cancellationToken).Bytes;
                integrity = ValidateCandidate(result, cancellationToken);
            }
            catch (InvalidDataException dedicatedFailure)
            {
                try
                {
                    result = RestoreExecutableImage(source, pe, progress, cancellationToken);
                    integrity = ValidateCandidate(result, cancellationToken);
                }
                catch (InvalidDataException executableFailure)
                {
                    throw new InvalidDataException(
                        $"PE DLL loader could not be restored. Dedicated layout: {dedicatedFailure.Message} Executable layout: {executableFailure.Message}",
                        new AggregateException(dedicatedFailure, executableFailure)
                    );
                }
            }
            CopyOutput(result, output, cancellationToken);
            scope.Complete();
            return integrity;
        }
        byte[] executable = RestoreExecutableImage(source, pe, progress, cancellationToken);
        if (pe.IsDll)
        {
            BinaryIntegrityReport integrity = ValidateCandidate(executable, cancellationToken);
            CopyOutput(executable, output, cancellationToken);
            scope.Complete();
            return integrity;
        }
        BinaryIntegrityReport written = WriteResult(executable, output, cancellationToken);
        scope.Complete();
        return written;
    }

    /// <summary>Restores a PE32+ image using the dedicated DLL format and writes the resulting PE bytes to the caller's stream.</summary>
    public static BinaryIntegrityReport RestoreDll(
        BinaryData source,
        Stream output,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope scope = ProgressTracker.Begin("Restore Senbei PE image", progress);
        PeInspection pe = PeInspector.Inspect(source, cancellationToken);
        if (!pe.IsPe32Plus)
        {
            throw new NotSupportedException("The dedicated PE DLL layout requires PE32+.");
        }
        WindowsWorkingImage image = RestoreDedicatedDll(source, pe, progress, cancellationToken);
        BinaryIntegrityReport report = WriteResult(image.Bytes, output, cancellationToken);
        scope.Complete();
        return report;
    }

    private static byte[] RestoreExecutableImage(BinaryData source, PeInspection pe, Action<StageProgress>? progress, CancellationToken token)
    {
        if (!pe.IsPe32Plus)
        {
            return RestorePe32(source, pe, progress, token);
        }
        WindowsWorkingImage image = WindowsWorkingImage.Load(source, token);
        WindowsExecutableStages.Stages stages = WindowsExecutableStages.Decode(image, progress, token);
        RestoreExecutableSections(image, stages, pe, progress, token);
        return image.Bytes;
    }

    private static BinaryIntegrityReport ValidateCandidate(byte[] bytes, CancellationToken token)
    {
        BinaryIntegrityReport report = PeInspector.CheckIntegrity(BinaryData.FromBytes(bytes), token);
        if (report.HasFatal)
        {
            throw new InvalidDataException(
                string.Join(
                    " ",
                    report.Findings.Where(static finding => finding.Severity == BinaryFindingSeverity.Fatal).Select(static finding => finding.Message)
                )
            );
        }
        return report;
    }

    private static BinaryIntegrityReport WriteResult(byte[] bytes, Stream output, CancellationToken token)
    {
        BinaryData data = BinaryData.FromBytes(bytes);
        _ = PeInspector.Inspect(data, token);
        BinaryIntegrityReport report = PeInspector.CheckIntegrity(data, token);
        CopyOutput(bytes, output, token);
        return report;
    }

    private static void CopyOutput(byte[] bytes, Stream output, CancellationToken cancellationToken)
    {
        try
        {
            for (int offset = 0; offset < bytes.Length; )
            {
                cancellationToken.ThrowIfCancellationRequested();
                int count = Math.Min(bytes.Length - offset, 128 * 1024);
                output.Write(bytes.AsSpan(offset, count));
                offset += count;
            }
        }
        finally
        {
            Array.Clear(bytes);
        }
    }
}
