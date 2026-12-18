using BinaryTools.IO;

namespace BinaryTools.ACEAndroid;

/// <summary>Restores the IL2CPP metadata mapping produced by the Android protection loader's mmap hook.</summary>
public static class AceMetadataRestorer
{
    /// <summary>Leading 32-bit magic identifying ACE-protected IL2CPP metadata.</summary>
    public const uint ProtectedMagic = 0x12724394;

    internal const uint Sanity = 0xfab11baf;

    // Fields checked by the native mmap metadata validator.
    private static readonly int[] ValidationFields =
    [
        8,
        12,
        16,
        20,
        24,
        28,
        32,
        36,
        40,
        44,
        48,
        52,
        88,
        92,
        96,
        100,
        104,
        108,
        136,
        140,
        144,
        148,
        152,
        156,
        160,
        164,
    ];

    /// <summary>Returns whether <paramref name="data"/> begins with the protected ACE metadata magic.</summary>
    public static bool IsProtected(BinaryData data) => data.Length >= 4 && data.ReadUInt32(0) == ProtectedMagic;

    /// <summary>Reads the seed from the matching loader and atomically writes a restored metadata file.</summary>
    public static void Restore(
        string inputPath,
        string loaderPath,
        string outputPath,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(loaderPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        string output = Path.GetFullPath(outputPath);
        AceModuleRestorer.CheckOutput(inputPath, loaderPath, output);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using BinarySourceReader input = BinarySourceReader.Open(inputPath);
            using BinarySourceReader loader = BinarySourceReader.Open(loaderPath);
            using MemoryFile restored = new();
            Restore(input.Data, loader.Data, restored, progress, cancellationToken);
            restored.Save(output, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or NotSupportedException)
        {
            throw new InvalidDataException(
                $"Cannot restore ACE metadata '{inputPath}' with loader '{loaderPath}' to '{output}': {ErrorMessage.DescribeCauses(ex)}",
                ex
            );
        }
    }

    /// <summary>Restores borrowed metadata and loader views into a caller-owned writable, seekable stream.</summary>
    public static void Restore(
        BinaryData input,
        BinaryData loader,
        Stream output,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        if (!output.CanWrite || !output.CanSeek)
        {
            throw new ArgumentException("ACE metadata output must be writable and seekable.", nameof(output));
        }
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope stageScope = ProgressTracker.Begin("Restore ACE metadata", progress);
        uint seed = DiscoverSeed(loader, input, cancellationToken);
        Restore(input, output, seed, cancellationToken);
        stageScope.Complete();
    }

    internal static uint DiscoverSeed(BinaryData loader, BinaryData metadata, CancellationToken token)
    {
        if (metadata.Length < 0x108 || metadata.ReadUInt32(0) != ProtectedMagic)
        {
            throw new InvalidDataException("ACE metadata is missing its protected header.");
        }
        HashSet<uint> seeds = [];
        // MOVZ/MOVK constructing the mmap magic identify the following seed argument in W2.
        using Stream code = loader.OpenRead(0x10000);
        using BinarySourceReader buffered = new(code);
        BinaryData instructions = buffered.Data;
        for (long marker = 0; marker + 8 <= loader.Length; marker += 4)
        {
            if ((marker & 0xffff) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            uint first = instructions.ReadUInt32(marker);
            uint second = instructions.ReadUInt32(marker + 4);
            if (
                (first & 0x7f800000) != 0x52800000
                || (second & 0x7f800000) != 0x72800000
                || (first & 31) != (second & 31)
                || ((second >> 21) & 3) != 1
            )
            {
                continue;
            }
            uint?[] constants = new uint?[32];
            MoveWide(first, constants);
            MoveWide(second, constants);
            if (constants[first & 31] != ProtectedMagic)
            {
                continue;
            }
            Array.Clear(constants);
            for (long at = marker + 8; at + 4 <= loader.Length && at <= marker + 0x400; at += 4)
            {
                uint instruction = instructions.ReadUInt32(at);
                MoveWide(instruction, constants);
                if ((instruction & 0xfc000000) == 0x94000000)
                {
                    if (constants[2] is uint seed && seed > 0xffff && seed != ProtectedMagic && ValidHeader(metadata, RegionCipher.XorByte(seed)))
                    {
                        seeds.Add(seed);
                    }
                    Array.Clear(constants, 0, 19);
                }
            }
        }
        return seeds.Count == 1
            ? seeds.Single()
            : throw new InvalidDataException($"ACE metadata seed discovery found {seeds.Count} valid candidates; expected one.");
    }

    private static void MoveWide(uint instruction, uint?[] constants)
    {
        int shift = (int)((instruction >> 21) & 3) * 16;
        int register = (int)(instruction & 31);
        if (shift >= 32)
        {
            return;
        }
        uint immediate = ((instruction >> 5) & 0xffff) << shift;
        switch (instruction & 0x7f800000)
        {
            case 0x52800000:
                constants[register] = immediate;
                break;
            case 0x72800000 when constants[register] is uint old:
                constants[register] = (old & ~(0xffffU << shift)) | immediate;
                break;
            case 0x12800000:
                constants[register] = ~immediate;
                break;
        }
    }

    private static bool ValidHeader(BinaryData data, byte xor)
    {
        uint mask = xor * 0x01010101U;
        return ValidationFields.All(offset => (data.ReadUInt32(offset) ^ mask) < data.Length);
    }

    internal static void Restore(BinaryData input, Stream output, uint seed, CancellationToken token)
    {
        if (
            input.Length < 0x108
            || input.ReadUInt32(0) != ProtectedMagic
            || input.ReadByte(4) == 0
            || !ValidHeader(input, RegionCipher.XorByte(seed))
        )
        {
            throw new InvalidDataException("ACE metadata header or seed is invalid.");
        }
        AceModuleRestorer.Copy(input, output, token);
        byte xor = RegionCipher.XorByte(seed);
        if (input.Length < 0x100000)
        {
            RegionCipher.XorRange(input, output, 8, input.Length - 8, xor, token);
        }
        else
        {
            RegionCipher.XorRange(input, output, 8, 0xff8, xor, token);
            byte[] aes = input.Slice(0x1000, 0x4000).ReadBytes();
            RegionCipher.DecryptAes(aes, seed);
            output.Position = 0x1000;
            output.Write(aes);
            RegionCipher.Sparse(input, output, 0x11000, input.Length - 0x11000, xor, null, token);
        }
        using BinaryDataWriter writer = new(output, leaveOpen: true);
        writer.Position = 0;
        writer.WriteUInt32(Sanity);
        writer.WriteUInt32(input.ReadByte(4));
    }
}
