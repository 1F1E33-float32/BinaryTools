using BinaryTools.IO;

namespace BinaryTools.Senbei;

public static partial class MetadataRestorer
{
    private const uint DefaultMethodSeed = 0xA6FAE968;

    /// <summary>Restores Android metadata using its identified layout and optional application module 0x0C.</summary>
    public static MetadataRecovery RestoreAndroid(
        BinaryData data,
        Stream output,
        ReadOnlySpan<byte> methodIndexModule = default,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope outer = ProgressTracker.Begin("Restore Senbei Android metadata", progress);
        uint version = Identify(data) ?? throw new InvalidDataException("Invalid IL2CPP global metadata header.");
        if (version == 24)
        {
            if (methodIndexModule.IsEmpty)
            {
                throw new InvalidDataException("IL2CPP v24.1 metadata requires its application's decoded module 0x0C.");
            }
            MetadataRecovery result = RestoreMethodIndices(data, methodIndexModule, output, progress, cancellationToken);
            outer.Complete();
            return result;
        }
        if (version is 29 or 31 or 39)
        {
            const string discoverStage = "Discover Senbei metadata method seed";
            using ProgressScope stageScope = ProgressTracker.Begin(discoverStage, progress);
            uint? seed;
            try
            {
                seed = FindSeed(data, version, cancellationToken);
            }
            catch (InvalidDataException) when (version == 31)
            {
                seed = null;
            }
            stageScope.Complete();
            if (seed is uint found)
            {
                MetadataRecovery result = RestoreMethodTokens(data, output, found, progress, cancellationToken);
                outer.Complete();
                return result;
            }
        }
        if (version == 31)
        {
            MetadataRecovery result = RestoreMethodTokens(data, output, progress: progress, cancellationToken: cancellationToken);
            outer.Complete();
            return result;
        }
        throw new NotSupportedException($"IL2CPP metadata version {version} has no validated Android recovery route.");
    }

    private static uint? FindSeed(BinaryData data, uint version, CancellationToken token)
    {
        MetadataLayout layout = MetadataLayout.Read(data, version);
        IReadOnlyList<MethodRange> ranges = FindMethodRanges(layout, seeded: true, version, token);
        Dictionary<uint, HashSet<uint>> constraints = [];
        using Stream source = layout.Methods.OpenRead(64 * 1024);
        Span<byte> record = stackalloc byte[layout.MethodStride];
        foreach (MethodRange range in ranges)
        {
            token.ThrowIfCancellationRequested();
            uint count = (uint)(range.End - range.Start);
            if (count > RowMask)
            {
                throw new InvalidDataException($"IL2CPP image {range.Image} has more methods than a MethodDef token can address.");
            }
            source.Position = (long)range.Start * layout.MethodStride;
            uint[] rows = new uint[count];
            uint low = RowMask;
            uint high = 0;
            bool canonical = true;
            for (uint index = 0; index < count; index++)
            {
                token.ThrowIfCancellationRequested();
                source.ReadExactly(record);
                uint value = Endian.ReadUInt32(record[layout.MethodToken..]);
                if ((value & ~RowMask) != MethodToken)
                {
                    return null;
                }
                uint row = value & RowMask;
                rows[index] = row;
                low = Math.Min(low, row);
                high = Math.Max(high, row);
                canonical &= row == index + 1;
            }
            if (canonical)
            {
                continue;
            }
            if (count < 2 || high - low + 1 != count)
            {
                return null;
            }
            uint modulus = count / 2;
            if (!constraints.TryGetValue(modulus, out HashSet<uint>? residues))
            {
                residues = [];
                for (uint residue = 0; residue < modulus; residue++)
                {
                    if (Restores(residue))
                    {
                        residues.Add(residue);
                    }
                }
                constraints.Add(modulus, residues);
            }
            else
            {
                residues.RemoveWhere(residue => !Restores(residue));
            }
            if (residues.Count == 0)
            {
                return null;
            }

            bool Restores(uint residue)
            {
                token.ThrowIfCancellationRequested();
                uint key = count / 4 + residue;
                for (uint index = 0; index < count; index++)
                {
                    if ((index & 0xFFF) == 0)
                    {
                        token.ThrowIfCancellationRequested();
                    }
                    uint restored = unchecked(MethodTokenCipher.Restore(rows[index] - low, count, key) + low);
                    if (restored != index + 1)
                    {
                        return false;
                    }
                }
                return true;
            }
        }
        return IntersectResidues(constraints, token);
    }

    private static uint? IntersectResidues(Dictionary<uint, HashSet<uint>> constraints, CancellationToken token)
    {
        if (constraints.Values.Count == 0 || constraints.All(static pair => pair.Value.Contains(DefaultMethodSeed % pair.Key)))
        {
            return DefaultMethodSeed;
        }
        // Merge exact modular constraints without enumerating an entire UInt32 seed domain.
        HashSet<long> possible = [0];
        long period = 1;
        foreach ((uint modulus, HashSet<uint> residues) in constraints.OrderByDescending(static pair => pair.Key))
        {
            HashSet<long> next = [];
            if (period > uint.MaxValue)
            {
                possible.RemoveWhere(seed => !residues.Contains((uint)(seed % modulus)));
                continue;
            }
            long gcd = GreatestCommonDivisor(period, modulus);
            long reduced = modulus / gcd;
            long inverse = reduced == 1 ? 0 : ModularInverse(period / gcd % reduced, reduced);
            foreach (long basis in possible)
            {
                foreach (uint remainder in residues)
                {
                    token.ThrowIfCancellationRequested();
                    long difference = remainder - basis;
                    if (difference % gcd != 0)
                    {
                        continue;
                    }
                    long multiplier = ((difference / gcd % reduced) * inverse) % reduced;
                    if (multiplier < 0)
                    {
                        multiplier += reduced;
                    }
                    long candidate = basis + multiplier * period;
                    if (candidate <= uint.MaxValue)
                    {
                        next.Add(candidate);
                    }
                }
            }
            possible = next;
            period *= reduced;
            if (possible.Count == 0)
            {
                return null;
            }
        }
        return possible.Count == 0 ? null : (uint)possible.Min();
    }

    private static long GreatestCommonDivisor(long left, long right)
    {
        while (right != 0)
        {
            (left, right) = (right, left % right);
        }
        return left;
    }

    private static long ModularInverse(long value, long modulus)
    {
        long coefficient = 1;
        long nextCoefficient = 0;
        long remainder = value;
        long nextRemainder = modulus;
        while (nextRemainder != 0)
        {
            long division = remainder / nextRemainder;
            (coefficient, nextCoefficient) = (nextCoefficient, coefficient - division * nextCoefficient);
            (remainder, nextRemainder) = (nextRemainder, remainder - division * nextRemainder);
        }
        return coefficient;
    }
}
