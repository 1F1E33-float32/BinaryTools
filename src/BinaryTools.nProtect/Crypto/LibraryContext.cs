using System.Numerics;
using System.Text;
using BinaryTools.IO;

namespace BinaryTools.NProtect;

internal sealed class LibraryContext
{
    // SoLibraryStart wraps the context AES key with RSA and appends its protocol marker.
    internal static ReadOnlySpan<byte> Marker =>
        [0xF5, 0xB3, 0x70, 0x1A, 0xA4, 0x77, 0x41, 0xA5, 0xA8, 0xDD, 0x2E, 0x71, 0x7A, 0x3A, 0xCE, 0x6B, 0x3E, 0x41, 0x47, 0x58];
    private static readonly BigInteger Exponent = new(Convert.FromHexString("DF875547196C5B3B3E24B226CAB841A1"), true, true);
    private static readonly BigInteger Modulus = new(
        Convert.FromHexString("0AAB3446FE978114FD98F3EB5B1F869AB92C73460E51B74C8F19D337B4EDA699"),
        true,
        true
    );
    private readonly byte[] _data;

    internal bool Remapped => U32(0x40) == 1;
    internal ReadOnlySpan<byte> PayloadKey => _data.AsSpan(0x114, 16);
    internal ReadOnlySpan<byte> TableKey => _data.AsSpan(0x124, 16);
    internal int Size => _data.Length;

    internal int U32(int offset) => BinaryImage.I32(_data, offset);

    internal int U64(int offset) => BinaryImage.I64(_data, offset);

    private LibraryContext(byte[] data) => _data = data;

    internal static LibraryContext Read(BinaryData input, CancellationToken token)
    {
        byte[] trailer = BinaryImage.Read(input, input.Length - 24, 24);
        if (!trailer.AsSpan(4).SequenceEqual(Marker))
        {
            throw new InvalidDataException("Missing SoLibraryStart encrypted trailer marker.");
        }
        int blobSize = BinaryImage.I32(trailer, 0);
        if (blobSize == 0 || blobSize > 0x1000)
        {
            throw new InvalidDataException("Invalid context RSA blob size.");
        }
        long blobStart = input.Length - 24 - blobSize;
        BigInteger encrypted = new(BinaryImage.Read(input, blobStart, blobSize), true, true);
        byte[] unpadded = BigInteger.ModPow(encrypted, Exponent, Modulus).ToByteArray(true, true);
        if (unpadded.Length > 16)
        {
            throw new InvalidDataException("Context RSA result exceeds an AES key.");
        }
        byte[] key = new byte[16];
        unpadded.CopyTo(key, 16 - unpadded.Length);
        List<LibraryContext> matches = [];
        // The compact schema ends before the optional payload/trim fields. Require
        // exactly one schema whose four table records fit the source file.
        foreach (int size in new[] { 0x180, 0xA00 })
        {
            if (blobStart < size)
            {
                continue;
            }
            byte[] data = BlockCipher.Aes(BinaryImage.Read(input, blobStart - size, size), key, token);
            if (BinaryImage.U32(data, 0x40) > 1)
            {
                continue;
            }
            bool valid = true;
            foreach ((int source, int packed) in new (int, int)[] { (0x70, 0x7C), (0x58, 0x64), (0xA8, 0xB4), (0xC0, 0xCC) })
            {
                ulong address = BinaryImage.U64(data, source);
                uint length = BinaryImage.U32(data, packed);
                valid &= length != 0 && length % 16 == 0 && address <= (ulong)input.Length && length <= (ulong)input.Length - address;
            }
            if (valid)
            {
                matches.Add(new(data));
            }
        }
        return matches.Count switch
        {
            1 => matches[0],
            0 => throw new NotSupportedException("No supported library context schema matches its table records."),
            _ => throw new InvalidDataException("Ambiguous library context schemas."),
        };
    }

    internal ImageRange[] RestoreTables(BinaryData source, byte[] image, bool trim, CancellationToken token)
    {
        ImageRange[] result = new ImageRange[4];
        (int Target, int Source, int Size, int Packed, int Trim)[] fields =
        [
            (0x68, 0x70, 0x78, 0x7C, 0x1E9),
            (0x50, 0x58, 0x60, 0x64, 0x1E8),
            (0xA0, 0xA8, 0xB0, 0xB4, 0x1EA),
            (0xB8, 0xC0, 0xC8, 0xCC, 0x1EB),
        ];
        for (int index = 0; index < fields.Length; index++)
        {
            (int targetField, int sourceField, int sizeField, int packedField, int trimField) = fields[index];
            ImageRange range = new(U64(targetField), U32(sizeField));
            int packed = U32(packedField);
            if (range.Size == 0)
            {
                throw new InvalidDataException($"Empty restored table {index}.");
            }
            byte[] decrypted = BlockCipher.Aes(BinaryImage.Read(source, U64(sourceField), packed), TableKey, token);
            int padding = trim && trimField < Size ? _data[trimField] : 0;
            if (padding > decrypted.Length)
            {
                throw new InvalidDataException($"Invalid padding for restored table {index}.");
            }
            BlockCipher
                .Lz4(decrypted.AsSpan(0, decrypted.Length - padding), range.Size, token)
                .CopyTo(BinaryImage.Slice(image, range.Address, range.Size));
            result[index] = range;
        }
        return result;
    }

    internal LibraryInfo Info(BinaryData source, ImageRange[] tables, int payloadEnd, CancellationToken token)
    {
        List<string> dependencies = [];
        int count = U32(0x100);
        if (count != 0)
        {
            byte[] raw = BlockCipher.Aes(BinaryImage.Read(source, U64(0xF0), U32(0xFC)), TableKey, token);
            byte[] decoded = BlockCipher.Lz4(raw, U32(0xF8), token);
            int cursor = 0;
            ImageRange strings = new(0, decoded.Length);
            while (cursor < decoded.Length)
            {
                string name = BinaryImage.Text(decoded, strings, cursor);
                if (name.Length != 0)
                {
                    dependencies.Add(name);
                }
                cursor += Encoding.UTF8.GetByteCount(name) + 1;
            }
            if (dependencies.Count != count)
            {
                throw new InvalidDataException("Dependency names disagree with the context count.");
            }
        }
        return new(Remapped, tables[0], tables[1], tables[2], tables[3], new(U64(0), U32(0xE8)), U64(0x28), dependencies, U64(0x30), payloadEnd);
    }
}
