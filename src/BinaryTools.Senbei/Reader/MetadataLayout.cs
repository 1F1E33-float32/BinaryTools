using BinaryTools.IO;

namespace BinaryTools.Senbei;

// Il2CppGlobalMetadataHeader and the method, type and image definition records consumed by il2cpp.
internal sealed record MetadataLayout(
    BinaryData Methods,
    int MethodStride,
    int MethodToken,
    BinaryData Types,
    int TypeStride,
    int TypeMethodStart,
    int TypeMethodCount,
    BinaryData Images,
    int ImageStride,
    int TypeIndexWidth
)
{
    internal const uint Magic = 0xFAB11BAF;

    internal int MethodCount => (int)(Methods.Length / MethodStride);

    internal static MetadataLayout Read(BinaryData data, uint version)
    {
        if (version == 39)
        {
            return ReadCompact(data);
        }

        (int methodStride, int methodToken) = version switch
        {
            29 => (0x20, 0x14),
            31 => (0x24, 0x18),
            _ => throw new NotSupportedException($"IL2CPP metadata version {version} has no supported method-token layout."),
        };
        BinaryData methods = ReadTable(data, 0x30, 0xB0, methodStride, "method");
        BinaryData types = ReadTable(data, 0xA0, 0xB0, 0x58, "type");
        BinaryData images = ReadTable(data, 0xA8, 0xB0, 0x28, "image");
        ValidateDisjoint(methods, types, images);
        return new(methods, methodStride, methodToken, types, 0x58, 0x24, 0x40, images, 0x28, 4);
    }

    internal static BinaryData ReadTable(BinaryData data, int headerOffset, int headerEnd, int stride, string name)
    {
        BinaryData table = SliceTable(data, headerOffset, headerEnd, name);
        if (table.Length % stride != 0 || table.Length / stride > int.MaxValue)
        {
            throw new InvalidDataException($"IL2CPP {name} table at 0x{table.Offset:X} has an invalid length for stride 0x{stride:X}.");
        }
        return table;
    }

    private static MetadataLayout ReadCompact(BinaryData data)
    {
        // Compact directory records store an offset, byte size and element count.
        const int headerEnd = 8 + 21 * 12;
        (BinaryData methods, uint methodCount) = ReadSection(5, "method");
        (BinaryData parameters, uint parameterCount) = ReadSection(10, "parameter");
        (BinaryData generics, uint genericCount) = ReadSection(14, "generic container");
        (BinaryData interfaces, uint interfaceCount) = ReadSection(18, "interface offset");
        (BinaryData types, uint typeCount) = ReadSection(19, "type");
        (BinaryData images, uint imageCount) = ReadSection(20, "image");
        ValidateDisjoint(methods, parameters, generics, interfaces, types, images);

        int typeDefinitionWidth = IndexWidth(typeCount);
        long typeWidth = interfaceCount == 0 ? 4 : interfaces.Length / interfaceCount - 4;
        if (
            typeWidth is not (1 or 2 or 4)
            || (interfaceCount != 0 && interfaces.Length % interfaceCount != 0)
            || (interfaceCount == 0 && interfaces.Length != 0)
            || (parameterCount == 0 && parameters.Length != 0)
        )
        {
            throw new InvalidDataException("IL2CPP compact metadata has invalid interface offsets or parameter bounds.");
        }

        int genericWidth = IndexWidth(genericCount);
        int methodToken = 8 + typeDefinitionWidth + (int)typeWidth + IndexWidth(parameterCount) + genericWidth;
        int methodStride = methodToken + 12;
        int typeMethodStart = 16 + (int)typeWidth * 3 + genericWidth;
        int typeStride = typeMethodStart + 52;
        int imageStride = 32 + typeDefinitionWidth * 2;
        if (
            methods.Length != methodCount * (long)methodStride
            || types.Length != typeCount * (long)typeStride
            || images.Length != imageCount * (long)imageStride
        )
        {
            throw new InvalidDataException("IL2CPP compact metadata table bounds do not match the derived record strides.");
        }

        return new(
            methods,
            methodStride,
            methodToken,
            types,
            typeStride,
            typeMethodStart,
            typeMethodStart + 28,
            images,
            imageStride,
            typeDefinitionWidth
        );

        (BinaryData, uint) ReadSection(int index, string name)
        {
            int offset = 8 + index * 12;
            return (SliceTable(data, offset, headerEnd, name), data.ReadUInt32(offset + 8));
        }
    }

    private static BinaryData SliceTable(BinaryData data, int headerOffset, int headerEnd, string name)
    {
        uint offset = data.ReadUInt32(headerOffset);
        uint size = data.ReadUInt32(headerOffset + 4);
        if ((size != 0 && offset < headerEnd) || (long)offset + size > data.Length)
        {
            throw new InvalidDataException($"IL2CPP {name} table has invalid bounds at 0x{offset:X} with length 0x{size:X}.");
        }
        return data.Slice(offset, size);
    }

    private static void ValidateDisjoint(params BinaryData[] tables)
    {
        long end = 0;
        foreach (BinaryData table in tables.Where(static table => table.Length != 0).OrderBy(static table => table.Offset))
        {
            if (end > table.Offset)
            {
                throw new InvalidDataException($"IL2CPP metadata tables overlap at 0x{table.Offset:X}.");
            }
            end = table.Offset + table.Length;
        }
    }

    private static int IndexWidth(uint count) =>
        count <= byte.MaxValue ? 1
        : count <= ushort.MaxValue ? 2
        : 4;
}
