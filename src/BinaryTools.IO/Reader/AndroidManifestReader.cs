using System.Globalization;
using System.Text;
using System.Xml;

namespace BinaryTools.IO;

/// <summary>Reads Android package identity from text or binary XML manifests without loading APK payloads.</summary>
public static class AndroidManifestReader
{
    private const string AndroidNamespace = "http://schemas.android.com/apk/res/android";
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly UnicodeEncoding Utf16 = new(false, false, true);

    /// <summary>Returns the manifest package, version and split identity, or null for an invalid manifest.</summary>
    public static AndroidPackageIdentity? Read(byte[] bytes, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        try
        {
            if (bytes.Length >= 8 && Endian.ReadUInt16(bytes) == 3)
            {
                return ReadBinary(BinaryData.FromBytes(bytes), token);
            }
            using MemoryStream source = new(bytes, writable: false);
            using XmlReader reader = XmlReader.Create(source, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
            if (reader.MoveToContent() != XmlNodeType.Element || reader.LocalName != "manifest")
            {
                return null;
            }
            return Create(
                reader.GetAttribute("package", string.Empty),
                Number(reader.GetAttribute("versionCode", AndroidNamespace) ?? reader.GetAttribute("versionCode", string.Empty)),
                Number(reader.GetAttribute("versionCodeMajor", AndroidNamespace) ?? reader.GetAttribute("versionCodeMajor", string.Empty)),
                reader.GetAttribute("versionName", AndroidNamespace) ?? reader.GetAttribute("versionName", string.Empty) ?? "",
                reader.GetAttribute("split", string.Empty) ?? ""
            );
        }
        catch (Exception error) when (error is XmlException or InvalidDataException or DecoderFallbackException)
        {
            return null;
        }
    }

    private static AndroidPackageIdentity? ReadBinary(BinaryData data, CancellationToken token)
    {
        uint size = data.ReadUInt32(4);
        long cursor = data.ReadUInt16(2);
        if (cursor < 8 || cursor > size || size > data.Length)
        {
            return null;
        }
        BinaryData? strings = null;
        BinaryData? resources = null;
        while (cursor < size)
        {
            token.ThrowIfCancellationRequested();
            ushort kind = data.ReadUInt16(cursor);
            ushort header = data.ReadUInt16(cursor + 2);
            uint length = data.ReadUInt32(cursor + 4);
            if (header < 8 || length < header || cursor + length > size)
            {
                return null;
            }
            BinaryData chunk = data.Slice(cursor, length);
            switch (kind)
            {
                case 1:
                    strings = chunk;
                    break;
                case 0x0180:
                    resources = chunk.Slice(header, length - header);
                    break;
                case 0x0102 when strings is not null:
                    return ReadRoot(chunk, header, strings, resources, token);
            }
            cursor += length;
        }
        return null;
    }

    private static AndroidPackageIdentity? ReadRoot(BinaryData chunk, int header, BinaryData strings, BinaryData? resources, CancellationToken token)
    {
        // ResXMLTree_attrExt follows ResXMLTree_node, and attribute offsets are relative to that extension.
        if (header < 16 || chunk.Length < header + 20 || ReadString(strings, chunk.ReadUInt32(header + 4)) != "manifest")
        {
            return null;
        }
        int offset = chunk.ReadUInt16(header + 8);
        int stride = chunk.ReadUInt16(header + 10);
        int count = chunk.ReadUInt16(header + 12);
        if (offset < 20 || stride < 20 || header + offset + (long)count * stride > chunk.Length)
        {
            return null;
        }
        string? package = null;
        uint? version = null;
        uint? major = null;
        string versionName = "";
        string split = "";
        for (int index = 0; index < count; index++)
        {
            token.ThrowIfCancellationRequested();
            long position = header + offset + (long)index * stride;
            uint nameIndex = chunk.ReadUInt32(position + 4);
            string name = ReadString(strings, nameIndex);
            uint resource = resources is not null && nameIndex * 4L + 4 <= resources.Length ? resources.ReadUInt32(nameIndex * 4L) : 0;
            byte type = chunk.ReadByte(position + 15);
            uint value = chunk.ReadUInt32(position + 16);
            uint raw = chunk.ReadUInt32(position + 8);
            if (name == "package" && chunk.ReadUInt32(position) == uint.MaxValue)
            {
                package = ReadString(strings, type == 3 ? value : raw);
            }
            else if (name == "versionCode" || resource == 0x0101021B)
            {
                version = type is 0x10 or 0x11 ? value : Number(ReadString(strings, type == 3 ? value : raw));
            }
            else if (name == "versionName" || resource == 0x0101021C)
            {
                versionName = ReadString(strings, type == 3 ? value : raw);
            }
            else if (name == "split" && chunk.ReadUInt32(position) == uint.MaxValue)
            {
                split = ReadString(strings, type == 3 ? value : raw);
            }
            else if (name == "versionCodeMajor" || resource == 0x01010576)
            {
                major = type is 0x10 or 0x11 ? value : Number(ReadString(strings, type == 3 ? value : raw));
            }
        }
        return Create(package, version, major, versionName, split);
    }

    private static string ReadString(BinaryData pool, uint index)
    {
        uint count = pool.ReadUInt32(8);
        uint flags = pool.ReadUInt32(16);
        uint start = pool.ReadUInt32(20);
        if (index >= count || 28 + count * 4L > start || start > pool.Length)
        {
            throw new InvalidDataException("Android manifest string index or pool bounds are invalid.");
        }
        long offset = start + (long)pool.ReadUInt32(28 + index * 4L);
        if ((flags & 0x100) != 0)
        {
            _ = ReadUtf8Length(pool, ref offset);
            int bytes = ReadUtf8Length(pool, ref offset);
            if (pool.ReadByte(offset + bytes) != 0)
            {
                throw new InvalidDataException("Android manifest UTF-8 string is unterminated.");
            }
            return Utf8.GetString(pool.Slice(offset, bytes).ReadBytes());
        }
        uint length = pool.ReadUInt16(offset);
        offset += 2;
        if ((length & 0x8000) != 0)
        {
            length = ((length & 0x7FFF) << 16) | pool.ReadUInt16(offset);
            offset += 2;
        }
        long end = offset + length * 2L;
        if (pool.ReadUInt16(end) != 0)
        {
            throw new InvalidDataException("Android manifest UTF-16 string is unterminated.");
        }
        return Utf16.GetString(pool.Slice(offset, end - offset).ReadBytes());
    }

    private static int ReadUtf8Length(BinaryData pool, ref long offset)
    {
        int length = pool.ReadByte(offset++);
        return length < 0x80 ? length : ((length & 0x7F) << 8) | pool.ReadByte(offset++);
    }

    private static uint? Number(string? value)
    {
        if (value is null)
        {
            return null;
        }
        bool hex = value.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        return uint.TryParse(
            hex ? value.AsSpan(2) : value.AsSpan(),
            hex ? NumberStyles.HexNumber : NumberStyles.None,
            CultureInfo.InvariantCulture,
            out uint number
        )
            ? number
            : null;
    }

    private static AndroidPackageIdentity? Create(string? package, uint? version, uint? major, string versionName, string split)
    {
        if (
            string.IsNullOrEmpty(package)
            || version is null
            || package.Any(static part => !char.IsAsciiLetterOrDigit(part) && part is not ('.' or '_' or '-'))
        )
        {
            return null;
        }
        return new(package, ((ulong)(major ?? 0) << 32) | version.Value, versionName, split);
    }
}
