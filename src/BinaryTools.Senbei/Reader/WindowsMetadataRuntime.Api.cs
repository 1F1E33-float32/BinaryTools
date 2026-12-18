using System.Text;
using UnicornEngine.Const;

namespace BinaryTools.Senbei;

internal sealed partial class WindowsMetadataRuntime
{
    private long Invoke(string name)
    {
        switch (name)
        {
            case "CreateFileW":
            case "CreateFileA":
            {
                string path = ReadString(Argument(0), name.EndsWith('W')).Replace('/', '\\');
                string file = path[(path.LastIndexOf('\\') + 1)..];
                if (file != "global-metadata.dat")
                {
                    return Fail(2, -1);
                }
                if (Dword(4) != 3 || ((ulong)Argument(1) & 0x50000000) != 0)
                {
                    return Fail(5, -1);
                }
                long handle = _nextHandle++;
                _files.Add(handle, new());
                return handle;
            }
            case "GetFileSize":
                if (!_files.ContainsKey(Argument(0)))
                {
                    return Fail(6, uint.MaxValue);
                }
                if (Argument(1) != 0)
                {
                    Write32(Argument(1), checked((uint)(_metadata.Length >> 32)));
                }
                return (uint)_metadata.Length;
            case "GetFileSizeEx":
                if (!_files.ContainsKey(Argument(0)))
                {
                    return Fail(6);
                }
                Write64(Argument(1), _metadata.Length);
                return 1;
            case "ReadFile":
            {
                if (!_files.TryGetValue(Argument(0), out FileHandle? file))
                {
                    return Fail(6);
                }
                if (Argument(4) != 0)
                {
                    throw new NotSupportedException("Windows metadata overlapped ReadFile is unsupported.");
                }
                long length = Math.Min(Dword(2), Math.Max(0, _metadata.Length - file.Position));
                if (length != 0)
                {
                    Copy(_metadata.Slice(file.Position, length), Argument(1));
                }
                file.Position += length;
                if (Argument(3) != 0)
                {
                    Write32(Argument(3), (uint)length);
                }
                return 1;
            }
            case "SetFilePointerEx":
            {
                if (!_files.TryGetValue(Argument(0), out FileHandle? file))
                {
                    return Fail(6);
                }
                long origin = Dword(3) switch
                {
                    0 => 0,
                    1 => file.Position,
                    2 => _metadata.Length,
                    _ => throw new NotSupportedException("Windows metadata file seek origin is unsupported."),
                };
                long position = checked(origin + Argument(1));
                if (position < 0)
                {
                    return Fail(131);
                }
                file.Position = position;
                if (Argument(2) != 0)
                {
                    Write64(Argument(2), position);
                }
                return 1;
            }
            case "CreateFileMappingW":
            case "CreateFileMappingA":
            {
                if (!_files.ContainsKey(Argument(0)))
                {
                    return Fail(6);
                }
                ulong requested = ((ulong)Dword(3) << 32) | Dword(4);
                if (requested > (ulong)_metadata.Length)
                {
                    return Fail(87);
                }
                long length = (long)requested;
                if (length == 0)
                {
                    length = _metadata.Length;
                }
                if (length <= 0 || length > _metadata.Length)
                {
                    return Fail(87);
                }
                if (Dword(2) is not (2 or 8))
                {
                    return Fail(87);
                }
                long handle = _nextHandle++;
                _sections.Add(handle, new(length, Dword(2)));
                return handle;
            }
            case "MapViewOfFile":
            {
                if (!_sections.TryGetValue(Argument(0), out Mapping? section))
                {
                    return Fail(6);
                }
                ulong requestedOffset = ((ulong)Dword(2) << 32) | Dword(3);
                if (requestedOffset > (ulong)section.Length)
                {
                    return Fail(87);
                }
                long offset = (long)requestedOffset;
                long length = Argument(4) == 0 ? section.Length - offset : Argument(4);
                if ((offset & 0xFFFF) != 0 || length <= 0 || length > section.Length - offset)
                {
                    return Fail(87);
                }
                uint access = Dword(1);
                bool writable = access is 1 or 2 or 6;
                if (access is not (1 or 2 or 4 or 6) || (writable && section.Protection == 2) || (access is 2 or 6 && section.Protection != 4))
                {
                    return Fail(5);
                }
                long address = Allocate(length, Common.UC_PROT_READ | (writable ? Common.UC_PROT_WRITE : 0));
                Copy(_metadata.Slice(offset, length), address);
                _views.Add(address);
                return address;
            }
            case "UnmapViewOfFile":
                if (!_views.Remove(Argument(0)))
                {
                    return Fail(487);
                }
                Release(Argument(0));
                return 1;
            case "CloseHandle":
                return _files.Remove(Argument(0)) || _sections.Remove(Argument(0)) ? 1 : Fail(6);
            case "GetLastError":
                return _lastError;
            case "SetLastError":
                _lastError = Dword(0);
                return 0;
            case "GetProcessHeap":
                return 1;
            case "HeapAlloc":
                return Argument(0) == 1 ? Allocate(Argument(2)) : Fail(6);
            case "HeapFree":
                if (Argument(0) != 1)
                {
                    return Fail(6);
                }
                if (Argument(2) != 0)
                {
                    Release(Argument(2));
                }
                return 1;
            case "HeapSize":
                return _allocations.TryGetValue(Argument(2), out long allocationLength) ? allocationLength : Fail(87, -1);
            case "GetModuleFileNameW":
            case "GetModuleFileNameA":
                return WriteApiString(@"C:\GameAssembly.dll", Argument(1), checked((int)Argument(2)), name.EndsWith('W'));
            case "MultiByteToWideChar":
            {
                if (Argument(0) is not (0 or 65001))
                {
                    throw new NotSupportedException($"Windows metadata code page {Argument(0)} is unsupported.");
                }
                bool terminated = (int)Argument(3) == -1;
                string text = terminated
                    ? ReadString(Argument(2), false) + '\0'
                    : Encoding.UTF8.GetString(Read(Argument(2), checked((int)Argument(3))));
                if (Argument(5) == 0)
                {
                    return text.Length;
                }
                if (text.Length > Argument(5))
                {
                    return Fail(122);
                }
                _emulator.MemWrite(Argument(4), Encoding.Unicode.GetBytes(text));
                return text.Length;
            }
            case "WideCharToMultiByte":
            {
                if (Argument(0) is not (0 or 65001))
                {
                    throw new NotSupportedException($"Windows metadata code page {Argument(0)} is unsupported.");
                }
                bool terminated = (int)Argument(3) == -1;
                string text = terminated
                    ? ReadString(Argument(2), true) + '\0'
                    : Encoding.Unicode.GetString(Read(Argument(2), checked((int)Argument(3) * 2)));
                byte[] bytes = Encoding.UTF8.GetBytes(text);
                if (Argument(5) == 0)
                {
                    return bytes.Length;
                }
                if (bytes.Length > Argument(5))
                {
                    return Fail(122);
                }
                _emulator.MemWrite(Argument(4), bytes);
                return bytes.Length;
            }
            default:
                throw new NotSupportedException($"Windows metadata API '{name}' is unsupported.");
        }
    }

    private long Fail(uint error, long result = 0)
    {
        _lastError = error;
        return result;
    }

    private void Release(long address)
    {
        if (!_allocations.Remove(address, out long length))
        {
            throw new InvalidDataException($"Windows metadata freed unknown allocation 0x{address:X}.");
        }
        _emulator.MemUnmap(address, Align(Math.Max(1, length)));
    }

    private int WriteApiString(string text, long address, int capacity, bool wide)
    {
        if (capacity <= 0)
        {
            return checked((int)Fail(122));
        }
        string value = text[..Math.Min(text.Length, capacity - 1)] + '\0';
        _emulator.MemWrite(address, (wide ? Encoding.Unicode : Encoding.UTF8).GetBytes(value));
        if (text.Length >= capacity)
        {
            _lastError = 122;
            return capacity;
        }
        return text.Length;
    }
}
