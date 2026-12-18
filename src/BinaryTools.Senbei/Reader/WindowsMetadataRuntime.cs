using System.Buffers.Binary;
using System.Text;
using BinaryTools.IO;
using Iced.Intel;
using UnicornEngine;
using UnicornEngine.Const;
using Decoder = Iced.Intel.Decoder;

namespace BinaryTools.Senbei;

internal sealed partial class WindowsMetadataRuntime : IDisposable
{
    private const long Stack = 0x700000000000;
    private const long StackSize = 0x100000;
    private const long Return = Stack + StackSize;
    private const long Imports = Return + 0x1000;
    private const long Heap = 0x400000000000;
    private const long MaximumAllocation = 512 * 1024 * 1024;
    private readonly Unicorn _emulator = new(Common.UC_ARCH_X86, Common.UC_MODE_64);
    private readonly BinaryData _metadata;
    private readonly CancellationToken _cancellationToken;
    private readonly Dictionary<long, string> _imports = [];
    private readonly Dictionary<long, long> _allocations = [];
    private readonly Dictionary<long, FileHandle> _files = [];
    private readonly Dictionary<long, Mapping> _sections = [];
    private readonly HashSet<long> _views = [];
    private long _nextAllocation = Heap;
    private long _nextHandle = 0x100;
    private uint _lastError;
    private Exception? _callbackError;

    internal WindowsMetadataRuntime(
        BinaryData image,
        PeInspection pe,
        BinaryData metadata,
        Dictionary<ulong, string> imports,
        CancellationToken token
    )
    {
        _metadata = metadata;
        _cancellationToken = token;
        try
        {
            long header = image.ReadUInt32(0x3C);
            uint imageSize = image.ReadUInt32(header + 80);
            uint headers = image.ReadUInt32(header + 84);
            if (
                imageSize == 0
                || imageSize > MaximumAllocation
                || headers > image.Length
                || headers > imageSize
                || (pe.ImageBase & 0xFFF) != 0
                || pe.ImageBase > (ulong)long.MaxValue - imageSize
            )
            {
                throw new InvalidDataException("Windows metadata loader has invalid PE image/header sizes.");
            }
            _emulator.MemMap(checked((long)pe.ImageBase), Align(imageSize), Common.UC_PROT_ALL);
            Copy(image.Slice(0, headers), checked((long)pe.ImageBase));
            foreach (PeSection section in pe.Sections)
            {
                token.ThrowIfCancellationRequested();
                if ((ulong)section.VirtualAddress + Math.Max(section.FileSize, section.VirtualSize) > imageSize)
                {
                    throw new InvalidDataException($"Windows PE section '{section.Name}' exceeds SizeOfImage.");
                }
                Copy(image.Slice(section.FileOffset, section.FileSize), checked((long)(pe.ImageBase + section.VirtualAddress)));
            }
            _emulator.MemMap(Stack, StackSize + 0x1000, Common.UC_PROT_ALL);
            _emulator.MemMap(Imports, Align(imports.Count + 1), Common.UC_PROT_ALL);
            int index = 0;
            foreach ((ulong slot, string name) in imports)
            {
                long stub = Imports + index++;
                _emulator.MemWrite(stub, [0xC3]);
                Write64(checked((long)slot), stub);
                _imports.Add(stub, name);
            }
            _emulator.AddCodeHook(OnImport, Imports, Imports + imports.Count);
            _emulator.RegWrite(X86.UC_X86_REG_CR4, 0x600);
            InitializeProcessHeap(image, pe, imports);
            long teb = Allocate(0x2000);
            long tls = Allocate(4096);
            Write64(teb + 0x30, teb);
            Write64(teb + 0x58, tls);
            Write64(tls, Allocate(4096));
            _emulator.RegWrite(X86.UC_X86_REG_GS_BASE, teb);
            long? tlsDirectory = PeAddressMap.DirectoryOffset(image, pe, 9);
            if (tlsDirectory is not null && image.ReadUInt32(tlsDirectory.Value) != 0)
            {
                long tlsOffset =
                    PeAddressMap.FileOffset(pe, image, image.ReadUInt32(tlsDirectory.Value), 40)
                    ?? throw new InvalidDataException("Windows PE TLS directory exceeds the image.");
                ulong start = image.ReadUInt64(tlsOffset);
                ulong end = image.ReadUInt64(tlsOffset + 8);
                if (start < pe.ImageBase || end < start || end - pe.ImageBase > imageSize)
                {
                    throw new InvalidDataException("Windows PE TLS template has invalid virtual bounds.");
                }
                long length = checked((long)(end - start));
                long tlsData = Allocate(checked(length + image.ReadUInt32(tlsOffset + 32)));
                long source =
                    PeAddressMap.FileOffset(pe, image, checked((uint)(start - pe.ImageBase)), checked((uint)length))
                    ?? throw new InvalidDataException("Windows PE TLS template exceeds the image.");
                Copy(image.Slice(source, length), tlsData);
                Write64(tls, tlsData);
                Write32(checked((long)image.ReadUInt64(tlsOffset + 16)), 0);
            }
        }
        catch
        {
            _emulator.Close();
            throw;
        }
    }

    private void InitializeProcessHeap(BinaryData image, PeInspection pe, Dictionary<ulong, string> imports)
    {
        // CRT initialization caches GetProcessHeap in a native global before any malloc/free wrapper runs.
        foreach (PeSection section in pe.Sections.Where(static section => (section.Characteristics & 0x20000000) != 0))
        {
            for (long offset = 0; offset < section.FileSize; offset += 1024 * 1024)
            {
                _cancellationToken.ThrowIfCancellationRequested();
                byte[] code = image.Slice(section.FileOffset + offset, Math.Min(1024 * 1024 + 32, section.FileSize - offset)).ReadBytes();
                for (int index = 0; index + 6 < code.Length; index++)
                {
                    if (code[index] != 0xFF || code[index + 1] != 0x15)
                    {
                        continue;
                    }
                    ulong address = pe.ImageBase + section.VirtualAddress + (ulong)offset + (ulong)index;
                    Decoder decoder = Decoder.Create(64, new ByteArrayCodeReader(code, index, code.Length - index));
                    decoder.IP = address;
                    Instruction call = decoder.Decode();
                    if (!imports.TryGetValue(call.IPRelativeMemoryAddress, out string? name) || name != "GetProcessHeap")
                    {
                        continue;
                    }
                    Instruction store = decoder.Decode();
                    while (store.Mnemonic is Mnemonic.Test or Mnemonic.Cmp)
                    {
                        store = decoder.Decode();
                    }
                    if (store.Code == Code.Mov_rm64_r64 && store.IsIPRelativeMemoryOperand && store.Op1Register == Register.RAX)
                    {
                        Write64(checked((long)store.IPRelativeMemoryAddress), 1);
                    }
                }
            }
        }
    }

    internal byte[]? Run(ulong entry, Action<StageProgress>? progress)
    {
        long filename = Allocate(32);
        _emulator.MemWrite(filename, "global-metadata.dat\0"u8.ToArray());
        long stackPointer = Stack + StackSize - 0x28;
        Write64(stackPointer, Return);
        _emulator.RegWrite(X86.UC_X86_REG_RSP, stackPointer);
        _emulator.RegWrite(X86.UC_X86_REG_RCX, filename);
        using ProgressScope emulate = ProgressTracker.Begin("Emulate Senbei metadata loader", progress);
        using CancellationTokenRegistration cancellation = _cancellationToken.Register(_emulator.EmuStop);
        try
        {
            _cancellationToken.ThrowIfCancellationRequested();
            _emulator.EmuStart(checked((long)entry), Return, 60000000, 0);
            _cancellationToken.ThrowIfCancellationRequested();
            if (_callbackError is not null)
            {
                throw new InvalidDataException($"Windows metadata API failed: {_callbackError.Message}", _callbackError);
            }
            if (_emulator.RegRead(X86.UC_X86_REG_RIP) != Return)
            {
                throw new InvalidDataException("Windows metadata loader exceeded its execution time limit.");
            }
            long pointer = _emulator.RegRead(X86.UC_X86_REG_RAX);
            if (pointer == 0)
            {
                return null;
            }
            if (!_allocations.Any(allocation => pointer >= allocation.Key && pointer - allocation.Key <= allocation.Value - _metadata.Length))
            {
                throw new InvalidDataException($"Windows metadata result 0x{pointer:X} is outside the guest allocations.");
            }
            byte[] decoded = Read(pointer, checked((int)_metadata.Length));
            if (MetadataRestorer.Identify(BinaryData.FromBytes(decoded)) is null)
            {
                return null;
            }
            emulate.Complete();
            return decoded;
        }
        catch (UnicornEngineException error)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            throw new InvalidDataException(
                $"Windows metadata loader 0x{entry:X} failed at 0x{_emulator.RegRead(X86.UC_X86_REG_RIP):X}; RAX=0x{_emulator.RegRead(X86.UC_X86_REG_RAX):X}, RCX=0x{_emulator.RegRead(X86.UC_X86_REG_RCX):X}, R9=0x{_emulator.RegRead(X86.UC_X86_REG_R9):X}.",
                error
            );
        }
    }

    private void OnImport(Unicorn emulator, long address, int size, object context)
    {
        try
        {
            _cancellationToken.ThrowIfCancellationRequested();
            string name = _imports[address];
            long result = Invoke(name);
            emulator.RegWrite(X86.UC_X86_REG_RAX, result);
        }
        catch (Exception error)
        {
            // Managed exceptions must not cross the native callback boundary; rethrow after EmuStart returns.
            _callbackError = error;
            emulator.EmuStop();
        }
    }

    private uint Dword(int index) => unchecked((uint)Argument(index));

    private long Argument(int index) =>
        index switch
        {
            0 => _emulator.RegRead(X86.UC_X86_REG_RCX),
            1 => _emulator.RegRead(X86.UC_X86_REG_RDX),
            2 => _emulator.RegRead(X86.UC_X86_REG_R8),
            3 => _emulator.RegRead(X86.UC_X86_REG_R9),
            _ => Read64(_emulator.RegRead(X86.UC_X86_REG_RSP) + 0x28 + (index - 4) * 8),
        };

    private long Allocate(long length, int permissions = 3)
    {
        if (length < 0 || length > MaximumAllocation || _nextAllocation - Heap > MaximumAllocation - (long)Align(Math.Max(1, length)))
        {
            throw new InvalidDataException($"Windows metadata allocation length {length} exceeds the guest heap limit.");
        }
        long address = _nextAllocation;
        long size = checked((long)Align(Math.Max(1, length)));
        _emulator.MemMap(address, (ulong)size, permissions);
        _nextAllocation += size;
        _allocations.Add(address, length);
        return address;
    }

    private void Copy(BinaryData data, long address)
    {
        for (long offset = 0; offset < data.Length; offset += 1024 * 1024)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            _emulator.MemWrite(address + offset, data.Slice(offset, Math.Min(1024 * 1024, data.Length - offset)).ReadBytes());
        }
    }

    private byte[] Read(long address, int length)
    {
        if (length < 0 || length > MaximumAllocation)
        {
            throw new InvalidDataException($"Windows metadata API read length {length} exceeds the supported range.");
        }
        byte[] bytes = new byte[length];
        _emulator.MemRead(address, bytes);
        return bytes;
    }

    private long Read64(long address) => BinaryPrimitives.ReadInt64LittleEndian(Read(address, 8));

    private void Write64(long address, long value) => _emulator.MemWrite(address, BitConverter.GetBytes(value));

    private void Write32(long address, uint value) => _emulator.MemWrite(address, BitConverter.GetBytes(value));

    private static ulong Align(long value) => checked((ulong)((value + 0xFFF) & ~0xFFFL));

    private string ReadString(long address, bool wide)
    {
        List<byte> bytes = [];
        for (int index = 0; index < 32768; index++)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            byte[] value = Read(address + index * (wide ? 2 : 1), wide ? 2 : 1);
            if (value.All(static value => value == 0))
            {
                return (wide ? Encoding.Unicode : Encoding.UTF8).GetString([.. bytes]);
            }
            bytes.AddRange(value);
        }
        throw new InvalidDataException("Windows metadata API string exceeds the supported length.");
    }

    internal static Dictionary<ulong, string> ReadImports(BinaryData image, PeInspection pe, CancellationToken token)
    {
        Dictionary<ulong, string> result = [];
        long? directory = PeAddressMap.DirectoryOffset(image, pe, 1);
        if (directory is null || image.ReadUInt32(directory.Value) == 0)
        {
            return result;
        }
        uint size = image.ReadUInt32(directory.Value + 4);
        long table = Offset(image.ReadUInt32(directory.Value), size);
        for (long descriptor = table; descriptor + 20 <= table + size; descriptor += 20)
        {
            token.ThrowIfCancellationRequested();
            uint names = image.ReadUInt32(descriptor);
            uint slots = image.ReadUInt32(descriptor + 16);
            if (slots == 0)
            {
                return result;
            }
            for (uint index = 0; ; index += 8)
            {
                token.ThrowIfCancellationRequested();
                ulong value = image.ReadUInt64(Offset(checked((names == 0 ? slots : names) + index), 8));
                if (value == 0)
                {
                    break;
                }
                string name;
                if ((value & 0x8000000000000000) != 0)
                {
                    name = $"ordinal:{value & 0xFFFF}";
                }
                else
                {
                    if (value > uint.MaxValue - 2)
                    {
                        throw new InvalidDataException($"Windows PE import name RVA 0x{value:X} is invalid.");
                    }
                    long start = Offset(checked((uint)value + 2), 1);
                    BinaryDataReader reader = new(image.Slice(start, Math.Min(1024, image.Length - start)));
                    name = reader.ReadNullTerminatedUtf8();
                }
                _ = Offset(checked(slots + index), 8);
                result.Add(pe.ImageBase + slots + index, name);
            }
        }
        throw new InvalidDataException("Windows PE import descriptors are missing their terminator.");

        long Offset(uint rva, uint length) =>
            PeAddressMap.FileOffset(pe, image, rva, length)
            ?? throw new InvalidDataException($"Windows PE import range 0x{rva:X}+{length} exceeds the image.");
    }

    public void Dispose() => _emulator.Close();

    private sealed class FileHandle
    {
        internal long Position;
    }

    private sealed record Mapping(long Length, uint Protection);
}
