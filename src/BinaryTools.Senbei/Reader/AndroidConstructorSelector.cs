using System.Numerics;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class AndroidConstructorSelector
{
    private const uint ReturnInstruction = 0xD65F03C0;
    private const uint RegisterBranchMask = 0xFFFFFC1F;

    internal static IReadOnlyList<ulong> FindCallbacks(
        AndroidModule module,
        BinaryData image,
        ElfOutputLayout layout,
        int maximum,
        CancellationToken token
    )
    {
        if (module.EntryPoint == 0)
        {
            throw new InvalidDataException("Android constructor module 0x98 has no descriptor entry point.");
        }
        List<ulong>? accepted = null;
        foreach (long function in FindSelectors(module.Image.Span, module.EntryPoint, token))
        {
            token.ThrowIfCancellationRequested();
            List<ulong>? calls = new Selector(module.Image, image, layout, maximum, token).Run(function);
            if (calls is null)
            {
                continue;
            }
            if (accepted is not null)
            {
                throw new InvalidDataException("Android constructor module 0x98 reaches more than one validated selector.");
            }
            accepted = calls;
        }
        return accepted ?? throw new InvalidDataException("Android constructor module 0x98 has no validated selector.");
    }

    internal static bool IsBootstrap(BinaryData image, ElfOutputLayout layout, ulong address)
    {
        if (GetFileOffset(layout, address, 0x84) is not long offset)
        {
            return false;
        }
        Span<byte> bytes = stackalloc byte[0x84];
        image.ReadExactly(offset, bytes);
        // The Stage 1 wrapper saves and restores all general registers around one direct call.
        for (int pair = 0; pair < 15; pair++)
        {
            uint first = (uint)pair * 2 + 1;
            uint save = 0xA9BF03E0 | ((first + 1) << 10) | first;
            uint restore = 0xA8C103E0 | ((first + 1) << 10) | first;
            if (Endian.ReadUInt32(bytes[(pair * 4)..]) != save || Endian.ReadUInt32(bytes[(0x44 + (14 - pair) * 4)..]) != restore)
            {
                return false;
            }
        }
        uint branch = Endian.ReadUInt32(bytes[0x40..]);
        long target = Branch((long)address + 0x40, branch, 26, 0);
        return Endian.ReadUInt32(bytes[0x3C..]) == 0x910003E0
            && (branch & 0xFC000000) == 0x94000000
            && target >= 0
            && IsExecutable(layout, (ulong)target)
            && Endian.ReadUInt32(bytes[0x80..]) == ReturnInstruction;
    }

    internal static uint ReadCallback(BinaryData image, ElfOutputLayout layout, ulong address)
    {
        if ((address & 3) != 0 || GetFileOffset(layout, address, 4, executable: true) is not long offset)
        {
            throw new InvalidDataException($"ELF constructor address 0x{address:X} is outside file-backed executable segments.");
        }
        return image.ReadUInt32(offset);
    }

    private static bool IsExecutable(ElfOutputLayout layout, ulong address) =>
        (address & 3) == 0 && GetFileOffset(layout, address, 4, executable: true) is not null;

    private static long? GetFileOffset(ElfOutputLayout layout, ulong address, int size, bool executable = false)
    {
        foreach (ElfLoadSegment segment in layout.Segments)
        {
            if (address < segment.Address || (executable && (segment.Flags & 1) == 0) || segment.FileSize < size)
            {
                continue;
            }
            ulong relative = address - segment.Address;
            if (relative <= (ulong)(segment.FileSize - size))
            {
                return segment.FileOffset + (long)relative;
            }
        }
        return null;
    }

    private static SortedSet<long> FindSelectors(ReadOnlySpan<byte> module, uint entry, CancellationToken token)
    {
        Stack<long> functions = new();
        functions.Push(entry);
        HashSet<long> visitedFunctions = [];
        SortedSet<long> selectors = [];
        int remaining = 100_000;
        while (functions.TryPop(out long function))
        {
            if (!visitedFunctions.Add(function))
            {
                continue;
            }
            Stack<long> pending = new();
            pending.Push(function);
            HashSet<long> visited = [];
            while (pending.TryPop(out long pc))
            {
                token.ThrowIfCancellationRequested();
                if (!visited.Add(pc))
                {
                    continue;
                }
                if (--remaining < 0 || pc < 0 || pc > module.Length - 4 || (pc & 3) != 0)
                {
                    throw new InvalidDataException("Android constructor module control flow leaves the image or exceeds its analysis budget.");
                }
                uint instruction = Endian.ReadUInt32(module[(int)pc..]);
                if ((instruction & 0x7C000000) == 0x14000000)
                {
                    long target = Branch(pc, instruction, 26, 0);
                    if ((instruction & 0x80000000) == 0)
                    {
                        pending.Push(target);
                        continue;
                    }
                    functions.Push(target);
                }
                else if ((instruction & 0xFF000010) == 0x54000000 || (instruction & 0x7E000000) == 0x34000000)
                {
                    pending.Push(Branch(pc, instruction, 19, 5));
                }
                else if ((instruction & 0x7E000000) == 0x36000000)
                {
                    pending.Push(Branch(pc, instruction, 14, 5));
                }
                else if ((instruction & RegisterBranchMask) == 0xD63F0000)
                {
                    selectors.Add(function);
                }
                else if ((instruction & RegisterBranchMask) is 0xD61F0000 or 0xD65F0000 || instruction == 0)
                {
                    continue;
                }
                pending.Push(pc + 4);
            }
        }
        return selectors;
    }

    private static long Branch(long pc, uint instruction, int bits, int shift)
    {
        int sign = 32 - bits;
        return pc + (((int)((instruction >> shift) << sign) >> sign) * 4L);
    }

    private static ulong Mask(int bits) => ulong.MaxValue >> (64 - bits);

    private sealed class Selector
    {
        private const ulong Runtime = 1UL << 32;
        private const ulong ImageBase = 2UL << 32;
        private const ulong StackBase = 3UL << 32;
        private const int StackSize = 0x10000;
        private const ulong ReturnAddress = ulong.MaxValue - 3;

        private readonly ReadOnlyMemory<byte> _module;
        private readonly BinaryData _image;
        private readonly ElfOutputLayout _layout;
        private readonly int _maximum;
        private readonly CancellationToken _token;
        private readonly ulong?[] _registers = new ulong?[31];
        private readonly byte?[] _stack = new byte?[StackSize];
        private readonly List<ulong> _calls = [];
        private ulong _sp = StackBase + StackSize;
        private (bool Negative, bool Zero, bool Carry, bool Overflow)? _flags;
        private bool _baseRead;

        internal Selector(ReadOnlyMemory<byte> module, BinaryData image, ElfOutputLayout layout, int maximum, CancellationToken token)
        {
            _module = module;
            _image = image;
            _layout = layout;
            _maximum = maximum;
            _token = token;
            _registers[0] = Runtime;
            _registers[30] = ReturnAddress;
        }

        internal List<ulong>? Run(long start)
        {
            try
            {
                long pc = start;
                int budget = (int)Math.Min(1_000_000, ((long)_maximum + 1) * 256 + 1024);
                for (int step = 0; step < budget; step++)
                {
                    _token.ThrowIfCancellationRequested();
                    Require(pc >= 0 && pc <= _module.Length - 4 && (pc & 3) == 0);
                    uint word = Endian.ReadUInt32(_module.Span[(int)pc..]);
                    int rd = (int)(word & 31);
                    int rn = (int)((word >> 5) & 31);
                    int width = (word & 0x80000000) != 0 ? 64 : 32;
                    long next = pc + 4;
                    if ((word & RegisterBranchMask) == 0xD65F0000)
                    {
                        return Register(rn) == ReturnAddress && _sp == StackBase + StackSize && _baseRead && _calls.Count != 0 && Register(0) == 1
                            ? _calls
                            : null;
                    }
                    if ((word & RegisterBranchMask) == 0xD63F0000)
                    {
                        ulong address = Register(rn);
                        Require(address >= ImageBase && _calls.Count < _maximum && IsExecutable(_layout, address - ImageBase));
                        _calls.Add(address - ImageBase);
                        Array.Clear(_registers, 0, 19);
                        _registers[30] = (ulong)next;
                        _flags = null;
                    }
                    else if ((word & 0xFC000000) == 0x14000000)
                    {
                        next = Branch(pc, word, 26, 0);
                    }
                    else if ((word & 0xFF000010) == 0x54000000)
                    {
                        if (Condition(word & 15))
                        {
                            next = Branch(pc, word, 19, 5);
                        }
                    }
                    else if ((word & 0x7E000000) == 0x34000000)
                    {
                        if (((Register(rd) & Mask(width)) != 0) == ((word & 0x01000000) != 0))
                        {
                            next = Branch(pc, word, 19, 5);
                        }
                    }
                    else if ((word & 0x9F000000) == 0x90000000)
                    {
                        long address = AndroidSymbolSeed.PageAddress(word, pc);
                        Require(address >= 0);
                        Set(rd, (ulong)address, 64);
                    }
                    else
                    {
                        Evaluate(word, rd, rn, width);
                    }
                    pc = next;
                }
            }
            catch (InvalidInstructionException)
            {
                return null;
            }
            return null;
        }

        private void Evaluate(uint word, int rd, int rn, int width)
        {
            if ((word & 0x1F800000) == 0x12800000)
            {
                int shift = (int)((word >> 21) & 3) * 16;
                Require(shift < width);
                ulong immediate = (ulong)((word >> 5) & 0xFFFF) << shift;
                ulong value = ((word >> 29) & 3) switch
                {
                    0 => ~immediate,
                    2 => immediate,
                    3 => (Register(rd) & ~(0xFFFFUL << shift)) | immediate,
                    _ => throw new InvalidInstructionException(),
                };
                Set(rd, value, width);
            }
            else if ((word & 0x1F000000) == 0x11000000 || (word & 0x1F200000) == 0x0B000000)
            {
                bool immediate = (word & 0x1F000000) == 0x11000000;
                ulong left = Register(rn, immediate) & Mask(width);
                ulong right = immediate ? (ulong)((word >> 10) & 0xFFF) << ((word & (1 << 22)) == 0 ? 0 : 12) : Shifted(word, width) & Mask(width);
                bool subtract = (word & (1 << 30)) != 0;
                bool flags = (word & (1 << 29)) != 0;
                ulong value = unchecked(subtract ? left - right : left + right) & Mask(width);
                if (flags)
                {
                    ulong sign = 1UL << (width - 1);
                    bool carry = subtract ? left >= right : (UInt128)left + right > Mask(width);
                    ulong changed = left ^ right;
                    bool overflow = ((subtract ? changed : ~changed) & (left ^ value) & sign) != 0;
                    _flags = ((value & sign) != 0, value == 0, carry, overflow);
                }
                Set(rd, value, width, immediate && !flags);
            }
            else if ((word & 0x1F800000) == 0x12000000 || (word & 0x1F200000) == 0x0A000000)
            {
                ulong left = Register(rn);
                ulong right = (word & 0x1F800000) == 0x12000000 ? LogicalImmediate(word, width) : Shifted(word, width);
                ulong value = ((word >> 29) & 3) switch
                {
                    0 => left & right,
                    1 => left | right,
                    2 => left ^ right,
                    _ => throw new InvalidInstructionException(),
                };
                Set(rd, value, width);
            }
            else if ((word & 0x7F800000) == 0x53000000)
            {
                int rotate = (int)((word >> 16) & 63);
                int end = (int)((word >> 10) & 63);
                Require(rotate < width && end < width && (int)((word >> 22) & 1) == width / 64);
                ulong source = Register(rn) & Mask(width);
                ulong value = rotate <= end ? (source >> rotate) & Mask(end - rotate + 1) : (source & Mask(end + 1)) << (width - rotate);
                Set(rd, value, width);
            }
            else if ((word & 0x3F000000) == 0x39000000)
            {
                int size = 1 << (int)(word >> 30);
                ulong displacement = ((word >> 10) & 0xFFF) * (ulong)size;
                ulong basis = Register(rn, stackPointer: true);
                Require(basis <= ulong.MaxValue - displacement);
                ulong address = basis + displacement;
                switch ((word >> 22) & 3)
                {
                    case 0:
                        Write(address, size, Register(rd));
                        break;
                    case 1:
                        Set(rd, Read(address, size), size == 8 ? 64 : 32);
                        break;
                    default:
                        throw new InvalidInstructionException();
                }
            }
            else
            {
                throw new InvalidInstructionException();
            }
        }

        private ulong Read(ulong address, int size)
        {
            if (address == Runtime + 8 && size == 8)
            {
                _baseRead = true;
                return ImageBase;
            }
            Span<byte> data = stackalloc byte[8];
            data.Clear();
            if (address >= StackBase)
            {
                int offset = StackOffset(address, size);
                for (int index = 0; index < size; index++)
                {
                    data[index] = _stack[offset + index] ?? throw new InvalidInstructionException();
                }
            }
            else if (address >= ImageBase)
            {
                long offset = GetFileOffset(_layout, address - ImageBase, size) ?? throw new InvalidInstructionException();
                _image.ReadExactly(offset, data[..size]);
            }
            else
            {
                Require(size <= _module.Length && address <= (ulong)(_module.Length - size));
                _module.Span.Slice((int)address, size).CopyTo(data);
            }
            return Endian.ReadUInt64(data);
        }

        private void Write(ulong address, int size, ulong value)
        {
            int offset = StackOffset(address, size);
            for (int index = 0; index < size; index++)
            {
                _stack[offset + index] = (byte)(value >> (index * 8));
            }
        }

        private static int StackOffset(ulong address, int size)
        {
            Require(address >= StackBase && address - StackBase <= (ulong)(StackSize - size));
            return (int)(address - StackBase);
        }

        private ulong Register(int index, bool stackPointer = false) =>
            index == 31 ? (stackPointer ? _sp : 0) : _registers[index] ?? throw new InvalidInstructionException();

        private void Set(int index, ulong value, int width, bool stackPointer = false)
        {
            if (index != 31)
            {
                _registers[index] = value & Mask(width);
            }
            else if (stackPointer)
            {
                _sp = value & Mask(width);
            }
        }

        private ulong Shifted(uint instruction, int width)
        {
            int shift = (int)((instruction >> 10) & 63);
            Require(((instruction >> 22) & 3) == 0 && shift < width);
            return Register((int)((instruction >> 16) & 31)) << shift;
        }

        private bool Condition(uint condition)
        {
            (bool negative, bool zero, bool carry, bool overflow) = _flags ?? throw new InvalidInstructionException();
            bool matches = (condition >> 1) switch
            {
                0 => zero,
                1 => carry,
                2 => negative,
                3 => overflow,
                4 => carry && !zero,
                5 => negative == overflow,
                6 => negative == overflow && !zero,
                _ => true,
            };
            return (condition >> 1) == 7 || matches != ((condition & 1) != 0);
        }

        private static ulong LogicalImmediate(uint instruction, int width)
        {
            uint n = (instruction >> 22) & 1;
            uint imms = (instruction >> 10) & 63;
            int length = BitOperations.Log2((n << 6) | (~imms & 63));
            Require(length >= 1 && (width == 64 || n == 0));
            int size = 1 << length;
            int ones = (int)(imms & (uint)(size - 1)) + 1;
            Require(ones != size && size <= width);
            int rotate = (int)((instruction >> 16) & (uint)(size - 1));
            ulong value = Mask(ones);
            ulong element = rotate == 0 ? value : ((value >> rotate) | (value << (size - rotate))) & Mask(size);
            ulong result = 0;
            for (int index = 0; index < width; index += size)
            {
                result |= element << index;
            }
            return result;
        }

        private static void Require(bool condition)
        {
            if (!condition)
            {
                throw new InvalidInstructionException();
            }
        }

        private sealed class InvalidInstructionException : Exception;
    }
}
