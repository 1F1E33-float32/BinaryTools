using Iced.Intel;

namespace BinaryTools.IO;

/// <summary>Decodes x64 instructions and evaluates bounded Windows x64 expressions with caller-provided memory and call handling; null call results remain unknown.</summary>
public sealed class X64ValueReader(Func<ulong, int, ulong> readMemory, Func<ulong, IReadOnlyDictionary<Register, ulong>, ulong?> evaluateCall)
{
    /// <summary>Decodes instructions from a method body at its original virtual address.</summary>
    public static Instruction[] Decode(byte[] body, ulong address, CancellationToken cancellationToken = default)
    {
        Decoder decoder = Decoder.Create(64, new ByteArrayCodeReader(body));
        decoder.IP = address;
        List<Instruction> instructions = [];
        while (decoder.IP < address + (ulong)body.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            decoder.Decode(out Instruction instruction);
            if (instruction.IsInvalid)
            {
                break;
            }
            instructions.Add(instruction);
        }
        return [.. instructions];
    }

    /// <summary>Evaluates supported x64 operations in private register and memory state. Input code is never executed.</summary>
    public ulong Evaluate(
        Instruction[] instructions,
        ulong firstArgument,
        ulong secondArgument,
        ulong thirdArgument,
        IReadOnlyDictionary<ulong, ulong> initialMemory,
        CancellationToken cancellationToken
    )
    {
        if (instructions.Length == 0)
        {
            throw new InvalidDataException("The x64 expression has no instructions.");
        }
        Dictionary<ulong, Instruction> code = instructions.ToDictionary(static instruction => instruction.IP);
        Dictionary<Register, ulong> registers = [];
        Dictionary<ulong, ulong?> memory = initialMemory.ToDictionary(static pair => pair.Key, static pair => (ulong?)pair.Value);
        registers[Register.RCX] = firstArgument;
        registers[Register.RDX] = secondArgument;
        registers[Register.R8] = thirdArgument;
        registers[Register.RSP] = 0x100000000000;
        bool? zero = null;
        bool? carry = null;
        ulong ip = instructions[0].IP;
        for (int step = 0; step < 4096; step++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!code.TryGetValue(ip, out Instruction instruction))
            {
                throw new InvalidDataException($"x64 expression branches outside its body at 0x{ip:X}.");
            }
            ip = instruction.NextIP;
            switch (instruction.Mnemonic)
            {
                case Mnemonic.Mov:
                case Mnemonic.Movzx:
                    Write(0, ReadValue(1));
                    break;
                case Mnemonic.Movsxd:
                    Write(0, unchecked((ulong)(long)(int)Read(1)));
                    break;
                case Mnemonic.Lea:
                    Write(0, Address());
                    break;
                case Mnemonic.Push:
                    ulong? pushed =
                        instruction.Op0Kind == OpKind.Register
                            ? registers.TryGetValue(instruction.Op0Register.GetFullRegister(), out ulong saved)
                                ? saved
                                : null
                            : Read(0);
                    registers[Register.RSP] -= 8;
                    memory[registers[Register.RSP]] = pushed;
                    break;
                case Mnemonic.Pop:
                    if (memory[registers[Register.RSP]] is ulong restored)
                    {
                        Write(0, restored);
                    }
                    else
                    {
                        registers.Remove(instruction.Op0Register.GetFullRegister());
                    }
                    registers[Register.RSP] += 8;
                    break;
                case Mnemonic.Add:
                case Mnemonic.Sub:
                    ulong first = Read(0);
                    ulong second = Read(1);
                    ulong result = instruction.Mnemonic == Mnemonic.Add ? unchecked(first + second) : unchecked(first - second);
                    Write(0, result);
                    zero = Read(0) == 0;
                    carry = instruction.Mnemonic == Mnemonic.Add ? Read(0) < first : first < second;
                    break;
                case Mnemonic.Shr:
                    int shift = (int)Read(1) & (instruction.Op0Register.GetSize() == 8 ? 63 : 31);
                    if (shift != 0)
                    {
                        ulong shifted = Read(0);
                        Write(0, shifted >> shift);
                        zero = Read(0) == 0;
                        carry = ((shifted >> (shift - 1)) & 1) != 0;
                    }
                    break;
                case Mnemonic.Xor:
                    Write(
                        0,
                        instruction.Op0Kind == OpKind.Register
                        && instruction.Op1Kind == OpKind.Register
                        && instruction.Op0Register == instruction.Op1Register
                            ? 0
                            : Read(0) ^ Read(1)
                    );
                    zero = Read(0) == 0;
                    carry = false;
                    break;
                case Mnemonic.Cmp:
                    ulong left = Read(0);
                    ulong right = Read(1);
                    zero = left == right;
                    carry = left < right;
                    break;
                case Mnemonic.Test:
                    zero = (Read(0) & Read(1)) == 0;
                    carry = false;
                    break;
                case Mnemonic.Sete:
                    Write(0, Flag(zero) ? 1UL : 0);
                    break;
                case Mnemonic.Setne:
                    Write(0, Flag(zero) ? 0 : 1UL);
                    break;
                case Mnemonic.Cmove:
                case Mnemonic.Cmovne:
                    if (instruction.Mnemonic == Mnemonic.Cmove ? Flag(zero) : !Flag(zero))
                    {
                        Write(0, Read(1));
                    }
                    break;
                case Mnemonic.Je:
                case Mnemonic.Jne:
                case Mnemonic.Ja:
                case Mnemonic.Jbe:
                    bool branch = instruction.Mnemonic switch
                    {
                        Mnemonic.Je => Flag(zero),
                        Mnemonic.Jne => !Flag(zero),
                        Mnemonic.Ja => !Flag(carry) && !Flag(zero),
                        _ => Flag(carry) || Flag(zero),
                    };
                    if (branch)
                    {
                        ip = instruction.NearBranchTarget;
                    }
                    break;
                case Mnemonic.Jmp:
                    ip = instruction.Op0Kind == OpKind.Register ? Read(0) : instruction.NearBranchTarget;
                    break;
                case Mnemonic.Call:
                    ulong? returned = evaluateCall(instruction.NearBranchTarget, registers);
                    foreach (Register register in new[] { Register.RCX, Register.RDX, Register.R8, Register.R9, Register.R10, Register.R11 })
                    {
                        registers.Remove(register);
                    }
                    registers.Remove(Register.RAX);
                    if (returned is ulong known)
                    {
                        registers[Register.RAX] = known;
                    }
                    zero = null;
                    carry = null;
                    break;
                case Mnemonic.Ret:
                    return Get(Register.RAX);
                case Mnemonic.Nop:
                    break;
                default:
                    throw new NotSupportedException($"x64 expression has unsupported instruction {instruction.Mnemonic} at 0x{instruction.IP:X}.");
            }

            ulong Address() =>
                instruction.IsIPRelativeMemoryOperand
                    ? instruction.IPRelativeMemoryAddress
                    : unchecked(
                        Get(instruction.MemoryBase)
                        + Get(instruction.MemoryIndex) * (ulong)instruction.MemoryIndexScale
                        + instruction.MemoryDisplacement64
                    );

            ulong Read(int operand) =>
                ReadValue(operand) ?? throw new InvalidDataException($"x64 expression reads an unknown operand at 0x{instruction.IP:X}.");

            ulong? ReadValue(int operand) =>
                instruction.GetOpKind(operand) switch
                {
                    OpKind.Register => registers.TryGetValue(instruction.GetOpRegister(operand).GetFullRegister(), out ulong value)
                        ? value & Mask(instruction.GetOpRegister(operand).GetSize())
                        : null,
                    OpKind.Memory => ReadAt(Address(), instruction.MemorySize.GetSize()),
                    _ => instruction.GetImmediate(operand),
                };

            ulong? ReadAt(ulong address, int size)
            {
                if (memory.TryGetValue(address, out ulong? stored))
                {
                    return stored & Mask(size);
                }
                return readMemory(address, size);
            }

            void Write(int operand, ulong? value)
            {
                if (instruction.GetOpKind(operand) == OpKind.Memory)
                {
                    memory[Address()] = value;
                    return;
                }
                Register register = instruction.GetOpRegister(operand);
                Register full = register.GetFullRegister();
                int size = register.GetSize();
                if (value is null)
                {
                    registers.Remove(full);
                    return;
                }
                registers[full] = size >= 4 ? value.Value & Mask(size) : (Get(full) & ~Mask(size)) | (value.Value & Mask(size));
            }
        }
        throw new InvalidDataException("x64 expression exceeded the instruction limit.");

        ulong Get(Register register) =>
            register == Register.None ? 0
            : registers.TryGetValue(register.GetFullRegister(), out ulong value) ? value
            : throw new InvalidDataException($"x64 expression reads unknown register {register} near 0x{ip:X}.");

        bool Flag(bool? value) => value ?? throw new InvalidDataException($"x64 expression reads an unknown condition flag near 0x{ip:X}.");
    }

    private static ulong Mask(int size) => size == 8 ? ulong.MaxValue : (1UL << (size * 8)) - 1;
}
