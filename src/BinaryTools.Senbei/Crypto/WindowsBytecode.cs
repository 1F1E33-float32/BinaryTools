namespace BinaryTools.Senbei;

internal static class WindowsBytecode
{
    /// <summary>Compiles the loader's AL-only instructions to a byte lookup table without executing machine code.</summary>
    internal static bool TryCompile(ReadOnlySpan<byte> program, Span<byte> table, out int operations)
    {
        operations = 0;
        for (int index = 0; index < table.Length; index++)
        {
            table[index] = (byte)index;
        }
        for (int cursor = 0; cursor < program.Length; )
        {
            byte opcode = program[cursor++];
            if (opcode == 0xC3)
            {
                return true;
            }
            if (opcode == 0x90)
            {
                continue;
            }
            if (cursor == program.Length || opcode is not (0x04 or 0x2C or 0x34 or 0xC0 or 0xFE))
            {
                break;
            }
            byte value = program[cursor++];
            if (opcode is 0xC0 or 0xFE)
            {
                if (value is not (0xC0 or 0xC8))
                {
                    return false;
                }
                bool second = value == 0xC8;
                if (opcode == 0xC0)
                {
                    if (cursor == program.Length)
                    {
                        break;
                    }
                    value = program[cursor++];
                    opcode = second ? (byte)0xC8 : (byte)0xC0;
                }
                else
                {
                    opcode = second ? (byte)0x2C : (byte)0x04;
                    value = 1;
                }
            }
            if (opcode is not (0x04 or 0x2C or 0x34 or 0xC0 or 0xC8))
            {
                return false;
            }
            operations++;
            for (int index = 0; index < table.Length; index++)
            {
                byte current = table[index];
                table[index] = opcode switch
                {
                    0x04 => unchecked((byte)(current + value)),
                    0x2C => unchecked((byte)(current - value)),
                    0x34 => (byte)(current ^ value),
                    0xC0 => WindowsPayloadCipher.Rotate(current, value),
                    _ => WindowsPayloadCipher.Rotate(current, -value),
                };
            }
        }
        return false;
    }

    internal static void Apply(Span<byte> bytes, ReadOnlySpan<byte> table, CancellationToken token)
    {
        for (int index = 0; index < bytes.Length; index++)
        {
            if ((index & 0xFFFF) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            bytes[index] = table[bytes[index]];
        }
    }
}
