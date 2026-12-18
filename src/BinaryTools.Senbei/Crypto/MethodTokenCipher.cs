namespace BinaryTools.Senbei;

internal static class MethodTokenCipher
{
    // Module 0x0C derives the key from the seed and reverses five permutations for each image.
    internal static uint Restore(uint value, uint count, uint key)
    {
        unchecked
        {
            uint mirror = 2 * count - 1;
            for (int round = 0; round < 5; round++)
            {
                if ((value & 1) != 0)
                {
                    value = mirror - value;
                }
                value >>= 1;
                if (value >= count)
                {
                    value = mirror - value;
                }
                value -= key;
                if (value > count)
                {
                    value += count;
                }
            }
        }
        return value;
    }
}
