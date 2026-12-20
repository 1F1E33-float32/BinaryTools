namespace BinaryTools.ACEWindows;

internal sealed class AplibReader(byte[] data)
{
    private int _position;
    private byte _tag;

    private byte Byte() => _position < data.Length ? data[_position++] : throw new InvalidDataException("ACE aPLib stream is truncated.");

    private int Bit()
    {
        int carry = _tag >> 7;
        _tag = (byte)(_tag << 1);
        if (_tag == 0)
        {
            byte value = Byte();
            carry = value >> 7;
            _tag = (byte)((value << 1) | 1);
        }
        return carry;
    }

    private int Gamma()
    {
        int value = 1;
        do
        {
            int bit = Bit();
            if (value > (int.MaxValue - bit) / 2)
            {
                throw new InvalidDataException("ACE aPLib gamma code overflows.");
            }
            value = (value * 2) + bit;
        } while (Bit() != 0);
        return value;
    }

    internal static byte[] Decode(byte[] data, uint size, CancellationToken token)
    {
        if (size == 0 || size > Array.MaxLength)
        {
            throw new InvalidDataException("ACE aPLib output size is invalid.");
        }
        AplibReader input = new(data);
        byte[] output = new byte[size];
        output[0] = input.Byte();
        int position = 1;
        int lwm = 2;
        int last = 0;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            if (input.Bit() == 0)
            {
                if (position == output.Length)
                {
                    throw new InvalidDataException("ACE aPLib literal exceeds the output.");
                }
                output[position++] = input.Byte();
                lwm = 2;
            }
            else if (input.Bit() == 0)
            {
                int offset = input.Gamma() - lwm;
                lwm = 1;
                if (offset < 0)
                {
                    throw new InvalidDataException("ACE aPLib match code is invalid.");
                }
                if (offset == 0)
                {
                    Copy(last, input.Gamma());
                }
                else
                {
                    if (offset > 0x00ffffff)
                    {
                        throw new InvalidDataException("ACE aPLib offset overflows.");
                    }
                    offset = ((offset - 1) << 8) | input.Byte();
                    long count = input.Gamma() + (offset < 128 ? 2L : 0) + (offset >= 1280 ? 1 : 0) + (offset >= 32000 ? 1 : 0);
                    Copy(offset, count);
                    last = offset;
                }
            }
            else if (input.Bit() == 0)
            {
                byte value = input.Byte();
                int offset = value >> 1;
                if (offset == 0)
                {
                    break;
                }
                Copy(offset, 2 + (value & 1));
                last = offset;
                lwm = 1;
            }
            else
            {
                int offset = 0;
                for (int i = 0; i < 4; i++)
                {
                    offset = (offset * 2) + input.Bit();
                }
                if (offset > position || position == output.Length)
                {
                    throw new InvalidDataException("ACE aPLib short match exceeds its dictionary or output.");
                }
                output[position] = offset == 0 ? (byte)0 : output[position - offset];
                position++;
                lwm = 2;
            }
        }
        if (position != output.Length || input._position != data.Length)
        {
            throw new InvalidDataException("ACE aPLib stream extent or declared length mismatch.");
        }
        return output;

        void Copy(int offset, long count)
        {
            if (offset == 0 || offset > position || count > output.Length - position)
            {
                throw new InvalidDataException("ACE aPLib match exceeds its dictionary or output.");
            }
            for (long i = 0; i < count; i++)
            {
                if ((i & 0xffff) == 0)
                {
                    token.ThrowIfCancellationRequested();
                }
                output[position] = output[position - offset];
                position++;
            }
        }
    }
}
