using Iced.Intel;
using Xunit;

namespace BinaryTools.IO.Tests;

public sealed class X64ValueReaderTests
{
    [Fact]
    public void UnknownRegistersAndClobberedCallArgumentsDoNotBecomeZero()
    {
        X64ValueReader reader = new(static (_, _) => throw new InvalidOperationException(), static (_, _) => 0);
        foreach (string code in new[] { "4889D8C3", "E8000000004889C8C3" })
        {
            InvalidDataException error = Assert.Throws<InvalidDataException>(() =>
                reader.Evaluate(X64ValueReader.Decode(Convert.FromHexString(code), 0x1000), 0, 0, 0, new Dictionary<ulong, ulong>(), default)
            );
            Assert.Contains("unknown register", error.Message);
        }
    }

    [Fact]
    public void SavingUnknownCalleeRegistersDoesNotPreventIndependentEvaluation()
    {
        // PUSH RBP; MOV RBP,RSP; XOR EAX,EAX; POP RBP; RET.
        X64ValueReader reader = new(static (_, _) => throw new InvalidOperationException(), static (_, _) => throw new InvalidOperationException());
        Assert.Equal(
            0UL,
            reader.Evaluate(
                X64ValueReader.Decode(Convert.FromHexString("554889E531C05DC3"), 0x1000),
                0,
                0,
                0,
                new Dictionary<ulong, ulong>(),
                default
            )
        );
        Assert.Equal(
            37UL,
            reader.Evaluate(
                X64ValueReader.Decode(Convert.FromHexString("48895C2408B825000000488B5C2408C3"), 0x1000),
                0,
                0,
                0,
                new Dictionary<ulong, ulong>(),
                default
            )
        );
        Assert.Throws<InvalidDataException>(() =>
            reader.Evaluate(X64ValueReader.Decode(Convert.FromHexString("5358C3"), 0x1000), 0, 0, 0, new Dictionary<ulong, ulong>(), default)
        );
    }

    [Fact]
    public void UnknownCallResultsAndConditionFlagsRemainUnknown()
    {
        X64ValueReader reader = new(static (_, _) => throw new InvalidOperationException(), static (_, _) => null);
        byte[] independent = Convert.FromHexString("E800000000B825000000C3");
        Assert.Equal(37UL, reader.Evaluate(X64ValueReader.Decode(independent, 0x1000), 0, 0, 0, new Dictionary<ulong, ulong>(), default));
        foreach (string hex in new[] { "E800000000C3", "7400C3", "31C0E8000000007400C3" })
        {
            Assert.Throws<InvalidDataException>(() =>
                reader.Evaluate(X64ValueReader.Decode(Convert.FromHexString(hex), 0x1000), 0, 0, 0, new Dictionary<ulong, ulong>(), default)
            );
        }
    }

    [Fact]
    public void LoopsAreBoundedAndCancellationPropagates()
    {
        X64ValueReader reader = new(static (_, _) => 0, static (_, _) => 0);
        Instruction[] loop = X64ValueReader.Decode([0xEB, 0xFE], 0x1000);
        Assert.Throws<InvalidDataException>(() => reader.Evaluate(loop, 0, 0, 0, new Dictionary<ulong, ulong>(), default));
        using CancellationTokenSource cancelled = new();
        cancelled.Cancel();
        Assert.Throws<OperationCanceledException>(() => reader.Evaluate(loop, 0, 0, 0, new Dictionary<ulong, ulong>(), cancelled.Token));
    }
}
