using Xunit;

namespace BinaryTools.CLI.Tests;

public sealed class CommandLineTests
{
    [Fact]
    public void ParsesOneDirectoryAndCommonOptions()
    {
        RunInvocation run = Assert.IsType<RunInvocation>(CommandLine.Parse(["input", "--workers=4", "--json", "-q"]));
        Assert.Equal(Path.GetFullPath("input"), run.InputPath);
        Assert.Equal(4, run.Workers);
        Assert.True(run.Json);
        Assert.True(run.Quiet);
        RunInvocation dash = Assert.IsType<RunInvocation>(CommandLine.Parse(["--", "--input"]));
        Assert.Equal(Path.GetFullPath("--input"), dash.InputPath);
        Assert.IsType<HelpInvocation>(CommandLine.Parse(["--help"]));
    }

    public static TheoryData<string[]> InvalidArguments =>
        [
            [],
            ["a", "b"],
            ["a", "-o", "out"],
            ["a", "--loader=x"],
            ["a", "--json=true"],
            ["a", "-j"],
            ["a", "-j", "0"],
            ["a", "--workers=33"],
            ["a", "--workers=abc"],
            ["a", "-q", "--quiet"],
            ["a", "--unknown"],
        ];

    [Theory]
    [MemberData(nameof(InvalidArguments))]
    public void RejectsObsoleteOrInvalidArguments(string[] args) => Assert.Throws<CommandLineException>(() => CommandLine.Parse(args));
}
