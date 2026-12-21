using Xunit;

namespace BinaryTools.CLI.Tests;

public sealed class CommandLineTests
{
    [Theory]
    [InlineData("ace-android")]
    [InlineData("ace-windows")]
    [InlineData("nprotect")]
    [InlineData("senbei")]
    public void ParsesSelectedToolAndOneDirectoryAndCommonOptions(string tool)
    {
        RunInvocation run = Assert.IsType<RunInvocation>(CommandLine.Parse([tool, "input", "--workers=4", "--json", "-q"]));
        Assert.Equal(tool, run.Tool);
        Assert.Equal(Path.GetFullPath("input"), run.InputPath);
        Assert.Equal(4, run.Workers);
        Assert.True(run.Json);
        Assert.True(run.Quiet);
        RunInvocation dash = Assert.IsType<RunInvocation>(CommandLine.Parse([tool, "--", "--input"]));
        Assert.Equal(tool, dash.Tool);
        Assert.Equal(Path.GetFullPath("--input"), dash.InputPath);
        Assert.IsType<HelpInvocation>(CommandLine.Parse(["--help"]));
        Assert.IsType<HelpInvocation>(CommandLine.Parse([tool, "--help"]));
        Assert.Equal(tool, Assert.IsType<RunInvocation>(CommandLine.Parse(["-q", tool.ToUpperInvariant(), "input"])).Tool);
    }

    public static TheoryData<string[]> InvalidArguments =>
        [
            [],
            ["input"],
            ["nprotect"],
            ["unknown", "input"],
            ["a", "b"],
            ["nprotect", "input", "other"],
            ["nprotect", ""],
            ["nprotect", "input", "-o", "out"],
            ["nprotect", "input", "--loader=x"],
            ["nprotect", "input", "--json=true"],
            ["nprotect", "input", "-j"],
            ["nprotect", "input", "-j", "0"],
            ["nprotect", "input", "--workers=33"],
            ["nprotect", "input", "--workers=abc"],
            ["nprotect", "input", "-q", "--quiet"],
            ["nprotect", "input", "--unknown"],
        ];

    [Theory]
    [MemberData(nameof(InvalidArguments))]
    public void RejectsObsoleteOrInvalidArguments(string[] args) => Assert.Throws<CommandLineException>(() => CommandLine.Parse(args));
}
