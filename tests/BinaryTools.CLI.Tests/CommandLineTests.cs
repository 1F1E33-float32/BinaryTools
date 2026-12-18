using BinaryTools.NProtect;
using Xunit;

namespace BinaryTools.CLI.Tests;

public sealed class CommandLineTests
{
    [Theory]
    [InlineData("-h")]
    [InlineData("--help")]
    public void ParsesGlobalHelp(string flag)
    {
        HelpInvocation invocation = Assert.IsType<HelpInvocation>(CommandLine.Parse([flag]));
        Assert.Null(invocation.Tool);
    }

    [Theory]
    [InlineData("ace-android")]
    [InlineData("ace-windows")]
    [InlineData("nprotect")]
    [InlineData("senbei")]
    public void ParsesToolSpecificHelp(string toolName)
    {
        HelpInvocation invocation = Assert.IsType<HelpInvocation>(CommandLine.Parse([toolName, "--help"]));
        CliTool resolved = Assert.IsType<CliTool>(invocation.Tool);
        Assert.Equal(toolName, CommandLine.FormatTool(resolved));
        Assert.Contains(toolName, CommandLine.GetHelpText(resolved), StringComparison.Ordinal);
    }

    [Fact]
    public void ParsesAceAndroidOptionsAndEqualsSyntax()
    {
        RunInvocation run = Assert.IsType<RunInvocation>(
            CommandLine.Parse(["ace-android", "input.so", "--loader=libtprt.so", "--output=out.so", "--workers=4", "--json", "-q"])
        );
        Assert.Equal(CliTool.AceAndroid, run.Tool);
        Assert.Equal(Path.GetFullPath("input.so"), run.InputPath);
        Assert.Equal(Path.GetFullPath("libtprt.so"), run.LoaderPath);
        Assert.Equal(Path.GetFullPath("out.so"), run.OutputPath);
        Assert.Equal(4, run.Workers);
        Assert.True(run.Json);
        Assert.True(run.Quiet);
    }

    [Fact]
    public void ParsesAceWindowsRepeatableModuleDirsAndRecursiveFlag()
    {
        RunInvocation run = Assert.IsType<RunInvocation>(
            CommandLine.Parse([
                "ace-windows",
                "game.exe",
                "-p",
                "gameBase.dll",
                "-m",
                "mods1",
                "--module-dir=mods2",
                "--recursive-modules",
                "-o",
                "out",
            ])
        );
        Assert.Equal(CliTool.AceWindows, run.Tool);
        Assert.Equal(Path.GetFullPath("game.exe"), run.InputPath);
        Assert.Equal(Path.GetFullPath("gameBase.dll"), run.ProtectorPath);
        Assert.Equal(
            [Path.TrimEndingDirectorySeparator(Path.GetFullPath("mods1")), Path.TrimEndingDirectorySeparator(Path.GetFullPath("mods2"))],
            run.ModuleDirectories
        );
        Assert.True(run.RecursiveModules);
        Assert.Equal(Path.GetFullPath("out"), run.OutputPath);
    }

    [Theory]
    [InlineData("compatible", NProtectFileKind.Compatible)]
    [InlineData("engine", NProtectFileKind.Engine)]
    [InlineData("library", NProtectFileKind.Library)]
    [InlineData("METADATA", NProtectFileKind.Metadata)]
    public void ParsesNProtectKind(string rawKind, NProtectFileKind expected)
    {
        RunInvocation run = Assert.IsType<RunInvocation>(CommandLine.Parse(["nprotect", "sample.bin", "-k", rawKind]));
        Assert.Equal(CliTool.NProtect, run.Tool);
        Assert.Equal(expected, run.FileKind);
    }

    [Fact]
    public void ParsesSenbeiOptions()
    {
        RunInvocation run = Assert.IsType<RunInvocation>(
            CommandLine.Parse(["senbei", "target", "--include-small-files", "--strict-integrity", "-o", "out", "-j", "2"])
        );
        Assert.Equal(CliTool.Senbei, run.Tool);
        Assert.False(run.Inspect);
        Assert.True(run.IncludeSmallFiles);
        Assert.True(run.StrictIntegrity);
        Assert.Equal(2, run.Workers);
    }

    [Fact]
    public void SupportsDoubleDashEndOfOptionsSeparator()
    {
        RunInvocation run = Assert.IsType<RunInvocation>(CommandLine.Parse(["senbei", "--inspect", "--", "--leading-dash.dat"]));
        Assert.True(run.Inspect);
        Assert.Equal(Path.GetFullPath("--leading-dash.dat"), run.InputPath);
    }

    public static TheoryData<string[]> InvalidCommandLines =>
        [
            [],
            ["unknown-tool", "input"],
            ["ace-android"],
            ["ace-android", "a", "b"],
            ["ace-android", "a", "--unknown"],
            ["ace-android", "a", "-o", "x", "--output", "y"],
            ["ace-android", "a", "-q", "--quiet"],
            ["ace-android", "a", "--json=true"],
            ["ace-android", "a", "--output="],
            ["ace-android", "a", "-o"],
            ["ace-android", "a", "-j", "0"],
            ["ace-android", "a", "-j", "33"],
            ["ace-android", "a", "-j", "abc"],
            ["ace-android", "a", "-p", "base.dll"],
            ["ace-windows", "a", "-l", "libtprt.so"],
            ["nprotect", "a", "--inspect"],
            ["nprotect", "a", "-k", "bogus"],
            ["senbei", "a", "-k", "library"],
            ["senbei", "a", "--inspect", "-o", "out"],
            ["senbei", "a", "--inspect", "--strict-integrity"],
            ["senbei", "a", "--", "extra"],
        ];

    [Theory]
    [MemberData(nameof(InvalidCommandLines))]
    public void RejectsInvalidCommandLines(string[] args)
    {
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(args));
    }
}
