using BinaryTools.CLI.Commands;
using BinaryTools.IO;

namespace BinaryTools.CLI;

internal static class CliRunner
{
    internal static int Run(string[] args, TextWriter stdout, TextWriter stderr, bool isErrorInteractive, CancellationToken cancellationToken)
    {
        CliInvocation invocation;
        try
        {
            invocation = CommandLine.Parse(args);
        }
        catch (CommandLineException error)
        {
            stderr.WriteLine($"Error: {error.Message}");
            stderr.WriteLine("Run 'BinaryTools --help' or 'BinaryTools <tool> --help'.");
            return 2;
        }

        if (invocation is HelpInvocation help)
        {
            stdout.Write(CommandLine.GetHelpText(help.Tool));
            return 0;
        }

        RunInvocation command = (RunInvocation)invocation;
        int previousWorkers = ParallelWork.WorkerCount;
        if (command.Workers is int workers)
        {
            ParallelWork.WorkerCount = workers;
        }

        using ConsoleProgressRenderer progress = new(stderr, isErrorInteractive, command.Quiet);
        try
        {
            Action<StageProgress>? callback = progress.CreateCallback();
            CliCommandResult result = command.Tool switch
            {
                CliTool.AceAndroid => AceAndroidCommand.Run(command, callback, stderr, cancellationToken),
                CliTool.AceWindows => AceWindowsCommand.Run(command, callback, cancellationToken),
                CliTool.NProtect => NProtectCommand.Run(command, callback, stderr, cancellationToken),
                CliTool.Senbei => SenbeiCommand.Run(command, callback, cancellationToken),
                _ => throw new ArgumentOutOfRangeException(nameof(args), command.Tool, "Unknown CLI tool."),
            };
            progress.Finish();
            if (command.Json)
            {
                result.WriteJson(stdout);
            }
            else
            {
                result.WriteHumanReadable(stdout);
            }
            return result.Succeeded ? 0 : 1;
        }
        catch (CommandLineException error)
        {
            progress.Finish();
            stderr.WriteLine($"Error: {error.Message}");
            stderr.WriteLine($"Run 'BinaryTools {CommandLine.FormatTool(command.Tool)} --help'.");
            return 2;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            progress.Finish();
            stderr.WriteLine("Cancelled.");
            return 130;
        }
        catch (Exception error)
        {
            progress.Finish();
            stderr.WriteLine($"Error: {ErrorMessage.DescribeCauses(error)}");
            stderr.WriteLine(ErrorMessage.Describe(error));
            return 1;
        }
        finally
        {
            ParallelWork.WorkerCount = previousWorkers;
        }
    }
}
