using System.Text.Json;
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
            if (invocation is RunInvocation run && File.Exists(run.InputPath))
            {
                throw new CommandLineException($"Input '{run.InputPath}' is a file; provide its containing directory.");
            }
        }
        catch (CommandLineException error)
        {
            stderr.WriteLine($"Error: {error.Message}");
            stderr.WriteLine("Run 'BinaryTools --help'.");
            return 2;
        }
        if (invocation is HelpInvocation)
        {
            stdout.Write(CommandLine.HelpText);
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
            if (!Directory.Exists(command.InputPath))
            {
                throw new DirectoryNotFoundException($"Input directory '{command.InputPath}' does not exist.");
            }
            List<DirectoryUnpackResult> results = [];
            IDirectoryUnpacker unpacker =
                UnpackerCatalog.Discover().SingleOrDefault(unpacker => unpacker.Name == command.Tool)
                ?? throw new InvalidOperationException($"Tool '{command.Tool}' is not available in this installation.");
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                results.Add(unpacker.Unpack(command.InputPath, progress.CreateCallback(), cancellationToken));
            }
            catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException or UnauthorizedAccessException)
            {
                results.Add(new(unpacker.Name, [], [new(command.InputPath, ErrorMessage.DescribeCauses(error), ErrorMessage.Describe(error))]));
            }
            progress.Finish();
            foreach (UnpackFailure failure in results.SelectMany(static result => result.Failures))
            {
                stderr.WriteLine($"Error restoring '{failure.InputPath}': {failure.Error}");
                if (failure.Details is string details)
                {
                    stderr.WriteLine(details);
                }
            }
            CliResult result = new(command.InputPath, Path.Combine(command.InputPath, "unpack"), results.AsReadOnly());
            if (command.Json)
            {
                stdout.WriteLine(JsonSerializer.Serialize(result, CliResult.JsonOptions));
            }
            else
            {
                result.WriteHumanReadable(stdout);
            }
            return result.Succeeded ? 0 : 1;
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
