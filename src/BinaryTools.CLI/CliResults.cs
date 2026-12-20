using System.Text.Json;
using BinaryTools.IO;

namespace BinaryTools.CLI;

internal sealed record CliResult(string InputPath, string OutputPath, IReadOnlyList<DirectoryUnpackResult> Results)
{
    internal static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    public bool Succeeded => Results.All(static result => result.Succeeded);

    internal void WriteHumanReadable(TextWriter writer)
    {
        foreach (DirectoryUnpackResult result in Results)
        {
            foreach (UnpackedFile file in result.Files)
            {
                writer.WriteLine($"OK [{result.Name}:{file.Kind}] {file.InputPath} -> {file.OutputPath}");
            }
            foreach (UnpackFailure failure in result.Failures)
            {
                writer.WriteLine($"FAILED [{result.Name}] {failure.InputPath}: {failure.Error}");
            }
        }
        writer.WriteLine(
            $"Restored {Results.Sum(static result => result.Files.Count)} file(s), failed {Results.Sum(static result => result.Failures.Count)} -> {OutputPath}"
        );
    }
}
