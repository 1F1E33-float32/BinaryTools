using BinaryTools.ACEWindows;
using BinaryTools.IO;

namespace BinaryTools.CLI.Commands;

internal static class AceWindowsCommand
{
    internal static AceWindowsCliResult Run(RunInvocation command, Action<StageProgress>? progress, CancellationToken cancellationToken)
    {
        string inputPath = command.InputPath;
        string executablePath;
        string protectorPath;
        string primaryModuleDirectory;
        string outputDir;

        if (File.Exists(inputPath))
        {
            if (command.ProtectorPath is not string explicitProtector)
            {
                throw new CommandLineException("Option '--protector' is required when <input> is a single file.");
            }
            executablePath = Path.GetFullPath(inputPath);
            protectorPath = explicitProtector;
            primaryModuleDirectory = PathHelper.NormalizeDirectory(Path.GetDirectoryName(executablePath) ?? executablePath);
            outputDir = PathHelper.ResolveOutputDirectory(executablePath, inputIsDirectory: false, command.OutputPath);
        }
        else if (Directory.Exists(inputPath))
        {
            if (command.ProtectorPath is not null)
            {
                throw new CommandLineException("Option '--protector' can only be used with a single-file input.");
            }
            string inputDir = PathHelper.NormalizeDirectory(inputPath);
            (executablePath, protectorPath) = FindExecutableAndProtector(inputDir);
            primaryModuleDirectory = inputDir;
            outputDir = PathHelper.ResolveOutputDirectory(inputDir, inputIsDirectory: true, command.OutputPath);
        }
        else
        {
            throw new FileNotFoundException($"Input path '{inputPath}' does not exist.", inputPath);
        }

        List<AceModuleDirectory> directories = [new(primaryModuleDirectory, command.RecursiveModules)];
        foreach (string extraDirectory in command.ModuleDirectories)
        {
            directories.Add(new(extraDirectory, command.RecursiveModules));
        }

        WindowsRestoreResult result = AceExecutableRestorer.Restore(
            executablePath,
            protectorPath,
            outputDir,
            directories,
            progress,
            cancellationToken
        );
        return new(executablePath, protectorPath, outputDir, result.ExecutablePath, result.ModulePath);
    }

    private static (string ExecutablePath, string ProtectorPath) FindExecutableAndProtector(string inputDir)
    {
        EnumerationOptions options = new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false };
        DirectoryInfo directory = new(inputDir);
        List<(string LowerName, string FullPath)> files =
        [
            .. directory
                .EnumerateFiles("*", options)
                .Select(static file => (file.Name.ToLowerInvariant(), file.FullName))
                .OrderBy(static entry => entry.Item1, StringComparer.Ordinal),
        ];

        (string ExecutablePath, string ProtectorPath)? pair = null;
        foreach ((string lowerName, string basePath) in files)
        {
            if (!lowerName.EndsWith("base.dll", StringComparison.Ordinal) || lowerName.Length == "base.dll".Length)
            {
                continue;
            }
            string stem = lowerName[..^"base.dll".Length];
            string expectedExe = $"{stem}.exe";
            (string LowerName, string FullPath) match = files.FirstOrDefault(entry => entry.LowerName == expectedExe);
            if (match.FullPath is null)
            {
                continue;
            }
            if (pair is not null)
            {
                throw new InvalidDataException(
                    $"Multiple matching '<name>.exe' and '<name>Base.dll' pairs found in '{inputDir}'; specify a single executable with '--protector'."
                );
            }
            pair = (match.FullPath, basePath);
        }
        return pair ?? throw new InvalidDataException($"No matching '<name>.exe' and '<name>Base.dll' pair found in '{inputDir}'.");
    }
}
