using System.Reflection;
using System.Runtime.Loader;
using BinaryTools.IO;

namespace BinaryTools.CLI;

internal static class UnpackerCatalog
{
    internal static IReadOnlyList<IDirectoryUnpacker> Discover()
    {
        List<IDirectoryUnpacker> unpackers = [];
        foreach (string path in Directory.EnumerateFiles(AppContext.BaseDirectory, "BinaryTools.*.dll").Order(StringComparer.Ordinal))
        {
            Assembly assembly = AssemblyLoadContext.Default.LoadFromAssemblyPath(Path.GetFullPath(path));
            foreach (Type type in assembly.GetExportedTypes())
            {
                if (!type.IsAbstract && !type.IsInterface && typeof(IDirectoryUnpacker).IsAssignableFrom(type))
                {
                    unpackers.Add(
                        (IDirectoryUnpacker)(
                            Activator.CreateInstance(type) ?? throw new InvalidOperationException($"Cannot construct unpacker '{type.FullName}'.")
                        )
                    );
                }
            }
        }
        if (unpackers.Count == 0 || unpackers.Select(static unpacker => unpacker.Name).Distinct(StringComparer.Ordinal).Count() != unpackers.Count)
        {
            throw new InvalidOperationException("No unpackers were discovered, or unpacker names are duplicated.");
        }
        return [.. unpackers.OrderBy(static unpacker => unpacker.Name, StringComparer.Ordinal)];
    }
}
