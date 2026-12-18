# BinaryTools

Static binary unpackers and recovery libraries for ACE (Android & Windows), nProtect (Android), and Senbei (Windows PE, Android ELF/APK, IL2CPP metadata), with a unified CLI host (`BinaryTools.CLI`).

## Build, Test & Publish

Requires the [.NET 11 SDK](https://dotnet.microsoft.com/download/dotnet/11.0).

```bash
dotnet build BinaryTools.slnx -c Release
dotnet test BinaryTools.slnx -c Release
dotnet publish BinaryTools.slnx -c Release -r win-x64 --self-contained false
```

Published executables are placed in `artifacts/publish/` (or `artifacts/publish/<RuntimeIdentifier>/` when `-r` is specified).

## CLI Usage

```text
Usage: BinaryTools <tool> <input> [options]

Tools:
  ace-android   Restore ACE Android ELF modules and protected IL2CPP metadata
  ace-windows   Restore ACE Windows PE executables and optional TVM modules
  nprotect      Restore nProtect Android libraries and AEI metadata
  senbei        Restore or inspect Senbei Windows PE, Android ELF/APK, and IL2CPP metadata

Common options:
  -o, --output <path>       Output directory (or output file for single-file ace-android / nprotect)
  -j, --workers <count>     Parallel worker count (1..32)
  --json                    Write machine-readable JSON result to stdout
  -q, --quiet               Suppress progress output on stderr
  -h, --help                Show global or tool-specific help
```

Progress and errors (including full exception stack traces) are written to `stderr`; `stdout` receives only the human-readable summary or `--json` output.

Exit codes: `0` = success, `1` = runtime or restoration failure, `2` = argument/usage error, `130` = cancelled (`Ctrl+C`).

### Examples

```bash
# Restore a directory of ACE Android modules and metadata into <dir>/unpack
BinaryTools ace-android ./android-dump

# Restore a single ACE Android module or metadata file with an explicit loader
BinaryTools ace-android ./libil2cpp.so -l ./libtprt.so -o ./libil2cpp.restored.so

# Restore an ACE Windows executable pair (<name>.exe + <name>Base.dll) from a directory
BinaryTools ace-windows ./game-dir --recursive-modules

# Restore a single ACE Windows executable with explicit protector and extra DLL search paths
BinaryTools ace-windows ./Game.exe -p ./GameBase.dll -m ./plugins -o ./out

# Restore an nProtect directory into <dir>/unpack with JSON summary on stdout
BinaryTools nprotect ./nprotect-dump --json

# Restore a single nProtect file with an explicit kind
BinaryTools nprotect ./payload.bin -k metadata -o ./global-metadata.dat

# Inspect Senbei targets without writing files
BinaryTools senbei ./targets --inspect --json

# Restore Senbei targets with strict PE integrity checking
BinaryTools senbei ./targets --strict-integrity -o ./restored
```

## License

Licensed under the [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`).
