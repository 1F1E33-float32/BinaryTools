# BinaryTools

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
Usage: BinaryTools <tool> <directory> [options]

Tools: ace-android, ace-windows, nprotect, senbei

  -j, --workers <count>     Parallel worker count (1..32)
  --json                    Write machine-readable JSON to stdout
  -q, --quiet               Suppress progress output on stderr
  -h, --help                Show help
```

```bash
BinaryTools ace-windows ./game-dir
BinaryTools nprotect ./game-dir --json -q
```

## License

Licensed under the [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`).
