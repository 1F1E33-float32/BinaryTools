# BinaryTools

.NET 11 libraries for binary I/O, static binary inspection, and restoration of protected Android/Windows executables and IL2CPP metadata.

## Libraries

- `BinaryTools.IO`: Endian-aware binary I/O, lazy bounded data views, archive readers, safe paths, atomic file writes, disk read-ahead, parallelism, and progress tracking.
- `BinaryTools.ACEAndroid`: Static restoration of protected Android ELF modules and IL2CPP metadata.
- `BinaryTools.ACEWindows`: Static restoration of protected Windows PE images and imports.
- `BinaryTools.nProtect`: Static restoration of nProtect-protected Android ELF libraries and AEI metadata.
- `BinaryTools.Senbei`: Binary inspection, Android/Windows module decoding, and IL2CPP metadata recovery with native loader emulation.

## Build & Test

Requires the [.NET 11 SDK](https://dotnet.microsoft.com/download/dotnet/11.0).

```bash
dotnet build BinaryTools.slnx -c Release
dotnet test BinaryTools.slnx -c Release
```

## License

Licensed under the [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`).
