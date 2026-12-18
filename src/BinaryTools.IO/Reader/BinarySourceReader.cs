using Microsoft.Win32.SafeHandles;

namespace BinaryTools.IO;

/// <summary>Owns a file, stream or byte array shared by bounded views and independent read streams.</summary>
public sealed class BinarySourceReader : IDisposable
{
    private readonly SafeFileHandle? _file;
    private readonly Stream? _stream;
    private readonly byte[]? _bytes;
    private readonly bool _leaveOpen;
    private readonly Lock _gate = new();
    private volatile bool _disposed;

    public long Length { get; }
    public BinaryData Data { get; }

    /// <summary>Present when reads of this file are queued on a seek-penalty disk.</summary>
    internal DiskFile? Disk { get; }

    /// <summary>Reads through a seekable stream. Reads are serialized because they move the shared stream position.</summary>
    public BinarySourceReader(Stream stream, bool leaveOpen = false)
    {
        if (!stream.CanRead || !stream.CanSeek)
        {
            throw new ArgumentException("A readable, seekable stream is required.", nameof(stream));
        }
        _stream = stream;
        _leaveOpen = leaveOpen;
        Length = stream.Length;
        Data = new BinaryData(this, 0, Length);
    }

    /// <summary>Reads directly from memory. Disposal is optional.</summary>
    public BinarySourceReader(byte[] bytes)
    {
        _bytes = bytes;
        Length = bytes.Length;
        Data = new BinaryData(this, 0, Length);
    }

    /// <summary>Owns <paramref name="file"/>; <paramref name="disk"/>, when present, borrows it for queued reads.</summary>
    internal BinarySourceReader(SafeFileHandle file, DiskFile? disk)
    {
        _file = file;
        Disk = disk;
        Length = RandomAccess.GetLength(file);
        Data = new BinaryData(this, 0, Length);
    }

    /// <summary>Uses lock-free positional reads; on Windows mechanical disks they are also queued per disk and buffered per thread.</summary>
    public static BinarySourceReader Open(string path, FileShare share = FileShare.Read)
    {
        SafeFileHandle file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, share, FileOptions.RandomAccess);
        try
        {
            return OperatingSystem.IsWindows() && WindowsDiskLayout.Find(file) is WindowsDiskLayout layout
                ? new(file, new DiskFile(file, layout.Queue, layout.CreatePositionReader(file)))
                : new(file, null);
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }

    internal void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    /// <summary>Callers have already bounded the range against a view of this source.</summary>
    internal void ReadExactly(long offset, Span<byte> destination)
    {
        ThrowIfDisposed();
        if (_bytes is not null)
        {
            _bytes.AsSpan((int)offset, destination.Length).CopyTo(destination);
            return;
        }
        if (_file is not null)
        {
            if (Disk is not null)
            {
                DiskReadCache.ReadExactly(Disk, offset, destination);
                return;
            }
            while (!destination.IsEmpty)
            {
                int read = RandomAccess.Read(_file, destination, offset);
                if (read == 0)
                {
                    throw new EndOfStreamException($"Short read at 0x{offset:X}.");
                }
                offset += read;
                destination = destination[read..];
            }
            return;
        }
        lock (_gate)
        {
            ThrowIfDisposed();
            if (_stream is not null)
            {
                // BufferedStream.Seek can retain an in-window read buffer; setting Position discards it.
                _stream.Seek(offset, SeekOrigin.Begin);
                _stream.ReadExactly(destination);
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _file?.Dispose();
            if (!_leaveOpen)
            {
                _stream?.Dispose();
            }
        }
    }
}
