namespace BinaryTools.IO;

/// <summary>
/// Serializes physical disk reads, preferring nearby known locations without starving other requests. Writes are not queued,
/// because cached writes reach the platter later through the system.
/// </summary>
internal sealed class DiskIoQueue
{
    private readonly Lock _gate = new();
    private readonly List<Request> _pending = [];
    private bool _active;
    private long _position;
    private long _generation;

    /// <summary>Blocks the calling thread; the wait completes inline when the disk is released, without a thread pool hop.</summary>
    internal IDisposable Enter(long? position, int length)
    {
        Request? request = Add(position, length);
        request?.Completion.Task.GetAwaiter().GetResult();
        return new Lease(this);
    }

    internal async ValueTask<IDisposable> EnterAsync(long? position, int length, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Request? request = Add(position, length);
        if (request is not null)
        {
            using CancellationTokenRegistration registration = cancellationToken.Register(() => request.Completion.TrySetCanceled(cancellationToken));
            await request.Completion.Task.ConfigureAwait(false);
        }
        return new Lease(this);
    }

    /// <summary>Returns null when the disk was idle and is now held by the caller.</summary>
    private Request? Add(long? position, int length)
    {
        lock (_gate)
        {
            if (!_active)
            {
                _active = true;
                Advance(position, length);
                return null;
            }
            Request request = new(position, length, _generation);
            _pending.Add(request);
            return request;
        }
    }

    private void Release()
    {
        lock (_gate)
        {
            while (_pending.Count > 0)
            {
                // At most 32 grants may bypass the oldest request, including files whose allocation is unknown.
                Request next = _pending[0];
                if (_generation - next.Generation < 32)
                {
                    foreach (Request candidate in _pending)
                    {
                        if (Distance(candidate.Position) < Distance(next.Position))
                        {
                            next = candidate;
                        }
                    }
                }
                _pending.Remove(next);
                if (next.Completion.TrySetResult())
                {
                    _generation++;
                    Advance(next.Position, next.Length);
                    return;
                }
            }
            _active = false;
        }
    }

    private void Advance(long? position, int length)
    {
        // The head stops at the end of the granted transfer, so a contiguous continuation is the nearest request.
        if (position is long start)
        {
            _position = start + length;
        }
    }

    private long Distance(long? position) => position is long value ? Math.Abs(value - _position) : long.MaxValue;

    private sealed class Request(long? position, int length, long generation)
    {
        internal long? Position { get; } = position;
        internal int Length { get; } = length;
        internal long Generation { get; } = generation;
        internal TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class Lease(DiskIoQueue owner) : IDisposable
    {
        private DiskIoQueue? _owner = owner;

        public void Dispose() => Interlocked.Exchange(ref _owner, null)?.Release();
    }
}
