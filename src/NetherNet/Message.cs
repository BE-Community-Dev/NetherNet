using System.Threading.Channels;
using SIPSorcery.Net;

namespace NetherNet;

public enum MessageReliability : byte
{
    Reliable = 0,
    Unreliable = 1,
}

public static class MessageReliabilityExtensions
{
    public const int Capacity = 2;

    public static RTCDataChannelInit Parameters(this MessageReliability r) => r switch
    {
        MessageReliability.Reliable => new RTCDataChannelInit { ordered = true },
        MessageReliability.Unreliable => new RTCDataChannelInit { ordered = false, maxRetransmits = 0 },
        _ => throw new NetherNetException($"nethernet: MessageReliability.Parameters: unknown value: {(byte)r}"),
    };

    public static string Label(this MessageReliability r) => r switch
    {
        MessageReliability.Reliable => "ReliableDataChannel",
        MessageReliability.Unreliable => "UnreliableDataChannel",
        _ => throw new NetherNetException($"nethernet: MessageReliability: unknown value: {(byte)r}"),
    };

    public static bool Valid(this MessageReliability r, RTCDataChannel channel)
    {
        var parameters = r.Parameters();
        if ((channel.label ?? "") != r.Label())
            return false;
        if ((channel.protocol ?? "") != (parameters.protocol ?? ""))
            return false;
        if (channel.ordered != (parameters.ordered ?? false))
            return false;
        if (channel.negotiated != (parameters.negotiated ?? false))
            return false;
        return OptionalEquals(channel.maxPacketLifeTime, parameters.maxPacketLifeTime)
            && OptionalEquals(channel.maxRetransmits, parameters.maxRetransmits);
    }

    private static bool OptionalEquals(ushort? a, ushort? b)
    {
        if (a.HasValue && b.HasValue) return a.Value == b.Value;
        return !a.HasValue && !b.HasValue;
    }
}

public sealed class Message
{
    public byte Segments;
    public List<byte> Data = new();
}

public sealed class NetherDataChannel
{
    internal const int MaxCachedFrame = 16 << 10;

    private readonly RTCDataChannel _channel;
    private readonly MessageReliability _reliability;
    private readonly Message _message = new();
    private readonly object _messageLock = new();
    private readonly Channel<byte[]> _packets = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
    private readonly Queue<byte[]> _pending = new();
    private readonly object _pendingLock = new();
    private readonly SemaphoreSlim _pendingSignal = new(0);
    private readonly TaskCompletionSource<bool> _readDone = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _sendLock = new();
    private byte[] _sendBuf = Array.Empty<byte>();
    private int _closed;
    private int _stopped;
    private int _ended;

    public NetherDataChannel(RTCDataChannel channel, MessageReliability reliability)
    {
        _channel = channel;
        _reliability = reliability;
    }

    public RTCDataChannel Channel => _channel;

    public ChannelReader<byte[]> Packets => _packets.Reader;

    public bool IsClosed => Volatile.Read(ref _closed) != 0;

    public bool IsStopped => Volatile.Read(ref _stopped) != 0;

    public RTCDataChannelState ReadyState => _channel.readyState;

    public ulong BufferedAmount => _channel.bufferedAmount;

    public void HandleMessage(byte[] b)
    {
        var msg = ParseMessage(b);
        if (_reliability == MessageReliability.Unreliable && msg.Segments > 0)
            throw new NetherNetException($"unexpected segment count on UnreliableDataChannel: {msg.Segments}");

        lock (_messageLock)
        {
            if (_message.Segments > 0 && _message.Segments - 1 != msg.Segments)
                throw new NetherNetException($"invalid promised segments: expected {_message.Segments - 1}, got {msg.Segments}");

            _message.Segments = msg.Segments;
            _message.Data.AddRange(msg.Data);

            if (_message.Segments != 0)
                return;

            var completed = _message.Data.ToArray();
            _message.Data.Clear();

            if (Volatile.Read(ref _stopped) != 0)
            {
                EnqueuePending(completed);
                return;
            }

            if (_packets.Writer.TryWrite(completed))
                return;

            EnqueuePending(completed);
        }
    }

    private void EnqueuePending(byte[] packet)
    {
        lock (_pendingLock) _pending.Enqueue(packet);
        try
        {
            _pendingSignal.Release();
        }
        catch (SemaphoreFullException)
        {
        }
    }

    public void Send(byte[] payload) => _channel.send(payload);

    internal object SendLock => _sendLock;

    internal byte[] AcquireSendBuffer(int length)
    {
        if (_sendBuf.Length < length)
            _sendBuf = new byte[length];
        return _sendBuf;
    }

    internal void ReturnSendBuffer(byte[] buffer)
    {
        if (buffer.Length <= MaxCachedFrame)
            _sendBuf = buffer;
        else if (ReferenceEquals(_sendBuf, buffer))
            _sendBuf = Array.Empty<byte>();
    }

    internal void Send(byte[] payload, int offset, int count) => _channel.send(payload, offset, count);

    internal void Stop()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0)
            return;
        lock (_messageLock)
        {
            // Wait for a message currently being assembled to either enter the queue or pending.
        }
    }

    internal void EndRead()
    {
        if (Interlocked.Exchange(ref _ended, 1) != 0)
            return;
        _packets.Writer.TryComplete();
        _readDone.TrySetResult(true);
        try
        {
            _pendingSignal.Release();
        }
        catch (SemaphoreFullException)
        {
        }
    }

    internal bool TryTake(out byte[] packet)
    {
        if (_packets.Reader.TryRead(out packet!))
            return true;
        lock (_pendingLock)
        {
            if (_pending.Count > 0)
            {
                packet = _pending.Dequeue();
                return true;
            }
        }
        packet = null!;
        return false;
    }

    internal async Task<byte[]?> ReadAsync(CancellationToken token)
    {
        if (TryTake(out var packet))
            return packet;
        return await _packets.Reader.ReadAsync(token).ConfigureAwait(false);
    }

    internal async Task<byte[]?> WaitPendingAsync(TimeSpan timeout)
    {
        if (TryTake(out var packet))
            return packet;
        using var timeoutCts = new CancellationTokenSource(timeout);
        while (true)
        {
            if (TryTake(out packet))
                return packet;
            if (_readDone.Task.IsCompleted)
                return TryTake(out packet) ? packet : null;
            Task waitTask;
            try
            {
                waitTask = _pendingSignal.WaitAsync(timeoutCts.Token);
            }
            catch (ObjectDisposedException)
            {
                return TryTake(out packet) ? packet : null;
            }
            var done = await Task.WhenAny(waitTask, _readDone.Task).ConfigureAwait(false);
            if (done == _readDone.Task)
                continue;
            if (timeoutCts.IsCancellationRequested)
                return TryTake(out packet) ? packet : null;
            await waitTask.ConfigureAwait(false);
        }
    }

    public void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
            return;
        Stop();
        lock (_messageLock)
        {
            _message.Data.Clear();
            _message.Segments = 0;
        }
        try
        {
            _channel.close();
        }
        catch (Exception)
        {
            // ignored, mirroring the best-effort closure in the reference implementation.
        }
        EndRead();
    }

    private static Message ParseMessage(byte[] b)
    {
        if (b.Length < 2) throw new NetherNetException("parse: unexpected EOF");
        var msg = new Message { Segments = b[0] };
        msg.Data.Capacity = b.Length - 1;
        for (var i = 1; i < b.Length; i++) msg.Data.Add(b[i]);
        return msg;
    }
}
