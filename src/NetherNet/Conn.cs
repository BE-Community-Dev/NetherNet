using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading.Channels;
using SIPSorcery.Net;

namespace NetherNet;

public interface INegotiator
{
    void HandleClose(Conn conn);
}

public sealed class Conn : IDisposable
{
    internal const int MaxMessageSize = 262143;
    private const int CloseDrainTimeoutMs = 3000;
    private const int DrainPollIntervalMs = 5;
    private const int CloseLingerMs = 100;
    private const int ReadLoopEndTimeoutMs = 1000;

    internal RTCPeerConnection Peer;
    internal Description LocalDescription = new();
    internal ECDsa? PublicKey;
    internal ulong Id;
    internal string NetworkID = "";
    internal string LocalNetworkID = "";
    internal INegotiator? Negotiator;

    public ECDsa? PublicKeyOrNull => PublicKey;

    private readonly NetherDataChannel?[] _channels = new NetherDataChannel?[MessageReliabilityExtensions.Capacity];
    private readonly ReaderWriterLockSlim _channelsLock = new();
    private uint _maxSegmentPayload = MaxMessageSize;

    private readonly SemaphoreSlim _readLock = new(1, 1);
    private byte[] _readBuf = Array.Empty<byte>();
    private int _readPos;

    private readonly CancellationTokenSource _cts = new();
    private Exception? _cause;
    private int _closed;
    private int _closing;

    internal readonly TaskCompletionSource CandidateReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<IceCandidate> _remoteCandidates = new();
    private readonly List<IceCandidate> _localCandidates = new();
    private readonly object _candidatesLock = new();

    private readonly ConcurrentDictionary<string, DateTime> _stunRequests = new();
    private long _latencyTicks;
    private readonly ConcurrentDictionary<ushort, RemoteChannelParameters> _remoteChannelParameters = new();

    private readonly record struct RemoteChannelParameters(bool Ordered, ushort? MaxRetransmits, ushort? MaxPacketLifeTime);

    internal Conn(RTCPeerConnection peer, ulong id, string networkID, string localNetworkID, INegotiator? negotiator)
    {
        Peer = peer;
        Id = id;
        NetworkID = networkID;
        LocalNetworkID = localNetworkID;
        Negotiator = negotiator;
        AttachStunTiming();
        AttachTransportHandlers();
        AttachRemoteChannelParameters();
    }

    private void AttachRemoteChannelParameters()
    {
        if (Peer.sctp is null) return;
        Peer.sctp.RTCSctpAssociation.OnNewDataChannel += (streamId, type, _, reliability, _, _) =>
        {
            var ordered = type is not (DataChannelTypes.DATA_CHANNEL_RELIABLE_UNORDERED
                or DataChannelTypes.DATA_CHANNEL_PARTIAL_RELIABLE_REXMIT_UNORDERED
                or DataChannelTypes.DATA_CHANNEL_PARTIAL_RELIABLE_TIMED_UNORDERED);
            ushort? maxRetransmits = type is DataChannelTypes.DATA_CHANNEL_PARTIAL_RELIABLE_REXMIT
                or DataChannelTypes.DATA_CHANNEL_PARTIAL_RELIABLE_REXMIT_UNORDERED
                ? (ushort)Math.Min(reliability, ushort.MaxValue)
                : null;
            ushort? maxPacketLifeTime = type is DataChannelTypes.DATA_CHANNEL_PARTIAL_RELIABLE_TIMED
                or DataChannelTypes.DATA_CHANNEL_PARTIAL_RELIABLE_TIMED_UNORDERED
                ? (ushort)Math.Min(reliability, ushort.MaxValue)
                : null;
            _remoteChannelParameters[streamId] = new RemoteChannelParameters(ordered, maxRetransmits, maxPacketLifeTime);
        };
    }

    internal void ApplyRemoteChannelParameters(RTCDataChannel channel)
    {
        if (!channel.id.HasValue) return;
        if (!_remoteChannelParameters.TryRemove(channel.id.Value, out var parameters)) return;
        channel.ordered = parameters.Ordered;
        channel.maxRetransmits = parameters.MaxRetransmits;
        channel.maxPacketLifeTime = parameters.MaxPacketLifeTime;
    }

    private void AttachTransportHandlers()
    {
        Peer.oniceconnectionstatechange += state =>
        {
            if (state is RTCIceConnectionState.failed or RTCIceConnectionState.closed)
                _ = Task.Run(() => Close(new NetherNetException($"nethernet: ICE transport entered unrecoverable state: {state}")));
        };
        Peer.onconnectionstatechange += state =>
        {
            if (state is RTCPeerConnectionState.failed or RTCPeerConnectionState.closed)
                _ = Task.Run(() => Close(new NetherNetException($"nethernet: peer connection entered unrecoverable state: {state}")));
        };
        if (Peer.sctp is not null)
        {
            Peer.sctp.OnStateChanged += state =>
            {
                if (state == RTCSctpTransportState.Closed)
                    _ = Task.Run(() => Close(new NetherNetException("nethernet: SCTP transport closed")));
            };
        }
    }

    private void AttachStunTiming()
    {
        var rtp = Peer.GetRtpChannel();
        if (rtp is null) return;
        rtp.OnStunMessageSent += (message, _, _) =>
        {
            if (message.Header.MessageType != STUNMessageTypesEnum.BindingRequest)
                return;
            if (message.Header.TransactionId is null || message.Header.TransactionId.Length == 0)
                return;
            var key = Convert.ToHexString(message.Header.TransactionId);
            _stunRequests[key] = DateTime.UtcNow;
            if (_stunRequests.Count > 128)
            {
                var cutoff = DateTime.UtcNow.AddSeconds(-10);
                foreach (var pair in _stunRequests)
                    if (pair.Value < cutoff) _stunRequests.TryRemove(pair.Key, out _);
            }
        };
        rtp.OnStunMessageReceived += (message, _, _) =>
        {
            if (message.Header.MessageType != STUNMessageTypesEnum.BindingSuccessResponse)
                return;
            if (message.Header.TransactionId is null || message.Header.TransactionId.Length == 0)
                return;
            var key = Convert.ToHexString(message.Header.TransactionId);
            if (!_stunRequests.TryRemove(key, out var sent))
                return;
            var elapsed = DateTime.UtcNow - sent;
            if (elapsed > TimeSpan.Zero)
                Volatile.Write(ref _latencyTicks, elapsed.Ticks);
        };
    }

    public CancellationToken Context => _cts.Token;

    public Exception? ContextCause => Volatile.Read(ref _cause);

    public bool IsClosed => Volatile.Read(ref _closed) != 0;

    public int Read(byte[] b)
    {
        _readLock.Wait();
        try
        {
            if (_readPos >= _readBuf.Length)
            {
                _readBuf = ReceiveAsync(MessageReliability.Reliable).GetAwaiter().GetResult();
                _readPos = 0;
            }
            var n = Math.Min(b.Length, _readBuf.Length - _readPos);
            if (n > 0)
            {
                Array.Copy(_readBuf, _readPos, b, 0, n);
                _readPos += n;
            }
            if (_readPos >= _readBuf.Length)
            {
                _readBuf = Array.Empty<byte>();
                _readPos = 0;
            }
            return n;
        }
        finally
        {
            _readLock.Release();
        }
    }

    public async Task<byte[]> ReceiveAsync(MessageReliability r, CancellationToken ctx = default)
    {
        if ((byte)r >= MessageReliabilityExtensions.Capacity)
            throw new NetherNetException($"invalid message reliability: {(byte)r}");

        var channel = Channel(r) ?? throw new NetherNetException($"nethernet: data channel {r.Label()} is not available");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token, ctx);
        try
        {
            if (channel.TryTake(out var pending))
                return pending;
            if (_cts.IsCancellationRequested)
                return await TakePendingOrThrowAsync(channel).ConfigureAwait(false);
            var packet = await channel.ReadAsync(linked.Token).ConfigureAwait(false);
            if (packet is not null)
                return packet;
            return await TakePendingOrThrowAsync(channel).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
            return await TakePendingOrThrowAsync(channel).ConfigureAwait(false);
        }
        catch (ChannelClosedException)
        {
            if (channel.TryTake(out var pending))
                return pending;
            return await TakePendingOrThrowAsync(channel).ConfigureAwait(false);
        }
    }

    private async Task<byte[]> TakePendingOrThrowAsync(NetherDataChannel channel)
    {
        var packet = await channel.WaitPendingAsync(TimeSpan.FromMilliseconds(ReadLoopEndTimeoutMs)).ConfigureAwait(false);
        if (packet is not null)
            return packet;
        throw new NetherNetException("nethernet: connection is closed", _cause);
    }

    public byte[] Receive(MessageReliability r) => ReceiveAsync(r).GetAwaiter().GetResult();

    public byte[] ReadPacket() => ReceiveAsync(MessageReliability.Reliable).GetAwaiter().GetResult();

    public int Write(byte[] b) => Send(b, MessageReliability.Reliable);

    public int Send(byte[] data, MessageReliability reliability)
    {
        if (_cts.IsCancellationRequested)
            throw ClosedWriteError(_cause);

        if ((byte)reliability >= MessageReliabilityExtensions.Capacity)
            throw new NetherNetException($"invalid message reliability: {(byte)reliability}");

        var segmentSize = (int)Volatile.Read(ref _maxSegmentPayload);
        if (segmentSize == 0) segmentSize = MaxMessageSize;

        if (reliability == MessageReliability.Unreliable && data.Length > segmentSize)
            throw new NetherNetException($"data larger than {segmentSize} (received: {data.Length}) cannot be sent over UnreliableDataChannel");

        var d = Channel(reliability) ?? throw new NetherNetException($"nethernet: data channel {reliability.Label()} is not available");

        lock (d.SendLock)
        {
            var totalSegments = data.Length == 0 ? 0 : (data.Length - 1) / segmentSize + 1;
            if (totalSegments > byte.MaxValue)
                throw new NetherNetException($"data too large: {data.Length} bytes requires {totalSegments} segments (max {byte.MaxValue})");

            var remaining = totalSegments - 1;
            var n = 0;
            byte[]? buffer = null;
            try
            {
                for (var i = 0; i < data.Length; i += segmentSize)
                {
                    var len = Math.Min(segmentSize, data.Length - i);
                    if (buffer is null || buffer.Length < len + 1)
                        buffer = d.AcquireSendBuffer(len + 1);
                    buffer[0] = (byte)remaining;
                    Array.Copy(data, i, buffer, 1, len);
                    try
                    {
                        d.Send(buffer, 0, len + 1);
                    }
                    catch (Exception e)
                    {
                        throw new NetherNetException($"write segment #{totalSegments - 1 - remaining}", ClosedWriteError(e));
                    }
                    n += len;
                    remaining--;
                }
            }
            finally
            {
                if (buffer is not null)
                    d.ReturnSendBuffer(buffer);
            }
            return n;
        }
    }

    private static Exception ClosedWriteError(Exception? cause)
    {
        if (cause is NetherNetException nne && nne.Message == "nethernet: connection is closed")
            return nne;
        return cause is null
            ? new NetherNetException("nethernet: connection is closed")
            : new NetherNetException("nethernet: connection is closed", cause);
    }

    public TimeSpan Latency => TimeSpan.FromTicks(Volatile.Read(ref _latencyTicks) / 2);

    public Addr LocalAddr()
    {
        var addr = new Addr
        {
            NetworkID = LocalNetworkID,
            ConnectionID = Id,
        };
        var candidates = new List<IceCandidate>();
        var seen = new HashSet<string>();
        lock (_candidatesLock)
        {
            foreach (var candidate in _localCandidates)
                if (seen.Add(CandidateKey(candidate))) candidates.Add(candidate);
        }
        var channel = Peer.GetRtpChannel();
        if (channel is not null)
        {
            foreach (var candidate in channel.Candidates)
            {
                var converted = ToIceCandidate(candidate);
                if (seen.Add(CandidateKey(converted))) candidates.Add(converted);
            }
        }
        addr.Candidates = candidates;
        var pair = channel?.NominatedEntry;
        if (pair is not null)
            addr.SelectedCandidate = ToIceCandidate(pair.LocalCandidate);
        return addr;
    }

    private static string CandidateKey(IceCandidate candidate)
        => $"{candidate.Foundation}|{candidate.Component}|{candidate.Protocol}|{candidate.Address}|{candidate.Port}|{candidate.Typ}|{candidate.RelatedAddress}|{candidate.RelatedPort}";

    public Addr RemoteAddr()
    {
        var addr = new Addr
        {
            NetworkID = NetworkID,
            ConnectionID = Id,
        };
        lock (_candidatesLock)
        {
            addr.Candidates = new List<IceCandidate>(_remoteCandidates);
        }
        var pair = Peer.GetRtpChannel()?.NominatedEntry;
        if (pair is not null)
            addr.SelectedCandidate = ToIceCandidate(pair.RemoteCandidate);
        return addr;
    }

    private static IceCandidate ToIceCandidate(RTCIceCandidate candidate) => new()
    {
        Foundation = candidate.foundation ?? "",
        Priority = candidate.priority,
        Address = candidate.address ?? "",
        Protocol = candidate.protocol == RTCIceProtocol.tcp ? IceProtocol.Tcp : IceProtocol.Udp,
        Port = candidate.port,
        Component = candidate.component == RTCIceComponent.rtcp ? (ushort)2 : (ushort)1,
        Typ = candidate.type switch
        {
            RTCIceCandidateType.host => IceCandidateType.Host,
            RTCIceCandidateType.srflx => IceCandidateType.Srflx,
            RTCIceCandidateType.prflx => IceCandidateType.Prflx,
            RTCIceCandidateType.relay => IceCandidateType.Relay,
            _ => IceCandidateType.Host,
        },
        TcpType = candidate.tcpType.ToString().ToLowerInvariant(),
        RelatedAddress = candidate.relatedAddress ?? "",
        RelatedPort = candidate.relatedPort,
    };

    internal void SetLocalCandidates(IEnumerable<IceCandidate> candidates)
    {
        lock (_candidatesLock)
        {
            _localCandidates.Clear();
            _localCandidates.AddRange(candidates);
        }
    }

    internal void SetMaxSegmentPayload(uint value)
    {
        if (value == 0) value = MaxMessageSize;
        Volatile.Write(ref _maxSegmentPayload, value);
    }

    internal void AttachDataChannel(RTCDataChannel channel, MessageReliability reliability)
    {
        var wrapped = new NetherDataChannel(channel, reliability);
        channel.onmessage += (_, _, data) =>
        {
            try
            {
                wrapped.HandleMessage(data);
            }
            catch (Exception e)
            {
                _ = Task.Run(() => Close(new NetherNetException($"nethernet: handle message in {reliability.Label()}", e)));
            }
        };
        channel.onclose += () =>
        {
            wrapped.Stop();
            wrapped.EndRead();
            if (Volatile.Read(ref _closed) == 0 && Volatile.Read(ref _closing) == 0)
                _ = Task.Run(() => Close(new NetherNetException($"nethernet: data channel \"{reliability.Label()}\" closed by remote peer")));
        };

        if (StoreChannel(reliability, wrapped) is not null)
            _ = Task.Run(() => Close(new NetherNetException($"nethernet: data channel created for same reliability parameters: \"{reliability.Label()}\"")));
    }

    internal NetherDataChannel? Channel(MessageReliability r)
    {
        _channelsLock.EnterReadLock();
        try
        {
            return _channels[(byte)r];
        }
        finally
        {
            _channelsLock.ExitReadLock();
        }
    }

    internal NetherDataChannel? StoreChannel(MessageReliability r, NetherDataChannel ch)
    {
        _channelsLock.EnterWriteLock();
        try
        {
            var existing = _channels[(byte)r];
            if (existing is null) _channels[(byte)r] = ch;
            return existing;
        }
        finally
        {
            _channelsLock.ExitWriteLock();
        }
    }

    private NetherDataChannel?[] SnapshotChannels()
    {
        _channelsLock.EnterReadLock();
        try
        {
            return (NetherDataChannel?[])_channels.Clone();
        }
        finally
        {
            _channelsLock.ExitReadLock();
        }
    }

    internal void HandleSignal(Signal signal)
    {
        if (_cts.IsCancellationRequested)
            throw new NetherNetException("nethernet: connection is closed", _cause);

        switch (signal.Type)
        {
            case SignalType.Candidate:
                AddRemoteCandidate(signal.Data);
                break;
            case SignalType.Error:
                var code = Signal.ParseSignalErrorCode(signal.Data);
                var cause = new NetherNetException($"nethernet: remote peer notified connection failure (code: {code})");
                Cancel(cause);
                _ = Task.Run(() => Close(cause));
                break;
            default:
                throw new NetherNetException($"unknown signal type: {signal.Type}");
        }
    }

    internal void AddRemoteCandidate(string raw)
    {
        var candidate = IceCandidateParser.ParseRemoteCandidate(raw);
        var normalized = NormalizeCandidateString(raw);
        try
        {
            Peer.addIceCandidate(new RTCIceCandidateInit
            {
                candidate = normalized,
                sdpMid = "0",
                sdpMLineIndex = 0,
            });
        }
        catch (Exception e)
        {
            throw new NetherNetException("add remote candidate", e);
        }

        lock (_candidatesLock)
        {
            if (_remoteCandidates.Count == 0) CandidateReceived.TrySetResult();
            _remoteCandidates.Add(candidate);
        }
    }

    private static string NormalizeCandidateString(string raw)
    {
        var s = raw.Trim();
        if (s.StartsWith("a=", StringComparison.Ordinal)) s = s[2..];
        if (!s.StartsWith("candidate:", StringComparison.Ordinal)) s = "candidate:" + s;
        return s;
    }

    private ulong BufferedAmount()
    {
        ulong total = 0;
        foreach (var ch in SnapshotChannels())
        {
            if (ch is not null && ch.ReadyState == RTCDataChannelState.open)
                total += ch.BufferedAmount;
        }
        return total;
    }

    private void Drain(int timeoutMs)
    {
        if (BufferedAmount() == 0)
            return;
        var sw = Stopwatch.StartNew();
        while (BufferedAmount() != 0)
        {
            if (_cts.IsCancellationRequested)
                return;
            var remaining = timeoutMs - (int)sw.ElapsedMilliseconds;
            if (remaining <= 0)
                return;
            if (_cts.Token.WaitHandle.WaitOne(Math.Min(DrainPollIntervalMs, remaining)))
                return;
        }
        if (!_cts.IsCancellationRequested)
            _cts.Token.WaitHandle.WaitOne(CloseLingerMs);
    }

    public void Close()
    {
        Drain(CloseDrainTimeoutMs);
        Volatile.Write(ref _closing, 1);
        if (!_cts.IsCancellationRequested)
        {
            foreach (var ch in SnapshotChannels())
            {
                try
                {
                    ch?.Close();
                }
                catch (Exception)
                {
                    // ignored.
                }
            }
        }
        Close(null);
    }

    public void Abort() => Close(null);

    private void Cancel(Exception? cause)
    {
        if (cause is not null)
            Interlocked.CompareExchange(ref _cause, cause, null);
        try
        {
            _cts.Cancel();
        }
        catch (Exception)
        {
            // ignored.
        }
    }

    internal void Close(Exception? cause)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        if (cause is not null)
            Interlocked.CompareExchange(ref _cause, cause, null);
        try
        {
            _cts.Cancel();
        }
        catch (Exception)
        {
            // ignored.
        }
        Negotiator?.HandleClose(this);

        var channels = SnapshotChannels();
        foreach (var ch in channels)
        {
            ch?.Stop();
        }

        try
        {
            Peer.close();
        }
        catch (Exception)
        {
            // ignored.
        }

        _ = Task.Run(async () =>
        {
            await Task.Delay(ReadLoopEndTimeoutMs).ConfigureAwait(false);
            foreach (var ch in channels)
                ch?.EndRead();
        });
    }

    public void Dispose()
    {
        Close();
        _cts.Dispose();
        _readLock.Dispose();
    }
}