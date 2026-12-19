using System.Globalization;
using System.Reflection;
using System.Text;
using System.Threading.Channels;
using SIPSorcery.Net;

namespace NetherNet;

internal static class Peer
{
    public static RTCConfiguration BuildConfiguration(Credentials? credentials, IceGatherPolicy policy)
    {
        var config = new RTCConfiguration
        {
            iceServers = new List<RTCIceServer>(),
            X_ICEIncludeAllInterfaceAddresses = true,
        };
        if (policy == IceGatherPolicy.Relay)
            config.iceTransportPolicy = RTCIceTransportPolicy.relay;

        if (credentials is not null && credentials.IceServers.Count > 0)
        {
            foreach (var server in credentials.IceServers)
            {
                foreach (var url in server.Urls)
                {
                    config.iceServers.Add(new RTCIceServer
                    {
                        urls = url,
                        username = server.Username,
                        credential = server.Password,
                        credentialType = RTCIceCredentialType.password,
                    });
                }
            }
        }
        return config;
    }

    public static RTCPeerConnection CreatePeer(RTCConfiguration config)
    {
        var peer = new RTCPeerConnection(config, 0, null!, false);
        ApplyVanillaSctpReceiveWindow(peer);
        return peer;
    }

    // Vanilla peers advertise a 5 MiB SCTP receive window in place of Pion's 1 MiB and
    // SIPSorcery's hardcoded 256 KiB. SIPSorcery 10.0.23 still has no public setting for it.
    private const uint VanillaSctpReceiveWindow = 5u << 20;

    private static void ApplyVanillaSctpReceiveWindow(RTCPeerConnection peer)
    {
        var oldSctp = peer.sctp ?? throw new NetherNetException("nethernet: SIPSorcery did not create an SCTP transport");
        var idParts = oldSctp.RTCSctpAssociation.ID.Split(':');
        var dtlsPort = idParts.Length > 2
            && int.TryParse(idParts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
            ? parsed
            : 0;
        var sctp = new VanillaSctpTransport(5000, 5000, dtlsPort);
        var property = typeof(RTCPeerConnection).GetProperty("sctp", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
            ?? throw new NetherNetException("nethernet: SIPSorcery RTCPeerConnection.sctp property not found");
        var setter = property.GetSetMethod(true)
            ?? throw new NetherNetException("nethernet: SIPSorcery RTCPeerConnection.sctp setter not found");
        setter.Invoke(peer, new object[] { sctp });
    }

    private sealed class VanillaSctpTransport : RTCSctpTransport
    {
        public VanillaSctpTransport(ushort sourcePort, ushort destinationPort, int dtlsPort)
            : base(sourcePort, destinationPort, dtlsPort)
        {
            var association = RTCSctpAssociation;
            var baseType = typeof(SctpAssociation);
            var arwnd = baseType.GetProperty("ARwnd", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                ?? throw new NetherNetException("nethernet: SIPSorcery SctpAssociation.ARwnd property not found");
            var arwndSetter = arwnd.GetSetMethod(true)
                ?? throw new NetherNetException("nethernet: SIPSorcery SctpAssociation.ARwnd setter not found");
            arwndSetter.Invoke(association, new object[] { VanillaSctpReceiveWindow });
            var receiverField = baseType.GetField("_dataReceiver", BindingFlags.Instance | BindingFlags.NonPublic)
                ?? throw new NetherNetException("nethernet: SIPSorcery SctpAssociation._dataReceiver field not found");
            receiverField.SetValue(association, new SctpDataReceiver(
                VanillaSctpReceiveWindow, RTCPeerSctpAssociation.DEFAULT_DTLS_MTU, 0));
        }

        protected override SctpTransportCookie GetInitAckCookie(
            ushort sourcePort,
            ushort destinationPort,
            uint remoteTag,
            uint remoteTSN,
            uint remoteARwnd,
            string remoteEndPoint,
            int lifeTimeExtension = 0)
        {
            var cookie = base.GetInitAckCookie(
                sourcePort, destinationPort, remoteTag, remoteTSN, remoteARwnd, remoteEndPoint, lifeTimeExtension);
            cookie.ARwnd = VanillaSctpReceiveWindow;
            return cookie;
        }
    }

    public static async Task<List<string>> GatherCandidatesAsync(RTCPeerConnection peer, TimeSpan timeout, CancellationToken ctx)
    {
        var candidates = new List<string>();
        var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var seen = new HashSet<string>();

        void Add(RTCIceCandidate? candidate)
        {
            if (candidate is null) return;
            var value = candidate.ToString();
            lock (candidates)
            {
                if (seen.Add(value)) candidates.Add(value);
            }
        }

        void Seed()
        {
            var channel = peer.GetRtpChannel();
            if (channel is null) return;
            foreach (var candidate in channel.Candidates) Add(candidate);
        }

        peer.onicecandidate += Add;
        peer.onicegatheringstatechange += state =>
        {
            if (state == RTCIceGatheringState.complete) done.TrySetResult(true);
        };

        if (peer.iceGatheringState == RTCIceGatheringState.complete) done.TrySetResult(true);
        Seed();

        try
        {
            await Task.WhenAny(done.Task, Task.Delay(timeout, ctx)).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Gathering timed out; use candidates collected so far.
        }
        Seed();
        lock (candidates) return new List<string>(candidates);
    }

    public static void InjectCandidates(SdpSession sdp, IEnumerable<string> candidates)
    {
        var existing = new HashSet<string>(sdp.MediaAttributeValues("candidate"));
        var prefix = "candidate:";
        foreach (var candidate in candidates)
        {
            var value = candidate.StartsWith(prefix, StringComparison.Ordinal) ? candidate : prefix + candidate;
            if (!existing.Add(value))
                continue;
            sdp.AddMediaLine("a=candidate:" + value[prefix.Length..]);
        }
        if (!sdp.TryGetMediaAttribute("end-of-candidates", out _))
            sdp.AddMediaLine("a=end-of-candidates");
    }

    public static void RemoveCandidates(SdpSession sdp)
    {
        for (var i = 0; i < 2; i++)
        {
            sdp.RemoveSessionAttribute("candidate");
            sdp.RemoveMediaAttribute("candidate");
            sdp.RemoveMediaAttribute("end-of-candidates");
            sdp.RemoveSessionAttribute("end-of-candidates");
        }
    }

    public static Description ApplyIdentity(SdpSession sdp, Identity identity)
    {
        if (sdp.TryGetMediaAttribute("fingerprint", out var fingerprint))
        {
            var parts = fingerprint.Split(' ');
            if (parts.Length == 2)
                sdp.SetMediaAttribute("fingerprint", parts[0] + " " + parts[1].ToUpperInvariant());
        }

        var desc = DescriptionParser.ParseDescription(sdp);
        desc.Identity = identity.Sign(desc);
        sdp.SetSessionAttribute("identity", Convert.ToBase64String(Encoding.UTF8.GetBytes(desc.Identity.ToJson())));
        return desc;
    }

    public static string SanitizeForPeer(string sdp)
    {
        var session = SdpSession.Parse(sdp);
        session.RemoveSessionAttribute("identity");
        return session.ToString();
    }

    public static void SignalTrickleCandidate(ISignaling signaling, Conn conn, string data)
    {
        _ = Task.Run(async () =>
        {
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(conn.Context);
                cts.CancelAfter(TimeSpan.FromSeconds(15));
                await signaling.SignalAsync(cts.Token, new Signal
                {
                    Type = SignalType.Candidate,
                    ConnectionID = conn.Id,
                    Data = data,
                    NetworkID = conn.NetworkID,
                }).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(conn.Context);
                    cts.CancelAfter(TimeSpan.FromSeconds(15));
                    await signaling.SignalAsync(cts.Token, new Signal
                    {
                        Type = SignalType.Error,
                        ConnectionID = conn.Id,
                        Data = ErrorCode.SignalingFailedToSend.ToString(),
                        NetworkID = conn.NetworkID,
                    }).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    // The connection may already be gone.
                }
                conn.Close(new NetherNetException("signal candidate", e));
            }
        });
    }

    public static void ApplyAnswererRole(RTCPeerConnection peer, DtlsRole remoteRole)
    {
        // Pion's answererRole: a remote active role makes us the DTLS server, while a
        // passive or actpass role makes us the client. SIPSorcery's createAnswer emits
        // setup:passive for any non-active local IceRole and setup:active otherwise.
        var localRole = remoteRole == DtlsRole.Client ? IceRolesEnum.passive : IceRolesEnum.active;
        peer.IceRole = localRole;
        if (localRole == IceRolesEnum.active)
            return;

        // SIPSorcery creates a client DTLS transport eagerly when accepting an offer.
        // Discard it so the transport is recreated with the negotiated server role.
        var field = typeof(RTCPeerConnection).GetField("_dtlsHandle", BindingFlags.Instance | BindingFlags.NonPublic);
        if (field is null) return;
        var handle = field.GetValue(peer);
        if (handle is null) return;
        try
        {
            handle.GetType().GetMethod("Close", Type.EmptyTypes)?.Invoke(handle, null);
        }
        catch (Exception)
        {
            // ignored.
        }
        field.SetValue(peer, null);
    }
}

/// <summary>
/// Records local ICE candidates produced by SIPSorcery from the moment a peer connection is created,
/// so trickle ICE does not miss candidates emitted during construction.
/// </summary>
internal sealed class CandidateCollector
{
    private readonly RTCPeerConnection _peer;
    private readonly object _lock = new();
    private readonly List<string> _all = new();
    private readonly HashSet<string> _seen = new();
    private readonly List<string> _pending = new();
    private readonly TaskCompletionSource<bool> _complete = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Action<string>? _forward;

    public CandidateCollector(RTCPeerConnection peer)
    {
        _peer = peer;
        peer.onicecandidate += candidate => Add(candidate);
        peer.onicegatheringstatechange += state =>
        {
            if (state == RTCIceGatheringState.complete) _complete.TrySetResult(true);
        };
        if (peer.iceGatheringState == RTCIceGatheringState.complete) _complete.TrySetResult(true);
        Seed();
    }

    private void Seed()
    {
        var channel = _peer.GetRtpChannel();
        if (channel is null) return;
        foreach (var candidate in channel.Candidates)
            Add(candidate);
    }

    private void Add(RTCIceCandidate? candidate)
    {
        if (candidate is null) return;
        var value = candidate.ToString();
        Action<string>? forward;
        lock (_lock)
        {
            if (!_seen.Add(value)) return;
            _all.Add(value);
            forward = _forward;
            if (forward is null) _pending.Add(value);
        }
        forward?.Invoke("candidate:" + value);
    }

    public void StartForwarding(Action<string> forward)
    {
        List<string> candidates;
        lock (_lock)
        {
            if (_forward is not null) return;
            _forward = forward;
            candidates = new List<string>(_pending);
            _pending.Clear();
        }
        foreach (var candidate in candidates)
            forward("candidate:" + candidate);
    }

    public List<string> Snapshot()
    {
        Seed();
        lock (_lock) return new List<string>(_all);
    }

    public async Task<List<string>> WaitAsync(TimeSpan timeout, CancellationToken ctx)
    {
        Seed();
        var deadline = Task.Delay(timeout, ctx);
        var completed = await Task.WhenAny(_complete.Task, deadline).ConfigureAwait(false);
        if (completed != _complete.Task && ctx.IsCancellationRequested)
            ctx.ThrowIfCancellationRequested();
        Seed();
        lock (_lock) return new List<string>(_all);
    }
}
