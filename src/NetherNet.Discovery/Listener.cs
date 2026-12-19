using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace NetherNet.Discovery;

public sealed class ListenConfig
{
    public ulong NetworkID;
    public IPEndPoint? BroadcastAddress;
    public bool DisableRequests;
    public Action<string>? Log;

    public Listener Listen(string addr)
    {
        var networkID = NetworkID == 0 ? NetherNet.Dialer.RandomUInt64() : NetworkID;
        var conf = new ListenConfig
        {
            NetworkID = networkID,
            BroadcastAddress = BroadcastAddress,
            DisableRequests = DisableRequests,
            Log = Log,
        };

        var (socket, _, dualStack) = BindDiscoverySocket(addr);
        var listener = new Listener(socket, conf, dualStack);
        if (dualStack)
            JoinMulticast6(socket, LocalNetworks(), conf.Log);
        listener.Start();
        return listener;
    }

    private static (Socket Socket, IPEndPoint Local, bool DualStack) BindDiscoverySocket(string addr)
    {
        if (addr.Length == 0)
        {
            try
            {
                return BindAny(DefaultPort);
            }
            catch
            {
                return BindAny(0);
            }
        }

        if (addr[0] == ':')
        {
            if (!int.TryParse(addr[1..], NumberStyles.None, CultureInfo.InvariantCulture, out var port)
                || port < 0 || port > 65535)
                throw new NetherNetException($"invalid address: {addr}");
            return BindAny(port);
        }

        var socket = BindEndpoint(ParseEndpoint(addr), out var local, out var dualStack);
        return (socket, local, dualStack);
    }

    private const int DefaultPort = Listener.DefaultPort;

    private static (Socket Socket, IPEndPoint Local, bool DualStack) BindAny(int port)
    {
        Socket? v6 = null;
        try
        {
            v6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
            v6.DualMode = true;
            ConfigureSocket(v6);
            v6.Bind(new IPEndPoint(IPAddress.IPv6Any, port));
            return (v6, (IPEndPoint)v6.LocalEndPoint!, true);
        }
        catch (SocketException e)
        {
            v6?.Dispose();
            if (!IsIPv6Unavailable(e))
                throw;
        }
        catch (NotSupportedException)
        {
            v6?.Dispose();
        }

        var v4 = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            ConfigureSocket(v4);
            v4.Bind(new IPEndPoint(IPAddress.Any, port));
            return (v4, (IPEndPoint)v4.LocalEndPoint!, false);
        }
        catch
        {
            v4.Dispose();
            throw;
        }
    }

    private static Socket BindEndpoint(IPEndPoint endpoint, out IPEndPoint local, out bool dualStack)
    {
        var family = endpoint.AddressFamily;
        var socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (family == AddressFamily.InterNetworkV6 && endpoint.Address.Equals(IPAddress.IPv6Any))
                socket.DualMode = true;
            ConfigureSocket(socket);
            socket.Bind(endpoint);
            local = (IPEndPoint)socket.LocalEndPoint!;
            dualStack = local.AddressFamily == AddressFamily.InterNetworkV6 && ToIPv4(local.Address) is null;
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static void ConfigureSocket(Socket socket)
    {
        try
        {
            socket.EnableBroadcast = true;
        }
        catch (Exception)
        {
            // A socket that cannot carry broadcasts can still serve IPv6.
        }
    }

    private static bool IsIPv6Unavailable(SocketException e)
    {
        return e.SocketErrorCode is SocketError.AddressFamilyNotSupported
            or SocketError.ProtocolNotSupported
            or SocketError.OperationNotSupported;
    }

    private static IPEndPoint ParseEndpoint(string addr)
    {
        if (IPEndPoint.TryParse(addr, out var endpoint))
            return endpoint;

        var idx = addr.LastIndexOf(':');
        if (idx > 0 && !addr.StartsWith('['))
        {
            var host = addr[..idx];
            if (int.TryParse(addr[(idx + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port)
                && port >= 0 && port <= 65535 && host.Length > 0)
            {
                try
                {
                    var addrs = Dns.GetHostAddresses(host);
                    if (addrs.Length > 0)
                    {
                        var preferred = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetworkV6)
                            ?? addrs[0];
                        return new IPEndPoint(preferred, port);
                    }
                }
                catch (Exception)
                {
                    // fall through to the invalid address error.
                }
            }
        }
        throw new NetherNetException($"invalid address: {addr}");
    }

    internal static byte[]? ToIPv4(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
            return ip.GetAddressBytes();
        if (ip.IsIPv4MappedToIPv6)
            return ip.MapToIPv4().GetAddressBytes();
        return null;
    }

    internal static void JoinMulticast6(Socket conn, List<LocalNetwork> networks, Action<string>? log)
    {
        try
        {
            conn.MulticastLoopback = false;
        }
        catch (Exception e)
        {
            log?.Invoke($"error disabling IPv6 multicast loopback: {e.Message}");
        }

        var joined = new HashSet<int>();
        foreach (var network in networks)
        {
            if (!network.JoinsMulticast6() || !joined.Add(network.InterfaceIndex))
                continue;
            try
            {
                conn.SetSocketOption(
                    SocketOptionLevel.IPv6,
                    SocketOptionName.AddMembership,
                    new IPv6MulticastOption(LocalNetwork.Multicast6Group, network.InterfaceIndex));
            }
            catch (Exception e)
            {
                log?.Invoke($"error joining IPv6 discovery group on interface {network.InterfaceIndex}: {e.Message}");
            }
        }
    }

    internal static List<LocalNetwork> LocalNetworks()
    {
        var networks = new List<LocalNetwork>();
        NetworkInterface[] interfaces;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (Exception)
        {
            return networks;
        }

        foreach (var iface in interfaces)
        {
            if (iface.OperationalStatus != OperationalStatus.Up)
                continue;

            IPInterfaceProperties properties;
            try
            {
                properties = iface.GetIPProperties();
            }
            catch (Exception)
            {
                continue;
            }

            var ifIndex = 0;
            try
            {
                ifIndex = properties.GetIPv6Properties()?.Index ?? 0;
            }
            catch (Exception)
            {
                // ignored.
            }
            if (ifIndex == 0)
            {
                try
                {
                    ifIndex = properties.GetIPv4Properties()?.Index ?? 0;
                }
                catch (Exception)
                {
                    // ignored.
                }
            }

            var multicast = iface.SupportsMulticast;
            foreach (var unicast in properties.UnicastAddresses)
            {
                var address = unicast.Address;
                var bits = address.AddressFamily switch
                {
                    AddressFamily.InterNetwork => 32,
                    AddressFamily.InterNetworkV6 => 128,
                    _ => 0,
                };
                if (bits == 0)
                    continue;

                var prefixLength = bits;
                try
                {
                    prefixLength = unicast.PrefixLength;
                }
                catch (Exception)
                {
                    // ignored.
                }
                networks.Add(new LocalNetwork
                {
                    IP = address,
                    Mask = PrefixMask(prefixLength, bits),
                    InterfaceIndex = ifIndex,
                    Multicast = multicast,
                });
            }
        }
        return networks;
    }

    private static byte[] PrefixMask(int prefixLength, int bits)
    {
        if (prefixLength < 0) prefixLength = 0;
        if (prefixLength > bits) prefixLength = bits;
        var mask = new byte[bits / 8];
        for (var i = 0; i < mask.Length; i++)
        {
            var remaining = prefixLength - i * 8;
            if (remaining >= 8) mask[i] = 0xFF;
            else if (remaining > 0) mask[i] = (byte)(0xFF << (8 - remaining));
        }
        return mask;
    }

    internal static IPAddress? DirectedBroadcast(LocalNetwork network)
    {
        var ip = ToIPv4(network.IP);
        if (ip is null)
            return null;

        var mask = network.Mask;
        if (mask.Length == 16)
            mask = mask[12..];
        if (mask.Length != 4)
            return null;

        if (ip[0] == 127)
            return null;
        if (ip[0] == 169 && ip[1] == 254)
            return null;
        if ((ip[0] & mask[0]) == 0)
            return null;

        var broadcast = new byte[4];
        for (var i = 0; i < 4; i++)
            broadcast[i] = (byte)(ip[i] | ~mask[i]);
        return new IPAddress(broadcast);
    }

    internal static List<IPEndPoint> BroadcastDomain(
        IReadOnlyList<LocalNetwork> networks, int port, bool dualStack)
    {
        var domain = new List<IPEndPoint>();
        static long GetScopeId(IPAddress address)
            => address.AddressFamily == AddressFamily.InterNetworkV6 ? address.ScopeId : 0;
        void Add(IPAddress ip, long scopeID)
        {
            var bytes = ip.GetAddressBytes();
            foreach (var existing in domain)
            {
                if (GetScopeId(existing.Address) == scopeID
                    && existing.Address.GetAddressBytes().AsSpan().SequenceEqual(bytes))
                    return;
            }
            var address = ip.AddressFamily == AddressFamily.InterNetwork
                ? ip
                : new IPAddress(bytes, scopeID);
            domain.Add(new IPEndPoint(address, port));
        }

        foreach (var network in networks)
        {
            var broadcast = DirectedBroadcast(network);
            if (broadcast is not null)
                Add(broadcast, 0);
            else if (dualStack && network.SendsMulticast6())
                Add(LocalNetwork.Multicast6Group, network.InterfaceIndex);
        }
        return domain;
    }
}

internal sealed class LocalNetwork
{
    internal static readonly IPAddress Multicast6Group = IPAddress.Parse("ff02::1");

    public IPAddress IP = IPAddress.None;
    public byte[] Mask = Array.Empty<byte>();
    public int InterfaceIndex;
    public bool Multicast;

    public bool JoinsMulticast6()
        => Multicast && ListenConfig.ToIPv4(IP) is null && !IPAddress.IsLoopback(IP);

    public bool SendsMulticast6()
        => JoinsMulticast6() && !IP.IsIPv6LinkLocal;
}

public sealed class Listener : NetherNet.ISignaling
{
    public const int DefaultPort = 7551;
    private const int MaxUdpPacketSize = 65535;
    private const long ReceivedLifetimeMs = 15_000;
    private const int MaxReceived = 1024;
    private const long AddressLifetimeSeconds = 60;
    private const long ResponseLifetimeSeconds = 5;

    private static readonly TimeSpan[] ResendDelays =
    {
        TimeSpan.FromMilliseconds(100),
        TimeSpan.FromMilliseconds(200),
        TimeSpan.FromMilliseconds(400),
        TimeSpan.FromMilliseconds(500),
        TimeSpan.FromMilliseconds(500),
        TimeSpan.FromMilliseconds(500),
        TimeSpan.FromMilliseconds(500),
    };

    private readonly Socket _socket;
    private readonly ListenConfig _conf;
    private readonly bool _dualStack;
    private readonly CancellationTokenSource _closedCts = new();

    private volatile byte[]? _pongData;

    private readonly Dictionary<ulong, AddressInfo> _addresses = new();
    private readonly object _addressesLock = new();

    private readonly Dictionary<uint, NetherNet.INotifier> _notifiers = new();
    private readonly object _notifiersLock = new();
    private uint _notifyCount;

    private readonly Dictionary<ulong, ResponseInfo> _responses = new();
    private readonly object _responsesLock = new();

    private readonly ulong _nonce;
    private ulong _sequence;
    private readonly ConcurrentDictionary<ReliableKey, byte> _pending = new();
    private readonly Dictionary<ReliableKey, long> _received = new();
    private readonly object _receivedLock = new();

    private readonly List<IPEndPoint> _domain = new();

    private int _closed;

    internal Listener(Socket socket, ListenConfig conf, bool dualStack)
    {
        _socket = socket;
        _conf = conf;
        _dualStack = dualStack;
        _nonce = NetherNet.Dialer.RandomUInt64();
    }

    public static Listener Listen(string addr) => new ListenConfig().Listen(addr);

    internal void Start()
    {
        _ = Task.Run(ListenLoop);
        if (!_conf.DisableRequests)
            _ = Task.Run(BackgroundAsync);
    }

    public CancellationToken Context => _closedCts.Token;

    public Exception? ContextCause { get; private set; }

    public string NetworkID() => _conf.NetworkID.ToString(CultureInfo.InvariantCulture);

    public Task<Credentials?> CredentialsAsync(CancellationToken ctx)
    {
        if (Volatile.Read(ref _closed) != 0)
            return Task.FromException<Credentials?>(new NetherNetException("nethernet: listener is closed"));
        return Task.FromResult<Credentials?>(null);
    }

    public Action Notify(NetherNet.INotifier n)
    {
        if (n is null) throw new ArgumentNullException(nameof(n));
        lock (_notifiersLock)
        {
            var i = _notifyCount;
            _notifiers[i] = n;
            _notifyCount++;
            return () =>
            {
                lock (_notifiersLock)
                {
                    _notifiers.Remove(i);
                }
            };
        }
    }

    public async Task SignalAsync(CancellationToken ctx, NetherNet.Signal signal)
    {
        if (ctx.IsCancellationRequested)
            throw new NetherNetException("nethernet: operation canceled");
        if (Volatile.Read(ref _closed) != 0)
            throw new NetherNetException("nethernet: listener is closed");

        if (!ulong.TryParse(signal.NetworkID, NumberStyles.None, CultureInfo.InvariantCulture, out var networkID))
            throw new NetherNetException("parse network ID as uint64: invalid syntax");

        AddressInfo? address;
        var now = Stopwatch.GetTimestamp();
        lock (_addressesLock)
        {
            DeleteInactiveAddressesLocked(now);
            address = _addresses.TryGetValue(networkID, out var a) ? a : null;
        }
        if (address is null)
            throw new NetherNetException($"no address found for network ID: {networkID}");

        var packet = new MessagePacket { RecipientID = networkID, Data = signal.ToString() };
        if (address.Version == 0)
            Write(packet, address.EndPoint);
        else
            WriteReliable(packet, address.EndPoint);

        await Task.CompletedTask.ConfigureAwait(false);
    }

    public Dictionary<ulong, byte[]> Responses()
    {
        var now = Stopwatch.GetTimestamp();
        lock (_responsesLock)
        {
            var expired = new List<ulong>();
            foreach (var kv in _responses)
            {
                if (Stopwatch.GetElapsedTime(kv.Value.Timestamp, now) > TimeSpan.FromSeconds(ResponseLifetimeSeconds))
                    expired.Add(kv.Key);
            }
            foreach (var key in expired) _responses.Remove(key);

            var result = new Dictionary<ulong, byte[]>(_responses.Count);
            foreach (var kv in _responses)
                result[kv.Key] = kv.Value.Data;
            return result;
        }
    }

    public void ServerData(ServerData d)
    {
        byte[] b;
        try
        {
            b = d.MarshalBinary();
        }
        catch (Exception e)
        {
            _conf.Log?.Invoke($"error marshaling server data: {e.Message}");
            return;
        }
        _pongData = b;
    }

    public void PongData(byte[] b)
    {
        var parts = Encoding.UTF8.GetString(b).Split(';');
        if (parts.Length < 9)
        {
            _conf.Log?.Invoke($"unexpected pong data format: {Encoding.UTF8.GetString(b)}");
            return;
        }
        _ = int.TryParse(parts[4], NumberStyles.Integer, CultureInfo.InvariantCulture, out var players);
        _ = int.TryParse(parts[5], NumberStyles.Integer, CultureInfo.InvariantCulture, out var maxPlayers);
        var gameType = ParsePongGameType(parts[8], out var validGameType);
        if (!validGameType)
            _conf.Log?.Invoke($"unexpected pong game type: {parts[8]}");

        ServerData(new ServerData
        {
            ServerName = parts[1],
            LevelName = parts[7],
            GameType = gameType,
            PlayerCount = players,
            MaxPlayerCount = maxPlayers,
            EditorWorld = false,
            Hardcore = false,
            AcceptsOnlineAuth = true,
            AcceptsSelfSignedAuth = true,
            ConnectionType = 4,
        });
    }

    private static int ParsePongGameType(string v, out bool valid)
    {
        switch (v.Trim().ToLowerInvariant())
        {
            case "survival":
                valid = true;
                return GameType.Survival;
            case "creative":
                valid = true;
                return GameType.Creative;
            case "adventure":
                valid = true;
                return GameType.Adventure;
            default:
                valid = false;
                return 0;
        }
    }

    private void ListenLoop()
    {
        var buffer = new byte[MaxUdpPacketSize];
        while (Volatile.Read(ref _closed) == 0)
        {
            int n;
            EndPoint from = _socket.AddressFamily == AddressFamily.InterNetworkV6
                ? new IPEndPoint(IPAddress.IPv6Any, 0)
                : new IPEndPoint(IPAddress.Any, 0);
            try
            {
                n = _socket.ReceiveFrom(buffer, ref from);
            }
            catch (Exception e)
            {
                if (Volatile.Read(ref _closed) == 0 && !IsClosedException(e))
                    _conf.Log?.Invoke($"error reading from conn: {e.Message}");
                Close();
                return;
            }

            try
            {
                HandlePacket(buffer.AsSpan(0, n).ToArray(), from);
            }
            catch (Exception e)
            {
                _conf.Log?.Invoke($"error handling packet from {from}: {e.Message}");
            }
        }
    }

    private bool SendTo(byte[] data, EndPoint addr)
    {
        if (_socket.AddressFamily == AddressFamily.InterNetworkV6
            && addr is IPEndPoint ep && ep.AddressFamily == AddressFamily.InterNetwork)
            addr = new IPEndPoint(ep.Address.MapToIPv6(), ep.Port);
        _socket.SendTo(data, SocketFlags.None, addr);
        return true;
    }

    private void Write(Packet pk, EndPoint addr)
    {
        var b = PacketCodec.Marshal(pk, _conf.NetworkID);
        SendTo(b, addr);
    }

    private void WriteReliable(MessagePacket msg, EndPoint addr)
    {
        var key = new ReliableKey(msg.RecipientID, _nonce, Interlocked.Increment(ref _sequence));
        var pk = new ReliablePacket
        {
            RecipientID = msg.RecipientID,
            Nonce = key.Nonce,
            Sequence = key.Sequence,
            SenderID = _conf.NetworkID,
            Message = msg,
        };
        var b = PacketCodec.Marshal(pk, _conf.NetworkID);

        _pending[key] = 0;
        try
        {
            SendTo(b, addr);
        }
        catch
        {
            _pending.TryRemove(key, out _);
            throw;
        }
        _ = Task.Run(() => ResendAsync(key, b, addr));
    }

    private async Task ResendAsync(ReliableKey key, byte[] data, EndPoint addr)
    {
        try
        {
            foreach (var delay in ResendDelays)
            {
                try
                {
                    await Task.Delay(delay, _closedCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                if (!_pending.ContainsKey(key))
                    return;
                try
                {
                    SendTo(data, addr);
                }
                catch (Exception)
                {
                    // ignored; the next repeat or timeout handles it.
                }
            }
        }
        finally
        {
            _pending.TryRemove(key, out _);
        }
    }

    private void HandlePacket(byte[] data, EndPoint addr)
    {
        Packet pk;
        Header header;
        try
        {
            (pk, header) = PacketCodec.UnmarshalPacket(data);
        }
        catch (Exception e)
        {
            throw new NetherNetException($"decode: {e.Message}", e);
        }

        var senderID = header.SenderID;
        if (senderID == _conf.NetworkID)
            return;

        if (pk is not RequestPacket && senderID != 0)
        {
            var now = Stopwatch.GetTimestamp();
            lock (_addressesLock)
            {
                DeleteInactiveAddressesLocked(now);
                _addresses[senderID] = new AddressInfo
                {
                    NetworkID = senderID,
                    Version = header.Version,
                    Timestamp = now,
                    EndPoint = addr,
                };
            }
        }

        switch (pk)
        {
            case RequestPacket:
                HandleRequest(addr);
                break;
            case ResponsePacket response:
                HandleResponse(response, senderID);
                break;
            case MessagePacket message:
                HandleMessage(message, senderID);
                break;
            case ReliablePacket reliable:
                HandleReliable(reliable, header, addr);
                break;
            case AcknowledgementPacket acknowledgement:
                HandleAcknowledgement(acknowledgement, senderID);
                break;
            default:
                throw new NetherNetException($"unknown packet: {pk.GetType().Name}");
        }
    }

    private void HandleRequest(EndPoint addr)
    {
        var data = _pongData;
        if (data is null) return;
        Write(new ResponsePacket { ApplicationData = data }, addr);
    }

    private void HandleResponse(ResponsePacket pk, ulong senderID)
    {
        lock (_responsesLock)
        {
            _responses[senderID] = new ResponseInfo
            {
                Data = pk.ApplicationData,
                Timestamp = Stopwatch.GetTimestamp(),
            };
        }
    }

    private void HandleMessage(MessagePacket pk, ulong senderID)
    {
        if (pk.RecipientID != _conf.NetworkID)
            return;
        if (pk.Data is "Ping" or "")
            return;

        NetherNet.Signal signal;
        try
        {
            signal = NetherNet.Signal.Parse(pk.Data);
        }
        catch (Exception e)
        {
            throw new NetherNetException($"decode signal: {e.Message}", e);
        }
        signal.NetworkID = senderID.ToString(CultureInfo.InvariantCulture);

        List<NetherNet.INotifier> notifiers;
        lock (_notifiersLock)
        {
            notifiers = new List<NetherNet.INotifier>(_notifiers.Values);
        }
        foreach (var n in notifiers)
            n.NotifySignal(signal);
    }

    private void HandleReliable(ReliablePacket pk, Header header, EndPoint addr)
    {
        if (pk.RecipientID != _conf.NetworkID)
            return;
        if (header.Version == 0 || pk.Sequence == 0)
            throw new NetherNetException($"invalid reliable packet: version {header.Version}, sequence {pk.Sequence}");
        if (pk.SenderID != header.SenderID)
            throw new NetherNetException($"encapsulated sender ID {pk.SenderID} does not match {header.SenderID}");

        var first = Receive(new ReliableKey(header.SenderID, pk.Nonce, pk.Sequence), Stopwatch.GetTimestamp());
        try
        {
            Write(new AcknowledgementPacket
            {
                RecipientID = header.SenderID,
                Nonce = pk.Nonce,
                Sequence = pk.Sequence,
            }, addr);
        }
        catch (Exception e)
        {
            _conf.Log?.Invoke($"error acknowledging reliable packet: {e.Message} from {addr}");
        }
        if (!first)
            return;
        HandleMessage(pk.Message, header.SenderID);
    }

    private bool Receive(ReliableKey key, long now)
    {
        lock (_receivedLock)
        {
            var expired = new List<ReliableKey>();
            foreach (var kv in _received)
            {
                if (Stopwatch.GetElapsedTime(kv.Value, now) > TimeSpan.FromMilliseconds(ReceivedLifetimeMs))
                    expired.Add(kv.Key);
            }
            foreach (var k in expired) _received.Remove(k);

            if (_received.ContainsKey(key))
                return false;

            if (_received.Count >= MaxReceived)
            {
                var oldest = key;
                var oldestTime = now;
                foreach (var kv in _received)
                {
                    if (kv.Value <= oldestTime)
                    {
                        oldest = kv.Key;
                        oldestTime = kv.Value;
                    }
                }
                _received.Remove(oldest);
            }

            _received[key] = now;
            return true;
        }
    }

    private void HandleAcknowledgement(AcknowledgementPacket pk, ulong senderID)
    {
        if (pk.RecipientID == _conf.NetworkID)
            _pending.TryRemove(new ReliableKey(senderID, pk.Nonce, pk.Sequence), out _);
    }

    private void DeleteInactiveAddressesLocked(long now)
    {
        var expired = new List<ulong>();
        foreach (var kv in _addresses)
        {
            if (Stopwatch.GetElapsedTime(kv.Value.Timestamp, now) >= TimeSpan.FromSeconds(AddressLifetimeSeconds))
                expired.Add(kv.Key);
        }
        foreach (var key in expired) _addresses.Remove(key);
    }

    private async Task BackgroundAsync()
    {
        Broadcast(ListenConfig.LocalNetworks);
        while (Volatile.Read(ref _closed) == 0)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(2), _closedCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            try
            {
                Broadcast(ListenConfig.LocalNetworks);
            }
            catch (Exception e)
            {
                _conf.Log?.Invoke($"error broadcasting request: {e.Message}");
            }
        }
    }

    private void Broadcast(Func<List<LocalNetwork>> networks)
    {
        if (_conf.BroadcastAddress is not null)
        {
            SendRequest(_conf.BroadcastAddress);
            return;
        }

        if (_domain.Count == 0)
        {
            _domain.AddRange(ListenConfig.BroadcastDomain(networks(), DefaultPort, _dualStack));
            SendRequest(new IPEndPoint(IPAddress.Broadcast, DefaultPort));
            return;
        }

        _domain.RemoveAll(addr => IsUnreachable(SendRequest(addr)));
    }

    private Exception? SendRequest(IPEndPoint addr)
    {
        try
        {
            Write(new RequestPacket(), addr);
            return null;
        }
        catch (Exception e)
        {
            if (Volatile.Read(ref _closed) == 0 && !IsClosedException(e))
                _conf.Log?.Invoke($"error broadcasting request to {addr}: {e.Message}");
            return e;
        }
    }

    private static bool IsUnreachable(Exception? e)
    {
        if (e is null) return false;
        if (e is AggregateException aggregate)
            return aggregate.InnerExceptions.Any(IsUnreachable);
        if (e is SocketException socket)
        {
            if (socket.SocketErrorCode is SocketError.HostUnreachable
                or SocketError.NetworkUnreachable
                or SocketError.AddressFamilyNotSupported
                or SocketError.Fault)
                return true;
            return socket.ErrorCode is 10065 or 10051 or 10047 or 10014 or 113 or 101 or 97 or 14;
        }
        return e.InnerException is not null && IsUnreachable(e.InnerException);
    }

    private static bool IsClosedException(Exception e)
        => e is ObjectDisposedException
            || (e is SocketException socket && socket.SocketErrorCode is SocketError.OperationAborted
                or SocketError.Interrupted or SocketError.Shutdown or SocketError.NotSocket);

    public void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        ContextCause = new NetherNetException("nethernet: listener is closed");
        try
        {
            _closedCts.Cancel();
        }
        catch (Exception)
        {
            // ignored.
        }
        try
        {
            _socket.Close();
        }
        catch (Exception)
        {
            // ignored.
        }
        lock (_notifiersLock)
        {
            _notifiers.Clear();
        }
    }

    private sealed class AddressInfo
    {
        public ulong NetworkID;
        public ulong Version;
        public long Timestamp;
        public EndPoint EndPoint = new IPEndPoint(IPAddress.Any, 0);
    }

    private sealed class ResponseInfo
    {
        public byte[] Data = Array.Empty<byte>();
        public long Timestamp;
    }

    private readonly record struct ReliableKey(ulong PeerID, ulong Nonce, ulong Sequence);
}
