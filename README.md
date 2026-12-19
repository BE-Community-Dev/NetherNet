# NetherNet
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8.0-512BD4)](src/NetherNet/NetherNet.csproj)
> [Chinese](readme_zh.md)
A pure C# implementation of the NetherNet networking protocol for Minecraft Bedrock and real-time applications. This library provides peer-to-peer message transport over WebRTC data channels, with DTLS identity assertions, ICE negotiation, and pluggable HTTP or LAN signaling.
This is a C# implementation of the NetherNet protocol.
---
## Installation
### Requirements
- [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) or later
### Add to your project
```bash
dotnet add package ArkMirage.NetherNet
dotnet add package ArkMirage.NetherNet.Endpoint
```
Or add a project reference:
```xml
<ItemGroup>
  <ProjectReference Include="path/to/src/NetherNet/NetherNet.csproj" />
  <ProjectReference Include="path/to/src/NetherNet.Endpoint/NetherNet.Endpoint.csproj" />
</ItemGroup>
```
---
## Quick Start
### Start a server
```csharp
using NetherNet;
using NetherNet.Endpoint;

var server = Handler.New();
var listener = await new ListenConfig
{
    AllowAnonymous = true,
    DisableTrickleICE = true,
    Log = Console.WriteLine,
}.ListenAsync(server);
server.Start("0.0.0.0:19132");

Console.WriteLine("listening on NetherNet, address=0.0.0.0:19132");
while (true)
{
    var conn = await listener.AcceptAsync();
    Console.WriteLine($"connected remoteAddr={conn.RemoteAddr()} localAddr={conn.LocalAddr()}");
    _ = Task.Run(async () =>
    {
        while (true)
        {
            byte[] data = await conn.ReceiveAsync(MessageReliability.Reliable);
            conn.Send(data, MessageReliability.Reliable); // Echo back
        }
    });
}
```
### Connect as a client
```csharp
using NetherNet;
using NetherNet.Endpoint;

var client = Client.New();
using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
var conn = await new Dialer
{
    DisableTrickleICE = true,
    Log = Console.WriteLine,
}.DialContextAsync(cts.Token, "http://127.0.0.1:19132", client);

Console.WriteLine($"Connected to {conn.RemoteAddr()}");
conn.Send(System.Text.Encoding.UTF8.GetBytes("Hello, NetherNet!"), MessageReliability.Reliable);
byte[] response = await conn.ReceiveAsync(MessageReliability.Reliable);
Console.WriteLine($"Received: {System.Text.Encoding.UTF8.GetString(response)}");
conn.Close();
```
### Ping a server (HTTP status)
```csharp
var client = NetherNet.Endpoint.Client.New();
var status = await client.StatusAsync(CancellationToken.None, "http://127.0.0.1:19132");
Console.WriteLine($"{status.ServerName}: {status.PlayerCount}/{status.MaxPlayerCount} ({status.Version})");
```
`PingContextAsync` returns the same server information encoded as RakNet pong data. `ProbeRequest` builds the unsent `GET /v1/join` discovery request, preserving any query already on the endpoint URL and adding `ClientInfo` plus the client network ID as query parameters.

Set `ClientConfig.ClientInfo` (`Version`, `Protocol`, `Platform`) to send client metadata on probe, status, and join requests. `Client.SignalAsync` accepts any 2xx SDP answer, rejects answers larger than 1 MiB, and throws `NetherNet.Endpoint.StatusError` (`Method`, `URL`, `StatusCode`, `Status`) for non-2xx HTTP responses.
### LAN discovery
NetherNet peers on the same network discover each other over UDP port **7551** using encrypted broadcast packets. Server information is advertised with `ServerData`:
```csharp
using NetherNet.Discovery;

byte[] pongData = new ServerData
{
    ServerName = "My Server",
    Protocol = 686,
    VersionString = "1.21.0",
    LevelName = "Bedrock level",
    GameType = GameType.Survival,
    PlayerCount = 0,
    MaxPlayerCount = 10,
    AcceptsOnlineAuth = true,
    AcceptsSelfSignedAuth = true,
    ConnectionType = 4,
}.MarshalBinary();
```
`new NetherNet.Discovery.ListenConfig { DisableRequests = true }.Listen(":7551")` starts a discovery listener; an empty address binds UDP port 7551 and falls back to an ephemeral port when that port is unavailable. Reliable LAN signals are retransmitted until acknowledged, while legacy plain message packets remain supported. Use `DisableRequests` for a listener that only announces a server without sending discovery requests.
---
## API Overview
### Core Types
| Type | Description |
|------|-------------|
| `Listener` | Server listener — negotiates inbound connections over an `ISignaling` transport and accepts them |
| `Dialer` | Client dialer — negotiates an outbound connection to a remote network ID |
| `Conn` | Connection instance — provides `Send()` / `ReceiveAsync()` for data exchange |
| `Identity` | P-384 identity key used to sign and verify DTLS fingerprint assertions |
| `RemoteIdentity` | Remote identity assertion with token, provider, `PublicKey()` and `Verify()`; `IdentityData` is an obsolete alias |
| `Description` | Transport parameters (ICE, DTLS, max message size), identity, and candidates; parse with `DescriptionParser.ParseDescription(SdpSession)` |
| `Signal` | Signaling message (`CONNECTREQUEST`, `CONNECTRESPONSE`, `CANDIDATEADD`, `CONNECTERROR`) |
| `ISignaling` | Transport interface implemented by the HTTP and LAN signaling backends |
| `MessageReliability` | Enum of available data channel reliability levels |
| `Addr` | Local or remote address of a connection, including ICE candidates |
| `NetherNetException` | Error type thrown by the library |
### Identity
- `Identity.ServerIdentity(privateKey, domain)` creates a self-signed server JWT whose `cpk` claim is a JWK.
- `Identity.SelfSignedIdentity(privateKey, domain)` creates a self-signed client JWT whose `cpk` claim is a base64-encoded DER public key.
- `Identity.Sign(Description)` returns a `RemoteIdentity` without mutating the description; assign it to `Description.Identity` before encoding.
- `RemoteIdentity.PublicKey(selfSigned)` extracts the public key from the JWT `cpk` claim (verifying the JWT signature when `selfSigned` is true); `RemoteIdentity.Verify(Description, ECDsa)` validates the detached fingerprint assertion.
- `GenerateServerIdentity` and `IdentityData` remain as obsolete compatibility aliases for `ServerIdentity` and `RemoteIdentity`.
### Message Reliability
| Level | Value | Data Channel | Description |
|-------|-------|--------------|-------------|
| `Reliable` | 0 | `ReliableDataChannel` | Reliable and ordered (default) |
| `Unreliable` | 1 | `UnreliableDataChannel` | Unordered with limited retransmits — single-segment messages only |
### Signaling Backends
| Type | Description |
|------|-------------|
| `NetherNet.Endpoint.Handler` | HTTP server signaling — serves `GET /v1/join` and `POST /v1/join/{networkId}` |
| `NetherNet.Endpoint.Client` | HTTP client signaling — joins a server by URL, probes with `ProbeRequest`, and queries status |
| `NetherNet.Endpoint.ClientInfo` | Client version, protocol, and platform metadata encoded in request queries |
| `NetherNet.Endpoint.StatusError` | Typed non-2xx response error thrown by `Client.SignalAsync` |
| `NetherNet.Discovery.Listener` | LAN discovery signaling over UDP (default port 7551), including reliable signal delivery |
### Configuration
```csharp
public sealed class Dialer
{
    public ulong ConnectionID;                                        // Connection ID (random when zero)
    public Action<string>? Log;                                       // Log callback
    public Identity? Identity;                                        // Client identity for signed assertions
    public Func<CancellationToken, RemoteIdentity, Task<ECDsa?>>? VerifyServerIdentity; // Verify server identity; return null to use its cpk claim
    [Obsolete("Use VerifyServerIdentity instead.")]
    public Func<CancellationToken, string, string, Task<ECDsa?>>? VerifyServerToken;   // Legacy token/domain callback
    public bool AllowIdentitylessServer;                              // Accept answers without an identity
    public IceGatherPolicy IceGatherPolicy;                           // ICE candidate gathering policy
    public Func<CancellationToken, Task<Credentials?>>? Credentials;  // ICE server credentials
    public bool DisableTrickleICE;                                    // Disable trickle ICE
}
public sealed class ListenConfig
{
    public Action<string>? Log;                                       // Log callback
    public Func<CancellationToken, Conn, CancellationTokenSource?>? ConnContext;       // Per-connection context
    public Func<CancellationToken, CancellationTokenSource?>? NegotiationContext;      // Per-negotiation context
    public Func<CancellationToken, Task<Identity>>? IssueServerIdentity;               // Server identity factory
    public Func<CancellationToken, RemoteIdentity, Task<ECDsa?>>? VerifyClientIdentity; // Verify client identity; return null to use its cpk claim
    [Obsolete("Use VerifyClientIdentity instead.")]
    public Func<CancellationToken, string, Task<ECDsa?>>? VerifyClientToken;            // Legacy token callback
    public bool AllowAnonymous;                                       // Allow clients without an identity
    public IceGatherPolicy IceGatherPolicy;                           // ICE candidate gathering policy
    public bool DisableTrickleICE;                                    // Disable trickle ICE (false by default)
}
```
---
## Notes
- `Conn.Close()` waits up to 3 seconds for the peer to acknowledge buffered data, lingers briefly for delivery, and then closes its transports. `Conn.Abort()` closes immediately. `Conn.Latency` estimates half the round-trip time from STUN binding exchanges.
- Peer connections advertise vanilla's 5 MiB SCTP receive window, matching libwebrtc `dcsctp`. SIPSorcery 10.0.23 still hardcodes a 256 KiB window without a public option, so `Peer.CreatePeer` applies a compatibility patch for that version.
- `Status.RakNet()` sanitizes `;` in free-text fields and generates a random timestamp field on each call, matching the upstream Go implementation.
---
## License
This project is licensed under the [GNU General Public License v3.0](LICENSE).
