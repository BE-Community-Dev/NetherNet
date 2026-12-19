# NetherNet
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8.0-512BD4)](src/NetherNet/NetherNet.csproj)
> [English](README.md)
NetherNet 网络协议的纯 C# 实现，面向 Minecraft 基岩版与实时应用。本库通过 WebRTC 数据通道提供点对点消息传输，包含 DTLS 身份断言、ICE 协商，以及可插拔的 HTTP / 局域网信令。
本项目是 NetherNet 协议的 C# 实现。
---
## 安装
### 环境要求
- [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) 或更高版本
### 添加到项目
```bash
dotnet add package ArkMirage.NetherNet
dotnet add package ArkMirage.NetherNet.Endpoint
```
或添加项目引用：
```xml
<ItemGroup>
  <ProjectReference Include="path/to/src/NetherNet/NetherNet.csproj" />
  <ProjectReference Include="path/to/src/NetherNet.Endpoint/NetherNet.Endpoint.csproj" />
</ItemGroup>
```
---
## 快速开始
### 启动服务端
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
            conn.Send(data, MessageReliability.Reliable); // 回显
        }
    });
}
```
### 客户端连接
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
### 探测服务端状态（HTTP）
```csharp
var client = NetherNet.Endpoint.Client.New();
var status = await client.StatusAsync(CancellationToken.None, "http://127.0.0.1:19132");
Console.WriteLine($"{status.ServerName}: {status.PlayerCount}/{status.MaxPlayerCount} ({status.Version})");
```
`PingContextAsync` 返回以 RakNet pong 数据编码的同一份服务端信息。`ProbeRequest` 用于构建尚未发送的 `GET /v1/join` 探测请求：它保留端点 URL 上已有的查询参数，并按顺序添加 `ClientInfo` 与客户端 network ID 查询参数。

在 `ClientConfig.ClientInfo` 中设置 `Version`、`Protocol`、`Platform` 可在探测、状态查询和加入请求中携带客户端元数据。`Client.SignalAsync` 接受任意 2xx SDP 应答，拒绝超过 1 MiB 的应答，并在 HTTP 响应非 2xx 时抛出 `NetherNet.Endpoint.StatusError`（包含 `Method`、`URL`、`StatusCode`、`Status`）。
### 局域网发现
同一网络中的 NetherNet 节点通过 UDP **7551** 端口以加密广播包互相发现。服务端信息通过 `ServerData` 对外广播：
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
使用 `new NetherNet.Discovery.ListenConfig { DisableRequests = true }.Listen(":7551")` 可启动发现监听器；传入空地址时会绑定 UDP 7551 端口，若该端口不可用则回退到临时端口。可靠的局域网信令会持续重传直到收到确认，同时仍兼容旧版普通消息包。仅对外公告服务端而不发送发现请求时，可设置 `DisableRequests`。
---
## API 概览
### 核心类型
| 类型 | 说明 |
|------|------|
| `Listener` | 服务端监听器 —— 基于 `ISignaling` 传输协商入站连接并接受连接 |
| `Dialer` | 客户端拨号器 —— 向远端 network ID 协商出站连接 |
| `Conn` | 连接实例 —— 通过 `Send()` / `ReceiveAsync()` 收发数据 |
| `Identity` | P-384 身份密钥，用于签名与校验 DTLS 指纹断言 |
| `RemoteIdentity` | 远端身份断言，包含令牌、提供方、`PublicKey()` 与 `Verify()`；`IdentityData` 为已弃用别名 |
| `Description` | 传输参数（ICE、DTLS、最大消息尺寸）、身份与候选列表；可通过 `DescriptionParser.ParseDescription(SdpSession)` 解析 |
| `Signal` | 信令消息（`CONNECTREQUEST`、`CONNECTRESPONSE`、`CANDIDATEADD`、`CONNECTERROR`） |
| `ISignaling` | 传输接口，由 HTTP 与局域网信令后端实现 |
| `MessageReliability` | 数据通道可靠性等级枚举 |
| `Addr` | 连接的本地或远端地址，包含 ICE 候选 |
| `NetherNetException` | 本库抛出的错误类型 |
### 身份
- `Identity.ServerIdentity(privateKey, domain)` 创建自签名服务端 JWT，其 `cpk` 声明为 JWK。
- `Identity.SelfSignedIdentity(privateKey, domain)` 创建自签名客户端 JWT，其 `cpk` 声明为 Base64 编码的 DER 公钥。
- `Identity.Sign(Description)` 返回 `RemoteIdentity`，不会修改传入的描述对象；编码前需将其赋值给 `Description.Identity`。
- `RemoteIdentity.PublicKey(selfSigned)` 从 JWT 的 `cpk` 声明提取公钥（`selfSigned` 为 `true` 时会验证 JWT 签名）；`RemoteIdentity.Verify(Description, ECDsa)` 校验分离式指纹断言。
- `GenerateServerIdentity` 与 `IdentityData` 作为 `ServerIdentity` 与 `RemoteIdentity` 的已弃用兼容别名保留。
### 消息可靠性
| 等级 | 值 | 数据通道 | 说明 |
|------|----|----------|------|
| `Reliable` | 0 | `ReliableDataChannel` | 可靠且有序（默认） |
| `Unreliable` | 1 | `UnreliableDataChannel` | 无序且限制重传 —— 仅支持单段消息 |
### 信令后端
| 类型 | 说明 |
|------|------|
| `NetherNet.Endpoint.Handler` | HTTP 服务端信令 —— 提供 `GET /v1/join` 与 `POST /v1/join/{networkId}` |
| `NetherNet.Endpoint.Client` | HTTP 客户端信令 —— 通过 URL 加入服务端，并支持 `ProbeRequest` 探测与状态查询 |
| `NetherNet.Endpoint.ClientInfo` | 客户端版本、协议与平台元数据，用于编码请求查询参数 |
| `NetherNet.Endpoint.StatusError` | `Client.SignalAsync` 在 HTTP 响应非 2xx 时抛出的类型化错误 |
| `NetherNet.Discovery.Listener` | 基于 UDP 的局域网发现信令（默认端口 7551），支持可靠信令投递 |
### 配置
```csharp
public sealed class Dialer
{
    public ulong ConnectionID;                                        // 连接 ID（为 0 时随机生成）
    public Action<string>? Log;                                       // 日志回调
    public Identity? Identity;                                        // 用于签名断言的客户端身份
    public Func<CancellationToken, RemoteIdentity, Task<ECDsa?>>? VerifyServerIdentity; // 校验服务端身份；返回 null 时使用其 cpk 声明
    [Obsolete("Use VerifyServerIdentity instead.")]
    public Func<CancellationToken, string, string, Task<ECDsa?>>? VerifyServerToken;    // 旧版令牌/域名回调
    public bool AllowIdentitylessServer;                              // 允许不带身份的服务端应答
    public IceGatherPolicy IceGatherPolicy;                           // ICE 候选收集策略
    public Func<CancellationToken, Task<Credentials?>>? Credentials;  // ICE 服务器凭据
    public bool DisableTrickleICE;                                    // 关闭 trickle ICE
}
public sealed class ListenConfig
{
    public Action<string>? Log;                                       // 日志回调
    public Func<CancellationToken, Conn, CancellationTokenSource?>? ConnContext;       // 按连接创建上下文
    public Func<CancellationToken, CancellationTokenSource?>? NegotiationContext;      // 按协商创建上下文
    public Func<CancellationToken, Task<Identity>>? IssueServerIdentity;               // 服务端身份工厂
    public Func<CancellationToken, RemoteIdentity, Task<ECDsa?>>? VerifyClientIdentity; // 校验客户端身份；返回 null 时使用其 cpk 声明
    [Obsolete("Use VerifyClientIdentity instead.")]
    public Func<CancellationToken, string, Task<ECDsa?>>? VerifyClientToken;            // 旧版令牌回调
    public bool AllowAnonymous;                                       // 允许不带身份的客户端
    public IceGatherPolicy IceGatherPolicy;                           // ICE 候选收集策略
    public bool DisableTrickleICE;                                    // 关闭 trickle ICE（默认 false）
}
```
---
## 说明
- `Conn.Close()` 最多等待 3 秒让远端确认已缓存的数据，随后短暂停留以确保投递再关闭传输层。`Conn.Abort()` 会立即关闭。`Conn.Latency` 通过 STUN 绑定交换估算单程延迟（RTT 的一半）。
- 对等连接会通告与原版一致的 5 MiB SCTP 接收窗口（对应 libwebrtc `dcsctp`）。由于 SIPSorcery 10.0.23 仍将窗口硬编码为 256 KiB 且未提供公开配置项，`Peer.CreatePeer` 针对该版本应用了兼容补丁。
- `Status.RakNet()` 会将自由文本字段中的 `;` 替换为空格，并在每次调用时生成随机时间戳字段，与上游 Go 实现保持一致。
---
## 许可证
本项目基于 [GNU 通用公共许可证 v3.0](LICENSE) 授权。
