using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace NetherNet.Endpoint;

public sealed class ClientConfig
{
    public HttpClient? HttpClient;
    public Func<CancellationToken, Task<Credentials?>>? Credentials;
    public Action<string>? Logger;
    public string NetworkID = "";
    public ClientInfo ClientInfo = new();
}

public sealed class ClientInfo
{
    public string Version = "";
    public int Protocol;
    public int Platform;

    public bool Valid() => Version != "" && Protocol != 0 && Platform != 0;

    internal bool Zero() => Version == "" && Protocol == 0 && Platform == 0;

    public Dictionary<string, string> Query() => new()
    {
        ["version"] = Version,
        ["protocol"] = Protocol.ToString(CultureInfo.InvariantCulture),
        ["platform"] = Platform.ToString(CultureInfo.InvariantCulture),
    };

    internal string EncodeQuery()
        => $"version={QueryEscape(Version)}&protocol={Protocol.ToString(CultureInfo.InvariantCulture)}&platform={Platform.ToString(CultureInfo.InvariantCulture)}";

    internal static string QueryEscape(string value)
        => Uri.EscapeDataString(value).Replace("%20", "+");
}

public sealed class StatusError : Exception
{
    public string Method = "";
    public string URL = "";
    public int StatusCode;
    public string Status = "";

    public override string Message => $"{Method} {URL}: {Status}";
}

public sealed class Client : ISignaling, ITrickleIceDisabler
{
    private const long MaxSdpBodySize = 1 << 20;

    private readonly ClientConfig _conf;
    private readonly Dictionary<uint, INotifier> _notifiers = new();
    private readonly object _notifiersLock = new();
    private uint _notifyCount;

    public Client(ClientConfig conf)
    {
        conf.HttpClient ??= new HttpClient();
        conf.NetworkID = string.IsNullOrEmpty(conf.NetworkID) ? Dialer.RandomUInt64().ToString() : conf.NetworkID;
        conf.ClientInfo ??= new ClientInfo();
        _conf = conf;
    }

    public static Client New() => new(new ClientConfig());

    public static Client New(ClientConfig conf) => new(conf);

    public async Task<byte[]> PingContextAsync(CancellationToken ctx, string address)
    {
        var status = await StatusAsync(ctx, address).ConfigureAwait(false);
        return status.RakNet();
    }

    public HttpRequestMessage ProbeRequest(CancellationToken ctx, string endpoint)
    {
        var info = _conf.ClientInfo;
        if (!info.Zero() && !info.Valid())
            throw new NetherNetException("nethernet/endpoint: malformed ClientConfig.ClientInfo");
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var u))
            throw new NetherNetException($"parse endpoint: {endpoint}");

        var requestUrl = ProbeUrl(u);
        var request = new HttpRequestMessage(HttpMethod.Get, requestUrl);
        request.Headers.TryAddWithoutValidation("User-Agent", "libhttpclient/1.0.0.0");
        return request;
    }

    private Uri ProbeUrl(Uri baseUri)
    {
        string? extraQuery = null;
        if (_conf.ClientInfo.Valid())
            extraQuery = $"{_conf.ClientInfo.EncodeQuery()}&id={ClientInfo.QueryEscape(NetworkID())}";
        return JoinUrl(baseUri, new[] { "v1", "join" }, extraQuery);
    }

    public async Task<Status> StatusAsync(CancellationToken ctx, string address)
    {
        Uri u;
        try
        {
            u = ParseUrl(address);
        }
        catch (Exception e)
        {
            throw new NetherNetException($"parse address: {e.Message}", e);
        }
        var info = _conf.ClientInfo;
        if (!info.Zero() && !info.Valid())
            throw new NetherNetException("nethernet/endpoint: malformed ClientConfig.ClientInfo");

        var requestUrl = ProbeUrl(u);
        using var request = new HttpRequestMessage(HttpMethod.Get, requestUrl);
        request.Headers.TryAddWithoutValidation("User-Agent", "libhttpclient/1.0.0.0");

        using var response = await _conf.HttpClient!.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ctx).ConfigureAwait(false);
        if (response.StatusCode != System.Net.HttpStatusCode.OK)
            throw new NetherNetException($"{request.Method.Method} {request.RequestUri}: {FormatStatus(response)}");

        var body = await response.Content.ReadAsByteArrayAsync(ctx).ConfigureAwait(false);
        try
        {
            return JsonSerializer.Deserialize<Status>(body) ?? throw new NetherNetException("decode response body");
        }
        catch (JsonException e)
        {
            throw new NetherNetException("decode response body", e);
        }
    }

    private static Uri ParseUrl(string s)
    {
        if (!Uri.TryCreate(s, UriKind.Absolute, out var u))
            throw new NetherNetException($"parse network ID as URL: {s}");
        if ((u.Scheme != "https" && u.Scheme != "http") || !HasNoPath(u) || !HasExplicitPort(u))
            throw new NetherNetException($"network ID must be a HTTP/HTTPS URL with port: {s}");
        return u;
    }

    private static bool HasNoPath(Uri u)
    {
        var s = u.OriginalString;
        var start = s.IndexOf("://", StringComparison.Ordinal);
        if (start < 0) return false;
        var i = start + 3;
        while (i < s.Length && s[i] != '/' && s[i] != '?' && s[i] != '#') i++;
        return i >= s.Length || s[i] != '/';
    }

    private static bool HasExplicitPort(Uri u)
    {
        var s = u.OriginalString;
        var start = s.IndexOf("://", StringComparison.Ordinal);
        if (start < 0) return false;
        var i = start + 3;
        var end = i;
        while (end < s.Length && s[end] != '/' && s[end] != '?' && s[end] != '#') end++;
        var authority = s[i..end];
        var at = authority.LastIndexOf('@');
        if (at >= 0) authority = authority[(at + 1)..];
        if (authority.StartsWith('['))
        {
            var close = authority.IndexOf(']');
            return close >= 0 && close + 1 < authority.Length && authority[close + 1] == ':'
                && close + 2 < authority.Length;
        }
        var colon = authority.LastIndexOf(':');
        return colon > 0 && colon + 1 < authority.Length;
    }

    public async Task SignalAsync(CancellationToken ctx, Signal signal)
    {
        var u = ParseUrl(signal.NetworkID);

        switch (signal.Type)
        {
            case SignalType.Offer:
            {
                var requestUrl = JoinUrl(u, new[] { "v1", "join", _conf.NetworkID }, null);
                using var request = new HttpRequestMessage(HttpMethod.Post, requestUrl);
                var content = new ByteArrayContent(Encoding.UTF8.GetBytes(signal.Data));
                content.Headers.ContentType = new MediaTypeHeaderValue("application/sdp");
                request.Content = content;
                request.Headers.TryAddWithoutValidation("User-Agent", "libhttpclient/1.0.0.0");

                using var response = await _conf.HttpClient!.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ctx).ConfigureAwait(false);
                if ((int)response.StatusCode < 200 || (int)response.StatusCode > 299)
                {
                    throw new StatusError
                    {
                        Method = request.Method.Method,
                        URL = request.RequestUri!.ToString(),
                        StatusCode = (int)response.StatusCode,
                        Status = FormatStatus(response),
                    };
                }

                var body = await ReadLimitedBodyAsync(response.Content, ctx).ConfigureAwait(false);
                if (body.Length > MaxSdpBodySize)
                    throw new NetherNetException($"SDP answer exceeds {MaxSdpBodySize} bytes");
                if (body.Length == 0)
                    throw new NetherNetException("missing SDP answer in response body");

                var text = Encoding.UTF8.GetString(body);
                if (uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var errorCode))
                    throw new NetherNetException($"negotiation failed with error code: {errorCode}");

                NotifySignal(new Signal
                {
                    Type = SignalType.Answer,
                    ConnectionID = signal.ConnectionID,
                    Data = text,
                    NetworkID = signal.NetworkID,
                });
                return;
            }
            case SignalType.Error:
                return;
            case SignalType.Candidate:
                throw new NetherNetException("nethernet/endpoint: trickle ICE is not supported");
            default:
                throw new NetherNetException($"nethernet/endpoint: unknown signal type: {signal.Type}");
        }
    }

    private static async Task<byte[]> ReadLimitedBodyAsync(HttpContent content, CancellationToken ctx)
    {
        System.IO.Stream stream;
        try
        {
            stream = await content.ReadAsStreamAsync(ctx).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            throw new NetherNetException("read response body", e);
        }
        await using var _ = stream.ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        while (true)
        {
            int read;
            try
            {
                read = await stream.ReadAsync(chunk, ctx).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                throw new NetherNetException("read response body", e);
            }
            if (read == 0) break;
            if (buffer.Length + read > MaxSdpBodySize)
            {
                // Read up to maxSDPBodySize+1 like the reference implementation, then reject.
                return new byte[MaxSdpBodySize + 1];
            }
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    private static string FormatStatus(HttpResponseMessage response)
    {
        var code = (int)response.StatusCode;
        return string.IsNullOrEmpty(response.ReasonPhrase) ? code.ToString(CultureInfo.InvariantCulture) : $"{code} {response.ReasonPhrase}";
    }

    private static Uri JoinUrl(Uri baseUri, string[] segments, string? extraQuery)
    {
        var basePath = baseUri.AbsolutePath;
        if (string.IsNullOrEmpty(basePath)) basePath = "/";
        var path = basePath.TrimEnd('/') + "/" + string.Join("/", segments.Select(Uri.EscapeDataString));
        var query = baseUri.Query;
        if (query.StartsWith('?')) query = query[1..];
        if (!string.IsNullOrEmpty(extraQuery))
            query = query.Length == 0 ? extraQuery : extraQuery.StartsWith('&') ? query + extraQuery : query + "&" + extraQuery;
        return new Uri(baseUri.GetLeftPart(UriPartial.Authority) + path + (query.Length == 0 ? "" : "?" + query));
    }

    public bool DisableTrickleICE() => true;

    public Action Notify(INotifier n)
    {
        lock (_notifiersLock)
        {
            var i = _notifyCount;
            _notifyCount++;
            _notifiers[i] = n;
            return () =>
            {
                lock (_notifiersLock)
                {
                    _notifiers.Remove(i);
                }
            };
        }
    }

    public CancellationToken Context => CancellationToken.None;

    public Exception? ContextCause => null;

    public Task<Credentials?> CredentialsAsync(CancellationToken ctx)
        => _conf.Credentials is null ? Task.FromResult<Credentials?>(new Credentials()) : _conf.Credentials(ctx);

    public string NetworkID() => _conf.NetworkID;

    public void PongData(byte[] b) => throw new NotSupportedException("nethernet/endpoint: Client.PongData: unsupported");

    private void NotifySignal(Signal signal)
    {
        List<INotifier> notifiers;
        lock (_notifiersLock)
        {
            notifiers = new List<INotifier>(_notifiers.Values);
        }
        foreach (var n in notifiers) n.NotifySignal(signal);
    }
}
