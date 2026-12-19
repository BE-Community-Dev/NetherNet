using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace NetherNet;

public sealed class Identity
{
    public ECDsa PrivateKey = null!;
    public string Token = "";
    public string Domain = "";

    public RemoteIdentity Sign(Description desc)
    {
        var payload = IdentityEncoding.GenerateFingerprints(desc.Dtls.Fingerprints);
        var detached = IdentityEncoding.SignDetachedJws(PrivateKey, payload);
        return new RemoteIdentity
        {
            Assertion = new IdentityAssertion
            {
                Fingerprints = detached,
                Token = Token,
            },
            Provider = new IdentityProvider
            {
                Domain = Domain,
                Protocol = "default",
            },
        };
    }

    public static Identity SelfSignedIdentity(ECDsa privateKey, string domain)
        => selfSignedIdentity(privateKey, domain, false);

    private static Identity selfSignedIdentity(ECDsa privateKey, string domain, bool jwk)
    {
        var encodedPublicKey = IdentityEncoding.EncodePublicKey(privateKey);
        var now = DateTimeOffset.UtcNow;
        var claims = new JsonObject
        {
            ["exp"] = now.AddMinutes(1).ToUnixTimeSeconds(),
            ["iat"] = now.ToUnixTimeSeconds(),
            ["cpk"] = jwk ? IdentityEncoding.PublicKeyToJwk(privateKey) : JsonValue.Create(encodedPublicKey),
        };
        var payload = Encoding.UTF8.GetBytes(claims.ToJsonString());
        var header = new JsonObject
        {
            ["alg"] = "ES384",
            ["x5u"] = encodedPublicKey,
        };
        var headerBytes = Encoding.UTF8.GetBytes(header.ToJsonString());

        var signingInput = IdentityEncoding.Base64UrlEncode(headerBytes) + "." + IdentityEncoding.Base64UrlEncode(payload);
        var signature = IdentityEncoding.SignEs384(privateKey, Encoding.ASCII.GetBytes(signingInput));
        var token = signingInput + "." + IdentityEncoding.Base64UrlEncode(signature);

        return new Identity
        {
            PrivateKey = privateKey,
            Token = token,
            Domain = domain,
        };
    }

    public static Identity ServerIdentity(ECDsa privateKey, string domain)
        => selfSignedIdentity(privateKey, domain, true);

    [Obsolete("Use ServerIdentity instead.")]
    public static Identity GenerateServerIdentity(ECDsa privateKey, string domain)
        => ServerIdentity(privateKey, domain);
}

public class RemoteIdentity
{
    public IdentityAssertion Assertion = new();
    public IdentityProvider Provider = new();

    // Compatibility alias for the earlier port's field name.
    public IdentityProvider IdentityProvider
    {
        get => Provider;
        set => Provider = value;
    }

    public bool Valid()
    {
        static bool ValidJws(string s) => s != "" && s.Count(c => c == '.') == 2;
        return ValidJws(Assertion.Token) && ValidJws(Assertion.Fingerprints) && Provider.Protocol == "default";
    }

    public ECDsa PublicKey(bool selfSigned)
        => Jwt.ClaimPublicKey(Assertion.Token, selfSigned);

    public void Verify(Description desc, ECDsa publicKey)
    {
        var payload = IdentityEncoding.GenerateFingerprints(desc.Dtls.Fingerprints);
        IdentityEncoding.VerifyDetachedJws(Assertion.Fingerprints, payload, publicKey);
    }

    public string ToJson()
    {
        var assertionJson = new JsonObject
        {
            ["fingerprints"] = Assertion.Fingerprints,
            ["token"] = Assertion.Token,
        }.ToJsonString();
        return new JsonObject
        {
            ["assertion"] = assertionJson,
            ["idp"] = new JsonObject
            {
                ["domain"] = Provider.Domain,
                ["protocol"] = Provider.Protocol,
            },
        }.ToJsonString();
    }

    public static RemoteIdentity Parse(byte[] json)
    {
        JsonObject root;
        try
        {
            root = JsonNode.Parse(json)?.AsObject() ?? throw new NetherNetException("decode identity assertion: invalid JSON");
        }
        catch (NetherNetException)
        {
            throw;
        }
        catch (Exception e)
        {
            throw new NetherNetException("decode identity assertion: invalid JSON", e);
        }
        var assertionNode = root["assertion"] ?? throw new NetherNetException("decode identity assertion: missing assertion");
        string assertionRaw;
        try
        {
            assertionRaw = assertionNode.GetValue<string>();
        }
        catch (Exception e)
        {
            throw new NetherNetException("decode identity assertion: invalid assertion", e);
        }
        JsonObject assertionObj;
        try
        {
            assertionObj = JsonNode.Parse(assertionRaw)?.AsObject() ?? throw new NetherNetException("decode identity assertion: invalid assertion");
        }
        catch (NetherNetException)
        {
            throw;
        }
        catch (Exception e)
        {
            throw new NetherNetException("decode identity assertion: invalid assertion", e);
        }
        JsonObject idp;
        try
        {
            idp = root["idp"] as JsonObject ?? new JsonObject();
        }
        catch (Exception)
        {
            idp = new JsonObject();
        }
        string domain = "";
        string protocol = "";
        try
        {
            domain = idp["domain"]?.GetValue<string>() ?? "";
            protocol = idp["protocol"]?.GetValue<string>() ?? "";
        }
        catch (Exception e)
        {
            throw new NetherNetException("decode identity assertion: invalid idp", e);
        }
        var data = new RemoteIdentity
        {
            Assertion = new IdentityAssertion
            {
                Fingerprints = assertionObj["fingerprints"]?.GetValue<string>() ?? "",
                Token = assertionObj["token"]?.GetValue<string>() ?? "",
            },
            Provider = new IdentityProvider
            {
                Domain = domain,
                Protocol = protocol,
            },
        };
        if (!data.Valid()) throw new NetherNetException("malformed identity attribute");
        return data;
    }
}

[Obsolete("Use RemoteIdentity instead.")]
public sealed class IdentityData : RemoteIdentity
{
    public new static IdentityData Parse(byte[] json)
    {
        var parsed = RemoteIdentity.Parse(json);
        return new IdentityData
        {
            Assertion = parsed.Assertion,
            Provider = parsed.Provider,
        };
    }
}

public sealed class IdentityAssertion
{
    public string Fingerprints = "";
    public string Token = "";
}

public sealed class IdentityProvider
{
    public string Domain = "";
    public string Protocol = "";
}

public static class IdentityEncoding
{
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";

    public static string Base64UrlEncode(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Base64UrlDecode(string s)
    {
        var padded = s.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }

    public static byte[] SignEs384(ECDsa key, byte[] data)
    {
        var signature = key.SignData(data, HashAlgorithmName.SHA384);
        var size = (key.KeySize + 7) / 8;
        if (signature.Length != size * 2)
            throw new NetherNetException("unexpected ECDSA signature length");
        return signature;
    }

    public static string SignDetachedJws(ECDsa key, byte[] payload)
    {
        var header = Encoding.UTF8.GetBytes("{\"alg\":\"ES384\"}");
        var signingInput = Base64UrlEncode(header) + "." + Base64UrlEncode(payload);
        var signature = SignEs384(key, Encoding.ASCII.GetBytes(signingInput));
        return Base64UrlEncode(header) + ".." + Base64UrlEncode(signature);
    }

    public static void VerifyDetachedJws(string detached, byte[] payload, ECDsa key)
    {
        var segments = detached.Split('.');
        if (segments.Length != 3)
            throw new NetherNetException("parse fingerprints assertion: invalid compact serialization");
        if (segments[1] != "")
            throw new NetherNetException("parse fingerprints assertion: unexpected inline payload");
        ValidateEs384Header(segments[0], "parse fingerprints assertion");
        var signingInput = Encoding.ASCII.GetBytes(segments[0] + "." + Base64UrlEncode(payload));
        byte[] signature;
        try
        {
            signature = Base64UrlDecode(segments[2]);
        }
        catch (FormatException e)
        {
            throw new NetherNetException("parse fingerprints assertion: invalid signature encoding", e);
        }
        if (!key.VerifyData(signingInput, signature, HashAlgorithmName.SHA384))
            throw new NetherNetException("verify fingerprints assertion: signature mismatch");
    }

    private static void ValidateEs384Header(string encodedHeader, string context)
    {
        JsonObject? header;
        try
        {
            header = JsonNode.Parse(Base64UrlDecode(encodedHeader))?.AsObject();
        }
        catch (Exception e)
        {
            throw new NetherNetException($"{context}: invalid header", e);
        }
        if (header is null || header["alg"]?.GetValue<string>() != "ES384")
            throw new NetherNetException($"{context}: unsupported signature algorithm");
    }

    public static byte[] GenerateFingerprints(List<DtlsFingerprint> fingerprints)
    {
        var b = new StringBuilder();
        b.Append("{\"fingerprint\":[");
        for (var i = 0; i < fingerprints.Count; i++)
        {
            if (i != 0) b.Append(',');
            b.Append("{\"algorithm\":").Append(JsonSerializer.Serialize(fingerprints[i].Algorithm));
            b.Append(",\"digest\":").Append(JsonSerializer.Serialize(fingerprints[i].Value));
            b.Append('}');
        }
        b.Append("]}");
        return Encoding.UTF8.GetBytes(b.ToString());
    }

    public static string EncodePublicKey(ECDsa key)
    {
        if (key is null) throw new NetherNetException("public key is nil");
        return Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
    }

    public static JsonObject PublicKeyToJwk(ECDsa key)
    {
        var p = key.ExportParameters(false);
        var size = (key.KeySize + 7) / 8;
        return new JsonObject
        {
            ["kty"] = "EC",
            ["crv"] = "P-384",
            ["x"] = Base64UrlEncode(ToFixed(p.Q.X, size)),
            ["y"] = Base64UrlEncode(ToFixed(p.Q.Y, size)),
        };
    }

    private static byte[] ToFixed(byte[]? value, int size)
    {
        value ??= Array.Empty<byte>();
        if (value.Length == size) return value;
        var result = new byte[size];
        if (value.Length > size) throw new NetherNetException("invalid EC coordinate length");
        Array.Copy(value, 0, result, size - value.Length, value.Length);
        return result;
    }

    public static ECDsa ParsePublicKey(JsonNode? node)
    {
        if (node is null) throw new NetherNetException("nil cpk claim");
        if (node is JsonObject obj)
        {
            string? kty, crv, x, y;
            try
            {
                kty = obj["kty"]?.GetValue<string>();
                crv = obj["crv"]?.GetValue<string>();
                x = obj["x"]?.GetValue<string>();
                y = obj["y"]?.GetValue<string>();
            }
            catch (Exception e)
            {
                throw new NetherNetException("invalid JWK", e);
            }
            if (kty != "EC")
            {
                var typeName = kty == "RSA" ? "*rsa.PublicKey" : kty == "oct" ? "[]uint8" : $"JWK({kty})";
                throw new NetherNetException($"invalid key type: {typeName}, expected *ecdsa.PublicKey");
            }
            if (crv != "P-384") throw new NetherNetException($"invalid curve: {crv}, expected P-384");
            if (x is null || y is null) throw new NetherNetException("invalid JWK: missing x or y");
            try
            {
                var xBytes = Base64UrlDecode(x);
                var yBytes = Base64UrlDecode(y);
                if (xBytes.Length != 48 || yBytes.Length != 48)
                    throw new NetherNetException("invalid JWK: coordinate length");
                var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                key.ImportParameters(new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP384,
                    Q = new ECPoint
                    {
                        X = xBytes,
                        Y = yBytes,
                    },
                });
                return key;
            }
            catch (NetherNetException)
            {
                throw;
            }
            catch (Exception e)
            {
                throw new NetherNetException("invalid JWK", e);
            }
        }
        if (node is JsonValue value && value.TryGetValue<string>(out var s))
        {
            byte[] der;
            try
            {
                der = Convert.FromBase64String(s);
            }
            catch (FormatException e)
            {
                throw new NetherNetException("decode base64", e);
            }
            var keyType = TryGetSpkiKeyType(der);
            if (keyType is not null && keyType != EcPublicKeyOid)
            {
                var name = keyType == "1.2.840.113549.1.1.1" ? "*rsa.PublicKey" : $"OID {keyType}";
                throw new NetherNetException($"invalid key type: {name}, expected *ecdsa.PublicKey");
            }
            try
            {
                var key = ECDsa.Create();
                key.ImportSubjectPublicKeyInfo(der, out _);
                return key;
            }
            catch (Exception e)
            {
                throw new NetherNetException("parse PKIX public key", e);
            }
        }
        throw new NetherNetException("invalid JSON value, expected an object or a string");
    }

    private static string? TryGetSpkiKeyType(byte[] der)
    {
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var spki = reader.ReadSequence();
            var algorithm = spki.ReadSequence();
            var oid = algorithm.ReadObjectIdentifier();
            return oid;
        }
        catch (Exception)
        {
            return null;
        }
    }
}

public static class Jwt
{
    public static ECDsa ClaimPublicKey(string token, bool selfSigned)
    {
        var segments = token.Split('.');
        if (segments.Length != 3)
            throw new NetherNetException("parse JWT token: invalid compact serialization");
        if (segments[0].Length == 0 || segments[1].Length == 0 || segments[2].Length == 0)
            throw new NetherNetException("parse JWT token: invalid compact serialization");

        string algorithm;
        try
        {
            var header = JsonNode.Parse(IdentityEncoding.Base64UrlDecode(segments[0]))?.AsObject()
                ?? throw new NetherNetException("parse JWT token: invalid header");
            algorithm = header["alg"]?.GetValue<string>() ?? "";
        }
        catch (NetherNetException)
        {
            throw;
        }
        catch (Exception e)
        {
            throw new NetherNetException("parse JWT token: invalid header", e);
        }
        if (algorithm != "ES384" && algorithm != "RS256")
            throw new NetherNetException($"parse JWT token: unsupported signature algorithm: {algorithm}");

        JsonObject payload;
        try
        {
            payload = JsonNode.Parse(IdentityEncoding.Base64UrlDecode(segments[1]))?.AsObject()
                ?? throw new NetherNetException("extract JWT claims: invalid payload");
        }
        catch (NetherNetException)
        {
            throw;
        }
        catch (Exception e)
        {
            throw new NetherNetException("extract JWT claims: invalid payload", e);
        }

        var publicKey = IdentityEncoding.ParsePublicKey(payload["cpk"]);
        if (!selfSigned)
        {
            ValidateTimeClaims(payload);
        }
        else
        {
            if (algorithm != "ES384")
                throw new NetherNetException("verify JWT claims: signature mismatch");
            byte[] signature;
            try
            {
                signature = IdentityEncoding.Base64UrlDecode(segments[2]);
            }
            catch (FormatException e)
            {
                throw new NetherNetException("verify JWT claims: invalid signature encoding", e);
            }
            var signingInput = Encoding.ASCII.GetBytes(segments[0] + "." + segments[1]);
            if (!publicKey.VerifyData(signingInput, signature, HashAlgorithmName.SHA384))
                throw new NetherNetException("verify JWT claims: signature mismatch");
        }
        return publicKey;
    }

    private static void ValidateTimeClaims(JsonObject payload)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
        const double leeway = 60.0;
        if (TryGetDouble(payload, "exp", out var exp) && now - leeway > exp)
            throw new NetherNetException("validate JWT claims: token has expired");
        if (TryGetDouble(payload, "nbf", out var nbf) && now + leeway < nbf)
            throw new NetherNetException("validate JWT claims: token is not yet valid");
        if (TryGetDouble(payload, "iat", out var iat) && now + leeway < iat)
            throw new NetherNetException("validate JWT claims: token was issued in the future");
    }

    private static bool TryGetDouble(JsonObject payload, string name, out double value)
    {
        value = 0;
        var node = payload[name];
        if (node is null) return false;
        if (node is JsonValue v)
        {
            if (v.TryGetValue<double>(out value)) return true;
            if (v.TryGetValue<long>(out var l)) { value = l; return true; }
        }
        return false;
    }
}