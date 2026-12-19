using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace NetherNet.Discovery;

public static class DiscoveryConstants
{
    public const int MaxPacketPayloadLength = 65535;
    public const int MaxDeclaredMessageData = 1140;
    public const int MessageHeaderLength = 32;
    public const ulong DiscoveryVersion = 1;
}

public abstract class Packet
{
    public abstract ushort ID();

    public abstract void Read(ByteBuf r);

    public abstract void Write(ByteBuf w);
}

public static class PacketCodec
{
    public static byte[] Marshal(Packet pk, ulong senderID)
    {
        var payload = MarshalPayload(pk, senderID);
        var encrypted = DiscoveryCrypto.Encrypt(payload);
        var hash = HMACSHA256.HashData(DiscoveryCrypto.Key, payload);

        var result = new byte[hash.Length + encrypted.Length];
        Array.Copy(hash, 0, result, 0, hash.Length);
        Array.Copy(encrypted, 0, result, hash.Length, encrypted.Length);
        return result;
    }

    internal static byte[] MarshalPayload(Packet pk, ulong senderID)
    {
        var buf = new ByteBuf();
        var header = new Header
        {
            PacketID = pk.ID(),
            SenderID = senderID,
            Version = DiscoveryConstants.DiscoveryVersion,
        };
        header.Write(buf);
        pk.Write(buf);

        var body = buf.ToArray();
        var length = body.Length + 2;
        if (pk is MessagePacket message)
            length = DiscoveryConstants.MessageHeaderLength + DeclaredMessageLength(message.Data);

        var payload = new byte[2 + body.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(payload, (ushort)length);
        Array.Copy(body, 0, payload, 2, body.Length);
        return payload;
    }

    public static (Packet Packet, ulong SenderID) Unmarshal(byte[] b)
    {
        var (pk, header) = UnmarshalPacket(b);
        return (pk, header.SenderID);
    }

    internal static (Packet Packet, Header Header) UnmarshalPacket(byte[] b)
    {
        if (b.Length < 32) throw new EndOfStreamException();

        var payload = DiscoveryCrypto.Decrypt(b[32..]);
        var checksum = HMACSHA256.HashData(DiscoveryCrypto.Key, payload);
        if (!b.AsSpan(0, 32).SequenceEqual(checksum))
            throw new NetherNetException($"checksum mismatch: {Convert.ToHexString(b, 0, 32)} != {Convert.ToHexString(checksum)}");

        var (header, buf) = ReadPayload(payload);

        Packet pk = header.PacketID switch
        {
            ID.RequestPacket => new RequestPacket(),
            ID.ResponsePacket => new ResponsePacket(),
            ID.MessagePacket => new MessagePacket(),
            ID.ReliablePacket => new ReliablePacket(),
            ID.AcknowledgementPacket => new AcknowledgementPacket(),
            _ => throw new NetherNetException($"unknown packet ID: {header.PacketID}"),
        };
        pk.Read(buf);
        return (pk, header);
    }

    internal static (Header Header, ByteBuf Body) ReadPayload(byte[] payload)
    {
        if (payload.Length < 4) throw new EndOfStreamException();
        var declared = BinaryPrimitives.ReadUInt16LittleEndian(payload);
        if (payload.Length < declared)
            throw new NetherNetException($"payload length {payload.Length} is less than declared {declared}");
        var buf = new ByteBuf(payload);
        buf.Skip(2);
        var header = new Header();
        header.Read(buf);
        return (header, buf);
    }

    internal static byte[] ReadRemaining(ByteBuf r)
    {
        _ = r.ReadUInt32();
        return r.ReadRemaining();
    }

    internal static int DeclaredMessageLength(string data)
        => Math.Min(Encoding.UTF8.GetByteCount(data), DiscoveryConstants.MaxDeclaredMessageData);

    public static byte[] ReadBytes(ByteBuf r, bool oneByteLength)
    {
        uint n = oneByteLength ? (uint)r.ReadByte() : r.ReadUInt32();
        if (n > DiscoveryConstants.MaxPacketPayloadLength)
            throw new NetherNetException($"invalid length: {n}, max {DiscoveryConstants.MaxPacketPayloadLength}");
        if (n > (uint)r.Length)
            throw new NetherNetException($"invalid length: {n}, remaining {r.Length}");
        return r.ReadBytes((int)n);
    }

    public static void WriteBytes(ByteBuf w, byte[] b, bool oneByteLength)
    {
        if (oneByteLength) w.WriteByte((byte)b.Length);
        else w.WriteUInt32((uint)b.Length);
        w.WriteBytes(b);
    }
}

public static class ID
{
    public const ushort RequestPacket = 0;
    public const ushort ResponsePacket = 1;
    public const ushort MessagePacket = 2;
    public const ushort ReliablePacket = 3;
    public const ushort AcknowledgementPacket = 4;
}

public sealed class Header
{
    public ushort PacketID;
    public ulong SenderID;
    public ulong Version;

    public void Read(ByteBuf r)
    {
        PacketID = r.ReadUInt16();
        SenderID = r.ReadUInt64();
        Version = r.ReadUInt64();
    }

    public void Write(ByteBuf w)
    {
        w.WriteUInt16(PacketID);
        w.WriteUInt64(SenderID);
        w.WriteUInt64(Version);
    }
}
