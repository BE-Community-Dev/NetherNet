using System.Text;

namespace NetherNet.Discovery;

public sealed class RequestPacket : Packet
{
    public override ushort ID() => Discovery.ID.RequestPacket;

    public override void Read(ByteBuf r) { }

    public override void Write(ByteBuf w) { }
}

public sealed class ResponsePacket : Packet
{
    public byte[] ApplicationData = Array.Empty<byte>();

    public override ushort ID() => Discovery.ID.ResponsePacket;

    public override void Read(ByteBuf r)
    {
        var data = PacketCodec.ReadRemaining(r);
        try
        {
            ApplicationData = Convert.FromHexString(Encoding.ASCII.GetString(data));
        }
        catch (FormatException e)
        {
            throw new NetherNetException("decode application data", e);
        }
    }

    public override void Write(ByteBuf w)
    {
        var hex = Convert.ToHexString(ApplicationData).ToLowerInvariant();
        PacketCodec.WriteBytes(w, Encoding.ASCII.GetBytes(hex), false);
    }
}

public sealed class MessagePacket : Packet
{
    public ulong RecipientID;
    public string Data = "";

    public override ushort ID() => Discovery.ID.MessagePacket;

    public override void Read(ByteBuf r)
    {
        RecipientID = r.ReadUInt64();
        var data = PacketCodec.ReadRemaining(r);
        Data = Encoding.UTF8.GetString(data);
    }

    public override void Write(ByteBuf w)
    {
        w.WriteUInt64(RecipientID);
        var data = Encoding.UTF8.GetBytes(Data);
        w.WriteUInt32((uint)PacketCodec.DeclaredMessageLength(Data));
        w.WriteBytes(data);
    }
}

public sealed class ReliablePacket : Packet
{
    public ulong RecipientID;
    public ulong Nonce;
    public ulong Sequence;
    public ulong SenderID;
    public MessagePacket Message = new();

    public override ushort ID() => Discovery.ID.ReliablePacket;

    public override void Read(ByteBuf r)
    {
        RecipientID = r.ReadUInt64();
        Nonce = r.ReadUInt64();
        Sequence = r.ReadUInt64();

        var payload = r.ReadRemaining();
        var (header, body) = PacketCodec.ReadPayload(payload);
        if (header.PacketID != Discovery.ID.MessagePacket)
            throw new NetherNetException($"unexpected encapsulated packet ID: {header.PacketID}");
        SenderID = header.SenderID;
        Message = new MessagePacket();
        Message.Read(body);
    }

    public override void Write(ByteBuf w)
    {
        w.WriteUInt64(RecipientID);
        w.WriteUInt64(Nonce);
        w.WriteUInt64(Sequence);
        w.WriteBytes(PacketCodec.MarshalPayload(Message, SenderID));
    }
}

public sealed class AcknowledgementPacket : Packet
{
    public ulong RecipientID;
    public ulong Nonce;
    public ulong Sequence;

    public override ushort ID() => Discovery.ID.AcknowledgementPacket;

    public override void Read(ByteBuf r)
    {
        RecipientID = r.ReadUInt64();
        Nonce = r.ReadUInt64();
        Sequence = r.ReadUInt64();
    }

    public override void Write(ByteBuf w)
    {
        w.WriteUInt64(RecipientID);
        w.WriteUInt64(Nonce);
        w.WriteUInt64(Sequence);
    }
}
