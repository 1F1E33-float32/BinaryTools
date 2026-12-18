using System.Text.Json;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.IO.Tests;

public sealed class MessagePackJsonTests
{
    [Fact]
    public void ReadEnvelopePreservesOpaquePayloadAndRejectsInvalidEnvelopes()
    {
        byte[] payload = [0x92, 0xd4, 7, 1, 0x81, 2, 3];
        byte[] prefix = [0x82, 0xa6, .. "status"u8, 0xcc, 200, 0xa7, .. "payload"u8];
        (JsonDocument header, byte[] raw) = MessagePackJson.ReadEnvelope([.. prefix, .. payload], "payload", default);
        using (header)
        {
            Assert.Equal(200, header.RootElement.GetProperty("status").GetInt32());
            Assert.Equal(payload, raw);
        }
        Assert.Throws<InvalidDataException>(() => MessagePackJson.ReadEnvelope([.. prefix, .. payload, 0], "payload", default));
        Assert.Throws<InvalidDataException>(() => MessagePackJson.ReadEnvelope([.. prefix, .. payload[..^1]], "payload", default));
        Assert.Throws<InvalidDataException>(() => MessagePackJson.ReadEnvelope([0x80], "payload", default));
        byte[] duplicate = [0x82, 0xa7, .. "payload"u8, 0xc0, 0xa7, .. "payload"u8, 0xc0];
        Assert.Throws<InvalidDataException>(() => MessagePackJson.ReadEnvelope(duplicate, "payload", default));
    }
}
