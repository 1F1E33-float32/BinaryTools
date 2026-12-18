namespace BinaryTools.IO.Proto;

/// <summary>Protobuf wire types, limited to the non-deprecated ones.</summary>
public enum ProtoWireType
{
    Varint = 0,
    Fixed64 = 1,
    LengthDelimited = 2,
    Fixed32 = 5,
}
