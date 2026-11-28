using System.Formats.Cbor;

namespace Tessio.Verifier.Core.Mdoc.Tests;

/// <summary>
/// What belongs here: the names around element values, as the result reports them. A name whose bytes are not
/// UTF-8 is refused, not reported with U+FFFD where the bytes were, which is a name nobody wrote. Values are
/// ClaimValueTests'.
/// </summary>
public sealed class ElementNameTests : IDisposable
{
    private readonly MdocTestBuilder _builder = new();

    public void Dispose() => _builder.Dispose();

    [Fact]
    public void An_element_identifier_that_is_not_utf8_is_refused()
    {
        _builder.Claims["value"] = true;
        // "\xC3\x28": a lead byte followed by no continuation.
        _builder.TamperItem = (encoded, name) => name == "value" ? ItemNamed([0xC3, 0x28]) : encoded;

        var e = Assert.Throws<MdocProcessingException>(() => DeviceResponseParser.Parse(_builder.BuildBase64Url()));

        Assert.Equal(MdocErrorCodes.StructureInvalid, e.Code);
        Assert.Contains("not UTF-8", e.Message, StringComparison.Ordinal);
    }

    /// <summary>An IssuerSignedItem whose elementIdentifier is these bytes as a text string, tagged 24.</summary>
    private static byte[] ItemNamed(byte[] identifierUtf8)
    {
        // Lax because the writer itself would otherwise refuse to encode text that is not UTF-8.
        var item = new CborWriter(CborConformanceMode.Lax);
        item.WriteStartMap(4);
        item.WriteTextString("digestID");
        item.WriteInt64(0);
        item.WriteTextString("random");
        item.WriteByteString(new byte[16]);
        item.WriteTextString("elementIdentifier");
        // A text string header for the raw bytes, which WriteTextString cannot write: major type 3, length 2.
        item.WriteEncodedValue([(byte)(0x60 | identifierUtf8.Length), .. identifierUtf8]);
        item.WriteTextString("elementValue");
        item.WriteBoolean(true);
        item.WriteEndMap();
        var tagged = new CborWriter();
        tagged.WriteTag(CborTag.EncodedCborDataItem);
        tagged.WriteByteString(item.Encode());
        return tagged.Encode();
    }
}
