// What belongs here: the reader for CBOR whose maps a presenter or an issuer wrote, so a map that gives a key twice is
// refused instead of being read as whichever copy the reader met last. Also the one way this library decodes text, so
// text that is not UTF-8 is refused instead of being reported with U+FFFD where its bytes were. Readers of arrays and
// single values make their own readers, as does the platform's COSE decoder: MdocCborTests lists which files may.

using System.Formats.Cbor;
using System.Numerics;

namespace Tessio.Verifier.Core.Mdoc;

internal static class MdocCbor
{
    /// <summary>
    /// A reader over <paramref name="cbor"/>, after every map in it has been checked for a key given twice. Lax by
    /// default, because wallets are not required to emit canonical CBOR and digests are computed over the bytes as
    /// sent. <see cref="CborConformanceMode.Strict"/> where a caller also wants text refused that is not UTF-8.
    /// </summary>
    /// <remarks>
    /// Keys are compared by what they decode to, not by their bytes. <see cref="CborConformanceMode.Strict"/>
    /// compares encodings. So it accepts <c>{"a": 1, (_ "a"): 2}</c>, its second key an indefinite-length string,
    /// as it accepts <c>{4: 1, 4_0: 2}</c>, its second key a longer integer encoding (RFC 8949 section 8.1). A
    /// parser decodes both copies to the same key and keeps the last. Text keys compare as strings, integer keys as
    /// numbers and byte string keys as bytes. Any other key compares by its encoding. A map used as a key is not
    /// walked. Where the library itself turns keys of different kinds into one, as <see cref="CborValueConverter"/>
    /// turns the integer 4 into the text "4", it refuses its own collisions.
    /// Byte strings are not opened: CBOR carried inside one, such as a tag 24 item, is checked when its own
    /// reader is made here.
    /// </remarks>
    /// <exception cref="CborContentException">A map gives a key twice or the CBOR is not well formed.</exception>
    internal static CborReader Reader(ReadOnlyMemory<byte> cbor, CborConformanceMode mode = CborConformanceMode.Lax)
    {
        RefuseRepeatedKeys(new CborReader(cbor, mode));
        return new CborReader(cbor, mode);
    }

    // Recursion follows arrays and maps only, which CborReader refuses past its own nesting limit. Tags are not
    // under that limit, so they are read in a loop: one recursion per tag let a value under a million tags end the
    // process with a stack overflow.
    private static void RefuseRepeatedKeys(CborReader reader)
    {
        while (reader.PeekState() == CborReaderState.Tag)
        {
            reader.ReadTag();
        }

        switch (reader.PeekState())
        {
            case CborReaderState.StartMap:
                reader.ReadStartMap();
                HashSet<string> seen = new(StringComparer.Ordinal);
                while (reader.PeekState() != CborReaderState.EndMap)
                {
                    var key = KeyOf(reader);
                    if (!seen.Add(key))
                    {
                        throw new CborContentException($"A map gives the key {key[2..]} twice.");
                    }

                    RefuseRepeatedKeys(reader);
                }

                reader.ReadEndMap();
                break;
            case CborReaderState.StartArray:
                reader.ReadStartArray();
                while (reader.PeekState() != CborReaderState.EndArray)
                {
                    RefuseRepeatedKeys(reader);
                }

                reader.ReadEndArray();
                break;
            default:
                reader.SkipValue();
                break;
        }
    }

    private static readonly System.Text.UTF8Encoding Utf8 =
        new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// The text at the reader, as its sender wrote it. Every text this library decodes from a <see cref="CborReader"/>
    /// is decoded here, names and values alike: <c>CborReader.ReadTextString</c> in Lax mode puts U+FFFD where the
    /// bytes are not UTF-8, so a result would report a name or a value nobody wrote. MdocCborTests refuses any other
    /// text read in this assembly. Text the platform decodes itself, such as a COSE header label or a header value
    /// read with <c>CoseHeaderValue.GetValueAsString</c>, goes through a Strict reader, which refuses it too.
    /// </summary>
    /// <remarks>
    /// Each chunk of an indefinite-length string is decoded alone: RFC 8949 section 3.2.3 lets no code point span
    /// two chunks.
    /// </remarks>
    /// <exception cref="CborContentException">The text is not UTF-8.</exception>
    /// <exception cref="InvalidOperationException">The value at the reader is not text.</exception>
    internal static string ReadText(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.StartIndefiniteLengthTextString)
        {
            return Decode(reader.ReadDefiniteLengthTextStringBytes().Span);
        }

        var text = new System.Text.StringBuilder();
        reader.ReadStartIndefiniteLengthTextString();
        while (reader.PeekState() != CborReaderState.EndIndefiniteLengthTextString)
        {
            text.Append(Decode(reader.ReadDefiniteLengthTextStringBytes().Span));
        }

        reader.ReadEndIndefiniteLengthTextString();
        return text.ToString();
    }

    private static string Decode(ReadOnlySpan<byte> utf8)
    {
        try
        {
            return Utf8.GetString(utf8);
        }
        catch (System.Text.DecoderFallbackException)
        {
            throw new CborContentException("A text value is not UTF-8.");
        }
    }

    // A key's decoded value, prefixed by its kind so the text "4" and the integer 4 stay apart. The refusal prints
    // it from the third character on. MessageText makes that message one line of bounded length where it leaves
    // the library.
    private static string KeyOf(CborReader reader) => reader.PeekState() switch
    {
        CborReaderState.TextString or CborReaderState.StartIndefiniteLengthTextString =>
            "t:'" + ReadText(reader) + "'",
        CborReaderState.UnsignedInteger =>
            "i:" + reader.ReadUInt64().ToString(System.Globalization.CultureInfo.InvariantCulture),
        // CBOR's negative integer n stands for -1 - n, whose range reaches below long's.
        CborReaderState.NegativeInteger =>
            "i:" + (-1 - (BigInteger)reader.ReadCborNegativeIntegerRepresentation())
                .ToString(System.Globalization.CultureInfo.InvariantCulture),
        CborReaderState.ByteString or CborReaderState.StartIndefiniteLengthByteString =>
            "b:" + Convert.ToHexString(reader.ReadByteString()),
        _ => "e:" + Convert.ToHexString(reader.ReadEncodedValue().Span),
    };
}
