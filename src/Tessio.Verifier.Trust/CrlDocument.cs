// What belongs here: reading a CRL and the distribution point names that lead to one, as DER, and
// nothing about whether the CRL may be believed. CrlChecker decides that.

using System.Formats.Asn1;

namespace Tessio.Verifier.Trust;

/// <summary>A CRL as it was encoded, read but not yet verified.</summary>
/// <remarks>
/// SPEC: RFC 5280 section 5.1. A CRL that does not read as that structure throws
/// <see cref="AsnContentException"/>, which the caller counts as no answer.
/// </remarks>
internal sealed class CrlDocument
{
    internal const string IssuingDistributionPointOid = "2.5.29.28";
    internal const string DeltaCrlIndicatorOid = "2.5.29.27";

    private static readonly Asn1Tag Explicit0 = new(TagClass.ContextSpecific, 0, isConstructed: true);

    private CrlDocument()
    {
    }

    /// <summary>The signed part, tag and length included, exactly as received.</summary>
    internal required byte[] SignedPart { get; init; }

    /// <summary>The signature algorithm, from the outer AlgorithmIdentifier.</summary>
    internal required string SignatureAlgorithm { get; init; }

    internal required byte[] Signature { get; init; }

    /// <summary>The issuer's Name as encoded, to compare with the issuing certificate's subject.</summary>
    internal required byte[] IssuerName { get; init; }

    internal required DateTimeOffset ThisUpdate { get; init; }

    internal DateTimeOffset? NextUpdate { get; init; }

    /// <summary>Serial numbers listed, as uppercase hex of the INTEGER's content bytes.</summary>
    internal required HashSet<string> RevokedSerials { get; init; }

    /// <summary>Whether any entry carries a critical extension, which this reader does not process.</summary>
    internal required bool AnEntryHasACriticalExtension { get; init; }

    internal required List<(string Oid, bool Critical, byte[] Value)> Extensions { get; init; }

    internal static CrlDocument Read(byte[] der)
    {
        var outer = new AsnReader(der, AsnEncodingRules.DER);
        var list = outer.ReadSequence();
        outer.ThrowIfNotEmpty();

        var signedPart = list.ReadEncodedValue().ToArray();
        var outerAlgorithm = list.ReadEncodedValue().ToArray();
        var signature = list.ReadBitString(out var unusedBits);
        list.ThrowIfNotEmpty();
        if (unusedBits != 0)
        {
            throw new AsnContentException("The CRL's signature is not a whole number of bytes.");
        }

        var tbs = new AsnReader(signedPart, AsnEncodingRules.DER).ReadSequence();
        if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer) && (!tbs.TryReadInt32(out var version) || version != 1))
        {
            throw new AsnContentException("The CRL is not version 2.");
        }

        // SPEC: RFC 5280 section 5.1.1.2, the outer algorithm "MUST contain the same algorithm identifier as
        // the signature field in the sequence tbsCertList".
        if (!tbs.ReadEncodedValue().Span.SequenceEqual(outerAlgorithm))
        {
            throw new AsnContentException("The CRL names two different signature algorithms.");
        }

        var issuer = tbs.ReadEncodedValue().ToArray();
        var thisUpdate = ReadTime(tbs);
        DateTimeOffset? nextUpdate = tbs.HasData && IsTime(tbs.PeekTag()) ? ReadTime(tbs) : null;

        var revoked = new HashSet<string>(StringComparer.Ordinal);
        var entryCritical = false;
        if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            var entries = tbs.ReadSequence();
            while (entries.HasData)
            {
                var entry = entries.ReadSequence();
                revoked.Add(Convert.ToHexString(entry.ReadIntegerBytes().Span));
                _ = ReadTime(entry);
                if (entry.HasData)
                {
                    entryCritical |= ReadExtensions(entry).Exists(e => e.Critical);
                }

                entry.ThrowIfNotEmpty();
            }
        }

        var extensions = new List<(string, bool, byte[])>();
        if (tbs.HasData)
        {
            var wrapper = tbs.ReadSequence(Explicit0);
            extensions = ReadExtensions(wrapper);
            wrapper.ThrowIfNotEmpty();
        }

        tbs.ThrowIfNotEmpty();
        return new CrlDocument
        {
            SignedPart = signedPart,
            SignatureAlgorithm = new AsnReader(outerAlgorithm, AsnEncodingRules.DER).ReadSequence().ReadObjectIdentifier(),
            Signature = signature,
            IssuerName = issuer,
            ThisUpdate = thisUpdate,
            NextUpdate = nextUpdate,
            RevokedSerials = revoked,
            AnEntryHasACriticalExtension = entryCritical,
            Extensions = extensions,
        };
    }

    /// <summary>
    /// The URIs in a DistributionPointName. Null when it is a name relative to the CRL issuer, which names
    /// no location.
    /// </summary>
    /// <remarks>
    /// SPEC: RFC 5280 section 4.2.1.13. The reader is positioned on the [0] that holds the name: a CHOICE,
    /// so explicitly tagged, whose fullName alternative is [0] GeneralNames, implicitly tagged. A
    /// uniformResourceIdentifier is [6] IA5String. Other GeneralName forms name no URL and are skipped.
    /// </remarks>
    internal static List<string>? ReadDistributionPointName(AsnReader holder)
    {
        var name = holder.ReadSequence(Explicit0);
        if (!name.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            return null;
        }

        var generalNames = name.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
        name.ThrowIfNotEmpty();
        var uris = new List<string>();
        var uri = new Asn1Tag(TagClass.ContextSpecific, 6);
        while (generalNames.HasData)
        {
            if (generalNames.PeekTag() == uri)
            {
                uris.Add(generalNames.ReadCharacterString(UniversalTagNumber.IA5String, uri));
            }
            else
            {
                _ = generalNames.ReadEncodedValue();
            }
        }

        return uris;
    }

    private static List<(string Oid, bool Critical, byte[] Value)> ReadExtensions(AsnReader holder)
    {
        var found = new List<(string, bool, byte[])>();
        var extensions = holder.ReadSequence();
        while (extensions.HasData)
        {
            var extension = extensions.ReadSequence();
            var oid = extension.ReadObjectIdentifier();
            var critical = extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && extension.ReadBoolean();
            found.Add((oid, critical, extension.ReadOctetString()));
            extension.ThrowIfNotEmpty();
        }

        return found;
    }

    private static bool IsTime(Asn1Tag tag) =>
        tag.HasSameClassAndValue(Asn1Tag.UtcTime) || tag.HasSameClassAndValue(Asn1Tag.GeneralizedTime);

    // SPEC: RFC 5280 section 5.1.2.4, UTCTime through 2049 and GeneralizedTime from 2050. AsnReader's
    // default reading of a two-digit year matches.
    private static DateTimeOffset ReadTime(AsnReader reader) =>
        reader.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? reader.ReadUtcTime() : reader.ReadGeneralizedTime();
}
