// What belongs here: whether every critical extension of a certificate is one this library recognises and acts on,
// and the policy extensions it cannot act on at all. Structure is read strictly, to the end, because a critical
// extension that is skipped or half read is exactly what the rule forbids. Encoding is read leniently.

using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust;

/// <summary>
/// The extensions of a certificate that this library cannot process.
/// </summary>
/// <remarks>
/// <para>
/// SPEC: RFC 5280 section 4.2: a certificate-using system "MUST reject the certificate if it encounters a critical
/// extension it does not recognize or a critical extension that contains information that it cannot process. A
/// non-critical extension MAY be ignored if it is not recognized, but MUST be processed if it is recognized."
/// </para>
/// <para>
/// PROCESSING, NOT ONLY DECODING. A critical extension is accepted only where something in the path acts on what
/// it says: the platform's chain building for basic constraints, a CA's key usage, name constraints and the names
/// they constrain; the CRL checks for a distribution point they follow, when a revocation policy asks for them;
/// nothing at all for certificate policies, whose outcome is fixed while the path holds no policy constraint
/// (below), or for OCSP no check, which changes nothing in a path that never uses OCSP. Key usage and extended key
/// usage are the exception below. Everything else critical is refused, whatever the platform made of it.
/// </para>
/// <para>
/// THE PURPOSE A CERTIFICATE IS RELIED ON FOR IS THE CALLER'S. Key usage and extended key usage are decoded and
/// accepted, but no purpose is checked against them here, beyond what the platform checks of a CA: the resolver
/// does not know what the certificate is being relied on for. Refusing them instead would refuse real chains,
/// ISO/IEC 18013-5 document signers among them, which carry both critical. The verifiers check a signing
/// certificate's key usage themselves (<see cref="KeyPurpose"/>).
/// </para>
/// <para>
/// NO POLICY PROCESSING (RFC 5280 section 6.1) IS DONE, SO THE EXTENSIONS THAT NEED IT ARE REFUSED, CRITICAL OR
/// NOT. Validation starts from anyPolicy with no explicit policy required, so certificate policies can fail a path
/// only through policy constraints or policy mappings, and inhibit anyPolicy changes which policies remain. This
/// library recognises all three and cannot process them, and section 4.2 requires a recognised extension to be
/// processed even when it is not critical, so a certificate carrying one is refused. Section 4.2.1.11 and 4.2.1.14
/// have a CA mark two of them critical in any case. What is left of certificate policies is interpreting their
/// qualifiers, which section 4.2.1.4 requires.
/// </para>
/// <para>
/// STRICT ABOUT STRUCTURE, LENIENT ABOUT ENCODING. Extensions are read with BER rules, so an encoding DER forbids,
/// such as a BOOLEAN TRUE written as 01, is still read. The order of a SET is not checked, and the DER profile
/// rules that do not change meaning are not enforced: a key usage may end in zero bits, as real CA certificates'
/// do, and an encoded cA FALSE is read as FALSE. A structure the schema rules out is refused. The question is
/// whether the content can be acted on, not how tidily it was written. A CRL distribution point is the exception:
/// it is read the way the CRL checks read it, so nothing is accepted that they would not follow.
/// </para>
/// <para>
/// A REPEATED EXTENSION IS REFUSED, CRITICAL OR NOT. Section 4.2: "A certificate MUST NOT include more than one
/// instance of a particular extension." Two copies have no single meaning. Readers also disagree about which one
/// counts: the platform's parsed view takes the first, a reader of every copy takes both.
/// </para>
/// <para>
/// THE PLATFORM DOES NOT DO THIS ITSELF. On Linux, chain building accepts a critical certificate policies, policy
/// mappings, policy constraints, inhibit anyPolicy or OCSP no check extension without reading it, and an empty
/// SEQUENCE where the schema requires at least one element. The loader accepts a certificate with a repeated
/// extension.
/// </para>
/// </remarks>
internal static class CriticalExtensions
{
    // Before the table, which reads them: static fields are initialised in the order they are written.
    // An address in a name is IPv4 or IPv6; in a name constraint it is an address and a mask of the same length.
    private static readonly int[] AddressLengths = [4, 16];
    private static readonly int[] AddressRangeLengths = [8, 32];

    private static readonly Dictionary<string, Action<AsnReader>> Schemas = new(StringComparer.Ordinal)
    {
        ["2.5.29.15"] = KeyUsage, // 4.2.1.3
        ["2.5.29.32"] = CertificatePolicies, // 4.2.1.4
        ["2.5.29.17"] = r => GeneralNames(r, null, inConstraint: false), // subject alternative name, 4.2.1.6
        ["2.5.29.19"] = BasicConstraints, // 4.2.1.9
        ["2.5.29.30"] = NameConstraints, // 4.2.1.10
        ["2.5.29.37"] = r => NonEmptySequenceOf(r, m => m.ReadObjectIdentifier()), // extended key usage, 4.2.1.12
        ["2.5.29.31"] = DistributionPoints, // CRL distribution points, 4.2.1.13
        ["1.3.6.1.5.5.7.48.1.5"] = r => r.ReadNull(), // OCSP no check, RFC 6960 section 4.2.2.2.1
    };

    // Policy mappings 4.2.1.5, policy constraints 4.2.1.11, inhibit anyPolicy 4.2.1.14.
    private static readonly HashSet<string> NeedPolicyProcessing = new(StringComparer.Ordinal) { "2.5.29.33", "2.5.29.36", "2.5.29.54" };

    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0);
    private static readonly Asn1Tag Context1 = new(TagClass.ContextSpecific, 1);

    private const string CpsQualifier = "1.3.6.1.5.5.7.2.1";
    private const string UserNoticeQualifier = "1.3.6.1.5.5.7.2.2";

    /// <summary>
    /// Why a certificate of <paramref name="path"/> cannot be relied on for its extensions; null when every one can.
    /// The certificate equal to <paramref name="anchor"/> by bytes is left out: RFC 5280 section 6.1.1 takes the
    /// trust anchor as an input to path validation, not as a certificate in the path. Every certificate is judged when
    /// <paramref name="anchor"/> is null or is not in <paramref name="path"/>.
    /// </summary>
    /// <remarks>
    /// The one loop both the trust resolver's built chain and an MSO revocation list's own chain go through. A second
    /// loop beside it would be free to judge one of them differently.
    /// </remarks>
    internal static string? UnprocessableBelow(IEnumerable<X509Certificate2> path, ReadOnlyMemory<byte>? anchor) =>
        path.Where(certificate => anchor is not { } bytes || !certificate.RawData.AsSpan().SequenceEqual(bytes.Span))
            .Select(Unprocessable)
            .FirstOrDefault(reason => reason is not null);

    /// <summary>Why <paramref name="certificate"/> cannot be relied on for its extensions; null when it can.</summary>
    internal static string? Unprocessable(X509Certificate2 certificate)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var extension in certificate.Extensions)
        {
            var oid = extension.Oid?.Value ?? "(no identifier)";
            if (!seen.Add(oid))
            {
                return $"The certificate '{certificate.Subject}' carries extension {oid} more than once.";
            }

            if (NeedPolicyProcessing.Contains(oid))
            {
                return $"The certificate '{certificate.Subject}' has a policy extension {oid}, which needs policy "
                    + "processing this library does not do.";
            }

            if (!extension.Critical)
            {
                continue;
            }

            if (!Schemas.TryGetValue(oid, out var schema))
            {
                return $"The certificate '{certificate.Subject}' has a critical extension {oid} that this library does not process.";
            }

            try
            {
                var reader = new AsnReader(extension.RawData, AsnEncodingRules.BER);
                schema(reader);
                reader.ThrowIfNotEmpty();
            }
            catch (AsnContentException)
            {
                return $"The certificate '{certificate.Subject}' has a critical extension {oid} that does not decode "
                    + "or holds something this library does not process.";
            }
        }

        return null;
    }

    /// <summary>A SEQUENCE with at least one element, each read by <paramref name="member"/>: SIZE (1..MAX).</summary>
    private static void NonEmptySequenceOf(AsnReader reader, Action<AsnReader> member, Asn1Tag? tag = null)
    {
        var sequence = reader.ReadSequence(tag);
        if (!sequence.HasData)
        {
            throw new AsnContentException("An empty SEQUENCE where at least one element is required.");
        }

        while (sequence.HasData)
        {
            member(sequence);
        }
    }

    private static bool Next(AsnReader reader, Asn1Tag tag) => reader.HasData && reader.PeekTag().HasSameClassAndValue(tag);

    // "When the keyUsage extension appears in a certificate, at least one of the bits MUST be set to 1."
    private static void KeyUsage(AsnReader reader)
    {
        if (!reader.ReadBitString(out _).Any(b => b != 0))
        {
            throw new AsnContentException("A key usage with no bit set.");
        }
    }

    // SEQUENCE SIZE (1..MAX) OF SEQUENCE { policyIdentifier, policyQualifiers SEQUENCE SIZE (1..MAX) OF
    // PolicyQualifierInfo OPTIONAL }. "If this extension is critical, the path validation software MUST be able to
    // interpret this extension (including the optional qualifier), or MUST reject the certificate." The two
    // qualifiers RFC 5280 defines are interpreted; any other is refused.
    private static void CertificatePolicies(AsnReader reader) => NonEmptySequenceOf(reader, member =>
    {
        var information = member.ReadSequence();
        information.ReadObjectIdentifier();
        if (information.HasData)
        {
            NonEmptySequenceOf(information, qualifiers =>
            {
                var qualifier = qualifiers.ReadSequence();
                switch (qualifier.ReadObjectIdentifier())
                {
                    case CpsQualifier: // CPSuri ::= IA5String
                        qualifier.ReadCharacterString(UniversalTagNumber.IA5String);
                        break;
                    case UserNoticeQualifier:
                        UserNotice(qualifier);
                        break;
                    default:
                        throw new AsnContentException("A policy qualifier other than a CPS pointer or a user notice.");
                }

                qualifier.ThrowIfNotEmpty();
            });
        }

        information.ThrowIfNotEmpty();
    });

    // UserNotice ::= SEQUENCE { noticeRef NoticeReference OPTIONAL, explicitText DisplayText OPTIONAL }
    // NoticeReference ::= SEQUENCE { organization DisplayText, noticeNumbers SEQUENCE OF INTEGER }
    private static void UserNotice(AsnReader reader)
    {
        var notice = reader.ReadSequence();
        if (Next(notice, Asn1Tag.Sequence))
        {
            var reference = notice.ReadSequence();
            DisplayText(reference);
            var numbers = reference.ReadSequence();
            while (numbers.HasData)
            {
                numbers.ReadInteger();
            }

            reference.ThrowIfNotEmpty();
        }

        if (notice.HasData)
        {
            DisplayText(notice);
        }

        notice.ThrowIfNotEmpty();
    }

    // DisplayText ::= CHOICE { ia5String, visibleString, bmpString, utf8String }
    private static void DisplayText(AsnReader reader)
    {
        var kind = reader.PeekTag();
        UniversalTagNumber[] allowed =
            [UniversalTagNumber.IA5String, UniversalTagNumber.VisibleString, UniversalTagNumber.BMPString, UniversalTagNumber.UTF8String];
        var match = allowed.FirstOrDefault(t => kind.HasSameClassAndValue(new Asn1Tag(t)));
        if (match == default)
        {
            throw new AsnContentException("A display text of a type RFC 5280 does not allow.");
        }

        reader.ReadCharacterString(match);
    }

    // SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER (0..MAX) OPTIONAL }.
    private static void BasicConstraints(AsnReader reader)
    {
        var sequence = reader.ReadSequence();
        if (Next(sequence, Asn1Tag.Boolean))
        {
            sequence.ReadBoolean();
        }

        if (sequence.HasData && sequence.ReadInteger().Sign < 0)
        {
            throw new AsnContentException("A negative path length.");
        }

        sequence.ThrowIfNotEmpty();
    }

    // SEQUENCE { permittedSubtrees [0] OPTIONAL, excludedSubtrees [1] OPTIONAL }, each SEQUENCE SIZE (1..MAX) OF
    // SEQUENCE { base GeneralName, minimum [0] DEFAULT 0, maximum [1] OPTIONAL }. "Conforming CAs MUST NOT issue
    // certificates where name constraints is an empty sequence", and in this profile "the minimum MUST be zero, and
    // maximum MUST be absent", so a subtree is its base alone.
    private static void NameConstraints(AsnReader reader)
    {
        var sequence = reader.ReadSequence();
        if (!sequence.HasData)
        {
            throw new AsnContentException("Empty name constraints.");
        }

        foreach (var tag in new[] { Context0, Context1 })
        {
            if (Next(sequence, tag))
            {
                NonEmptySequenceOf(sequence, subtrees =>
                {
                    var subtree = subtrees.ReadSequence();
                    GeneralName(subtree, inConstraint: true);
                    subtree.ThrowIfNotEmpty();
                }, tag.AsConstructed());
            }
        }

        sequence.ThrowIfNotEmpty();
    }

    // Only what the CRL checks follow is accepted: every point must be one CrlScope reads, by its own reading, to at
    // least one http or https URL. A point limited to some reasons, naming a CRL issuer, named relative to one,
    // reachable only some other way, or encoded so that reading fails leads to a CRL that is never fetched. Asking
    // CrlScope rather than restating its rules here is what keeps the two from disagreeing.
    private static void DistributionPoints(AsnReader reader)
    {
        var points = CrlScope.Points(reader.ReadEncodedValue().ToArray());
        if (points.Count == 0 || points.Any(urls => urls is not { Count: > 0 }))
        {
            throw new AsnContentException("A distribution point the CRL checks do not follow.");
        }
    }

    // GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName.
    private static void GeneralNames(AsnReader reader, Asn1Tag? tag, bool inConstraint) =>
        NonEmptySequenceOf(reader, r => GeneralName(r, inConstraint), tag);

    // SPEC: RFC 5280 section 4.2.1.6. GeneralName is a CHOICE of context-specific tags, implicitly tagged except
    // directoryName, which is explicit because Name is itself a CHOICE. x400Address and ediPartyName are refused:
    // nothing in this path compares them. So is an otherName in a name constraint, which the platform enforces for
    // no type it accepts.
    private static void GeneralName(AsnReader reader, bool inConstraint)
    {
        var tag = reader.PeekTag();
        if (tag.TagClass != TagClass.ContextSpecific)
        {
            throw new AsnContentException("A GeneralName that is not context-specific.");
        }

        switch (tag.TagValue)
        {
            case 0 when !inConstraint: // otherName: SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY }
                var other = reader.ReadSequence(tag);
                other.ReadObjectIdentifier();
                var value = other.ReadSequence(Context0.AsConstructed());
                value.ReadEncodedValue();
                value.ThrowIfNotEmpty();
                other.ThrowIfNotEmpty();
                break;
            case 1 or 2 or 6: // rfc822Name, dNSName, uniformResourceIdentifier: IA5String
                reader.ReadCharacterString(UniversalTagNumber.IA5String, tag);
                break;
            case 4: // directoryName: [4] EXPLICIT Name
                var directory = reader.ReadSequence(tag);
                Name(directory);
                directory.ThrowIfNotEmpty();
                break;
            case 7: // iPAddress: an address, or in a name constraint an address and its mask
                if (!(inConstraint ? AddressRangeLengths : AddressLengths).Contains(reader.ReadOctetString(tag).Length))
                {
                    throw new AsnContentException("An iPAddress of a length that is no address.");
                }

                break;
            case 8: // registeredID: OBJECT IDENTIFIER
                reader.ReadObjectIdentifier(tag);
                break;
            default:
                throw new AsnContentException($"A GeneralName with tag [{tag.TagValue}] this library does not process here.");
        }
    }

    // Name ::= SEQUENCE OF RelativeDistinguishedName, where RelativeDistinguishedName ::= SET SIZE (1..MAX) OF
    // SEQUENCE { type OBJECT IDENTIFIER, value ANY }. The order of a SET is not checked: an unsorted one is an
    // encoding fault, not a structure that cannot be acted on.
    private static void Name(AsnReader reader)
    {
        var name = reader.ReadSequence();
        while (name.HasData)
        {
            var relative = name.ReadSetOf(skipSortOrderValidation: true);
            if (!relative.HasData)
            {
                throw new AsnContentException("An empty relative distinguished name.");
            }

            while (relative.HasData)
            {
                var attribute = relative.ReadSequence();
                attribute.ReadObjectIdentifier();
                attribute.ReadEncodedValue();
                attribute.ThrowIfNotEmpty();
            }
        }
    }
}
