using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust.Tests;

/// <summary>
/// A chain whose certificates carry an extension this library cannot process is refused, as RFC 5280 section 4.2
/// requires: any critical one it does not act on, and the policy extensions critical or not. That includes the
/// cases the platform's chain building lets through.
/// </summary>
/// <remarks>
/// What belongs here: that rule, through the resolver and on the decoder directly. Every case in Unprocessable
/// below was trusted before the rule existed: on Linux, chain building never processes the policy
/// extensions and accepts an empty SEQUENCE where the schema needs an element. The well-formed chain and the untidy
/// encodings are the other half: a decoder stricter than the content needs would refuse real certificates, and
/// only accepted cases show that it does not.
/// </remarks>
public sealed partial class CriticalExtensionTests : IDisposable
{
    private const string Issuer = "https://issuer.example";
    // The three reasons the rule gives, {0} being the extension's object identifier.
    private const string DoesNotDecode = "has a critical extension {0} that does not decode or holds something this library does not process";
    private const string NotProcessed = "has a critical extension {0} that this library does not process";
    private const string NeedsPolicy = "has a policy extension {0}, which needs policy processing this library does not do";

    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly X509Certificate2 _root;

    public CriticalExtensionTests()
    {
        _root = Root();
    }

    public void Dispose()
    {
        _root.Dispose();
        _rootKey.Dispose();
        _intermediateKey.Dispose();
        _leafKey.Dispose();
    }

    /// <summary>
    /// Each case the platform trusted, with the reason the rule gives: a malformed extension it never decodes, an
    /// empty SEQUENCE where SIZE (1..MAX), or a well-formed policy extension whose meaning needs policy processing.
    /// </summary>
    public static TheoryData<string, string, string> Unprocessable() => new()
    {
        { "2.5.29.32", "FF", DoesNotDecode }, // certificate policies, never decoded by the platform
        { "2.5.29.32", "3000", DoesNotDecode },
        { "1.3.6.1.5.5.7.48.1.5", "3000", DoesNotDecode }, // OCSP no check, not a NULL
        { "2.5.29.17", "3000", DoesNotDecode }, // subject alternative name, SIZE (1..MAX)
        { "2.5.29.37", "3000", DoesNotDecode }, // extended key usage, SIZE (1..MAX)
        { "2.5.29.31", "3000", DoesNotDecode }, // CRL distribution points, SIZE (1..MAX)
        { "2.5.29.30", "3000", DoesNotDecode }, // name constraints, empty is forbidden
        { "2.5.29.36", "30038001" + "00", NeedsPolicy }, // policy constraints, requireExplicitPolicy 0
        { "2.5.29.33", "300E300C06045" + "51D200006045" + "51D2000", NeedsPolicy }, // policy mappings, anyPolicy to anyPolicy
        { "2.5.29.54", "020100", NeedsPolicy }, // inhibit anyPolicy 0
    };

    [Theory]
    [MemberData(nameof(Unprocessable))]
    public async Task A_leaf_with_a_critical_extension_that_cannot_be_processed_is_refused(string oid, string value, string reason)
    {
        using var intermediate = Intermediate();
        using var leaf = Leaf(intermediate, new X509Extension(oid, Convert.FromHexString(value), critical: true));

        var status = await Resolve(leaf, intermediate);

        if (RefusedByTheRule(status, "'CN=Leaf' " + Reason(reason, oid)))
        {
            Assert.Equal(_root.Subject, status.TrustAnchorSubject);
        }
    }

    [Theory]
    [MemberData(nameof(Unprocessable))]
    public async Task An_intermediate_with_a_critical_extension_that_cannot_be_processed_is_refused(string oid, string value, string reason)
    {
        using var intermediate = Intermediate(new X509Extension(oid, Convert.FromHexString(value), critical: true));
        using var leaf = Leaf(intermediate);

        var status = await Resolve(leaf, intermediate);

        RefusedByTheRule(status, "'CN=Intermediate' " + Reason(reason, oid));
    }

    /// <summary>
    /// Asserts the chain was refused, and by the rule wherever the platform let the chain reach it. Returns
    /// whether the rule was the one that refused.
    /// </summary>
    /// <remarks>
    /// On Linux chain building lets every case here through, so there the rule must be what refuses, with its own
    /// reason. On Windows the chain engine refuses some of them itself (InvalidPolicyConstraints, InvalidExtension)
    /// before the chain anchors, and the reason is then the platform's chain status. Refused either way, which is
    /// what the rule is for.
    /// </remarks>
    private static bool RefusedByTheRule(IssuerTrustStatus status, string reason)
    {
        Assert.False(status.Trusted);
        if (!OperatingSystem.IsLinux() && status.Reason!.Contains("does not anchor on a configured trust anchor", StringComparison.Ordinal))
        {
            return false;
        }

        Assert.Contains(reason, status.Reason);
        return true;
    }

    [Fact]
    public async Task Well_formed_critical_extensions_this_library_acts_on_are_trusted()
    {
        using var intermediate = Intermediate(
            Critical("2.5.29.32", Policies),
            Critical("2.5.29.30", NameConstraints));
        using var leaf = Leaf(
            intermediate,
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true),
            new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.0.18013.5.1.2") }, critical: true),
            Critical("2.5.29.17", SubjectAlternativeNames),
            Critical("2.5.29.31", DistributionPoint),
            Critical("1.3.6.1.5.5.7.48.1.5", w => w.WriteNull()));

        var status = await Resolve(leaf, intermediate);

        Assert.True(status.Trusted, status.Reason);
    }

    [Fact]
    public async Task A_refused_chain_fetches_no_CRL()
    {
        // The rule runs before revocation, so a chain it refuses costs no request to a host its certificate names.
        var handler = new CountingHandler();
        using var client = new HttpClient(handler);
        using var intermediate = Intermediate();
        using var leaf = Leaf(
            intermediate,
            Critical("2.5.29.31", DistributionPoint),
            new X509Extension("2.5.29.54", [0x02, 0x01, 0x00], critical: true));
        var resolver = new StaticTrustListResolver(
            [Issuer], "static", [_root], null, new CertificateRevocationPolicy { HttpClient = client });

        var status = await resolver.ResolveAsync(Issuer, [leaf.RawData, intermediate.RawData]);

        Assert.False(status.Trusted);
        Assert.Equal(0, handler.Requests);
    }

    [Fact]
    public async Task The_anchor_itself_is_not_judged_by_this_rule()
    {
        // RFC 5280 section 6.1.1 takes the trust anchor as an input, not as a certificate in the path. On every
        // platform the rule never names the anchor. On Linux the chain is also trusted; the Windows chain engine
        // refuses this anchor itself, before the rule runs.
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Root With Odd Policies", rootKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509Extension("2.5.29.32", [0xFF], critical: true));
        using var root = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        using var leaf = SignedBy(root.SubjectName, rootKey, "CN=Leaf", _leafKey, isCa: false);

        var status = await new StaticTrustListResolver([Issuer], trustAnchors: [root]).ResolveAsync(Issuer, [leaf.RawData]);

        Assert.DoesNotContain("'CN=Root With Odd Policies' has a", status.Reason ?? string.Empty, StringComparison.Ordinal);
        if (OperatingSystem.IsLinux())
        {
            Assert.True(status.Trusted, status.Reason);
        }
    }

    public static TheoryData<string, string, string> RefusedByTheDecoder() => new()
    {
        { "1.2.3.4.5", "0500", NotProcessed }, // not recognised, whatever its value
        { "1.3.6.1.5.5.7.1.1", "3000", NotProcessed }, // authority information access, never fetched from
        { "1.3.6.1.5.5.7.48.1.5", "05000500", DoesNotDecode }, // trailing data after the value
        { "2.5.29.15", "030100", DoesNotDecode }, // key usage with no bit set
        { "2.5.29.19", "30060101FF0201FF", DoesNotDecode }, // a negative path length
        { "2.5.29.17", "3003820180", DoesNotDecode }, // a dNSName that is not IA5
        { "2.5.29.17", "3002A900", DoesNotDecode }, // GeneralName tag [9]
        { "2.5.29.17", "3002A300", DoesNotDecode }, // x400Address, compared by nothing in the path
        { "2.5.29.17", "300787050102030405", DoesNotDecode }, // an iPAddress of five bytes
        { "2.5.29.17", "3006A40430023100", DoesNotDecode }, // a directoryName with an empty relative name
        { "2.5.29.30", "3015A0133011A00F06082B06010505070809A0030C0161", DoesNotDecode }, // an otherName constraint
        { "2.5.29.30", "300AA0083006820161800100", DoesNotDecode }, // a subtree with a minimum
        { "2.5.29.31", "30063004810203F8", DoesNotDecode }, // a distribution point with only reasons
        { "2.5.29.31", "30083006A004A1020500", DoesNotDecode }, // a name relative to the CRL issuer, never followed
        { "2.5.29.31", "3010300EA00CA00A86086C6461703A2F2F78", DoesNotDecode }, // only an ldap URL, never fetched
        { "2.5.29.31", "30143012A00CA00A8608687474703A2F2F78810203F8", DoesNotDecode }, // a full name limited to reasons
        // URLs the CRL checks cannot read or parse, so would never fetch.
        { "2.5.29.31", "3011300FA00DA00B868108687474703A2F2F78", DoesNotDecode }, // a long-form length
        { "2.5.29.31", "30123010A00EA00CA60A1608687474703A2F2F78", DoesNotDecode }, // a constructed IA5String
        { "2.5.29.31", "300F300DA00BA0098607687474703A2F2F", DoesNotDecode }, // "http://" and nothing more
        { "2.5.29.31", "30143012A010A00E860C687474703A2F2F6120622F78", DoesNotDecode }, // a space in the host
        { "2.5.29.32", "300930070603551D203000", DoesNotDecode }, // empty qualifiers, SIZE (1..MAX)
        { "2.5.29.37", "30030601", DoesNotDecode }, // a truncated object identifier
    };

    /// <summary>Encodings that are not minimal DER but say something the path acts on; real CA certificates carry some.</summary>
    public static TheoryData<string, string> AcceptedByTheDecoder() => new()
    {
        { "2.5.29.15", "030200A4" }, // key usage with trailing zero bits, as a published EUDI wallet issuer CA encodes it
        { "2.5.29.19", "3003010100" }, // cA encoded as FALSE, which DER would leave out
        { "2.5.29.19", "3003010101" }, // cA TRUE written as 01, which DER writes as FF and a DER reader refuses
        { "2.5.29.17", "301AA418301631143008060355040A0C0161300806035504030C0162" }, // a SET whose members are out of DER order
        { "2.5.29.19", "3003020101" }, // a path length without cA, meaningless but harmless
        { "2.5.29.31", "301A3018A016A01486086C6461703A2F2F788608687474703A2F2F78" }, // an ldap URL beside an http one
    };

    [Theory]
    [MemberData(nameof(AcceptedByTheDecoder))]
    public void The_decoder_reads_an_untidy_encoding_of_something_it_acts_on(string oid, string value)
    {
        using var certificate = SelfSigned(new X509Extension(oid, Convert.FromHexString(value), critical: true));

        Assert.Null(CriticalExtensions.Unprocessable(certificate));
    }

    [Fact]
    public void A_policy_extension_is_refused_even_when_it_is_not_critical()
    {
        // RFC 5280 section 4.2: a recognised non-critical extension "MUST be processed", and this one cannot be.
        using var certificate = SelfSigned(new X509Extension("2.5.29.36", Convert.FromHexString("3003800100"), critical: false));

        Assert.Equal(
            "The certificate 'CN=Decoder' " + Reason(NeedsPolicy, "2.5.29.36") + ".",
            CriticalExtensions.Unprocessable(certificate));
    }

    [Fact]
    public void Trailing_content_inside_a_qualifier_is_refused()
    {
        using var certificate = SelfSigned(Critical("2.5.29.32", w => Policy(w, "1.3.6.1.5.5.7.2.1", q =>
        {
            q.WriteCharacterString(UniversalTagNumber.IA5String, "https://ca.example/cps");
            q.WriteInteger(1);
        })));

        Assert.NotNull(CriticalExtensions.Unprocessable(certificate));
    }

    [Fact]
    public void Trailing_content_inside_a_user_notice_is_refused()
    {
        using var certificate = SelfSigned(Critical("2.5.29.32", w => Policy(w, "1.3.6.1.5.5.7.2.2", q =>
        {
            using (q.PushSequence())
            {
                q.WriteCharacterString(UniversalTagNumber.UTF8String, "Read the CPS.");
                q.WriteInteger(1);
            }
        })));

        Assert.NotNull(CriticalExtensions.Unprocessable(certificate));
    }

    [Fact]
    public void Trailing_content_inside_an_other_name_value_is_refused()
    {
        using var certificate = SelfSigned(Critical("2.5.29.17", w =>
        {
            using (w.PushSequence())
            using (w.PushSequence(Context(0, true)))
            {
                w.WriteObjectIdentifier("1.3.6.1.4.1.311.20.2.3");
                using (w.PushSequence(Context(0, true)))
                {
                    w.WriteCharacterString(UniversalTagNumber.UTF8String, "someone@issuer.example");
                    w.WriteInteger(1);
                }
            }
        }));

        Assert.NotNull(CriticalExtensions.Unprocessable(certificate));
    }

    [Theory]
    [MemberData(nameof(RefusedByTheDecoder))]
    public void The_decoder_refuses_what_it_cannot_process(string oid, string value, string reason)
    {
        using var certificate = SelfSigned(new X509Extension(oid, Convert.FromHexString(value), critical: true));

        Assert.Equal("The certificate 'CN=Decoder' " + Reason(reason, oid) + ".", CriticalExtensions.Unprocessable(certificate));
    }

    [Fact]
    public void A_policy_qualifier_other_than_the_two_RFC_5280_defines_is_refused()
    {
        using var certificate = SelfSigned(Critical("2.5.29.32", w => Policy(w, "1.2.3.99", q => q.WriteOctetString([1]))));

        Assert.NotNull(CriticalExtensions.Unprocessable(certificate));
    }

    [Fact]
    public void A_CPS_pointer_that_is_not_IA5_is_refused()
    {
        using var certificate = SelfSigned(Critical("2.5.29.32", w => Policy(w, "1.3.6.1.5.5.7.2.1", q => q.WriteInteger(1))));

        Assert.NotNull(CriticalExtensions.Unprocessable(certificate));
    }

    [Fact]
    public void A_user_notice_with_a_reference_and_text_is_interpreted()
    {
        using var certificate = SelfSigned(Critical("2.5.29.32", w => Policy(w, "1.3.6.1.5.5.7.2.2", q =>
        {
            using (q.PushSequence())
            {
                using (q.PushSequence())
                {
                    q.WriteCharacterString(UniversalTagNumber.VisibleString, "Example CA");
                    using (q.PushSequence())
                    {
                        q.WriteInteger(1);
                    }
                }

                q.WriteCharacterString(UniversalTagNumber.BMPString, "Relying parties: read the CPS.");
            }
        })));

        Assert.Null(CriticalExtensions.Unprocessable(certificate));
    }

    [Fact]
    public void A_malformed_extension_that_is_not_critical_is_not_this_rule_s_business()
    {
        using var certificate = SelfSigned(new X509Extension("2.5.29.32", [0xFF], critical: false));

        Assert.Null(CriticalExtensions.Unprocessable(certificate));
    }

    private static string Reason(string format, string oid) => format.Replace("{0}", oid, StringComparison.Ordinal);

    private Task<IssuerTrustStatus> Resolve(X509Certificate2 leaf, X509Certificate2 intermediate) =>
        new StaticTrustListResolver([Issuer], trustAnchors: [_root]).ResolveAsync(Issuer, [leaf.RawData, intermediate.RawData]);

    private X509Certificate2 Root()
    {
        var request = new CertificateRequest("CN=Root", _rootKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private X509Certificate2 Intermediate(params X509Extension[] extra) =>
        SignedBy(_root.SubjectName, _rootKey, "CN=Intermediate", _intermediateKey, isCa: true, extra);

    private X509Certificate2 Leaf(X509Certificate2 intermediate, params X509Extension[] extra) =>
        SignedBy(intermediate.SubjectName, _intermediateKey, "CN=Leaf", _leafKey, isCa: false, extra);

    /// <summary>
    /// Signed with the issuer's key directly rather than through the issuer certificate, because the platform
    /// refuses to pair a key with a certificate whose own extensions do not decode.
    /// </summary>
    private static X509Certificate2 SignedBy(
        X500DistinguishedName issuer, ECDsa issuerKey, string subject, ECDsa key, bool isCa, params X509Extension[] extra)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        if (isCa)
        {
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        }

        foreach (var extension in extra)
        {
            request.CertificateExtensions.Add(extension);
        }

        return request.Create(
            issuer,
            X509SignatureGenerator.CreateForECDsa(issuerKey),
            DateTimeOffset.UtcNow.AddHours(-1),
            DateTimeOffset.UtcNow.AddMonths(6),
            Guid.NewGuid().ToByteArray());
    }

    private static X509Certificate2 SelfSigned(X509Extension extension)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Decoder", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(extension);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private static X509Extension Critical(string oid, Action<AsnWriter> write)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        write(writer);
        return new X509Extension(oid, writer.Encode(), critical: true);
    }

    private static Asn1Tag Context(int number, bool constructed = false) => new(TagClass.ContextSpecific, number, constructed);

    // One policy with one qualifier.
    private static void Policy(AsnWriter w, string qualifierId, Action<AsnWriter> qualifier)
    {
        using (w.PushSequence())
        using (w.PushSequence())
        {
            w.WriteObjectIdentifier("2.5.29.32.0");
            using (w.PushSequence())
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(qualifierId);
                qualifier(w);
            }
        }
    }

    // A policy with a CPS pointer, as qualified certificates carry.
    private static void Policies(AsnWriter w) =>
        Policy(w, "1.3.6.1.5.5.7.2.1", q => q.WriteCharacterString(UniversalTagNumber.IA5String, "https://ca.example/cps"));

    // A permitted dNSName subtree and an excluded IPv4 range.
    private static void NameConstraints(AsnWriter w)
    {
        using (w.PushSequence())
        {
            using (w.PushSequence(Context(0, true)))
            using (w.PushSequence())
            {
                w.WriteCharacterString(UniversalTagNumber.IA5String, "issuer.example", Context(2));
            }

            using (w.PushSequence(Context(1, true)))
            using (w.PushSequence())
            {
                w.WriteOctetString([10, 0, 0, 0, 255, 0, 0, 0], Context(7));
            }
        }
    }

    // dNSName, uniformResourceIdentifier, directoryName, iPAddress and an otherName: the forms with different tagging.
    private static void SubjectAlternativeNames(AsnWriter w)
    {
        using (w.PushSequence())
        {
            w.WriteCharacterString(UniversalTagNumber.IA5String, "issuer.example", Context(2));
            w.WriteCharacterString(UniversalTagNumber.IA5String, "https://issuer.example", Context(6));
            using (w.PushSequence(Context(4, true)))
            {
                w.WriteEncodedValue(new X500DistinguishedName("CN=Directory Name, O=Example").RawData);
            }

            w.WriteOctetString(new byte[16], Context(7));
            using (w.PushSequence(Context(0, true)))
            {
                w.WriteObjectIdentifier("1.3.6.1.4.1.311.20.2.3");
                using (w.PushSequence(Context(0, true)))
                {
                    w.WriteCharacterString(UniversalTagNumber.UTF8String, "someone@issuer.example");
                }
            }
        }
    }

    private static void DistributionPoint(AsnWriter w)
    {
        using (w.PushSequence())
        using (w.PushSequence())
        using (w.PushSequence(Context(0, true)))
        using (w.PushSequence(Context(0, true)))
        {
            w.WriteCharacterString(UniversalTagNumber.IA5String, "http://ca.example/ca.crl", Context(6));
        }
    }

    private sealed class CountingHandler : HttpMessageHandler
    {
        private int _requests;

        public int Requests => _requests;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.NotFound));
        }
    }
}
