using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tessio.Verifier.Core;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core.Mdoc.Tests;

// What belongs here: an MSO revocation list's own chain held to the extension rule the trust resolver applies to
// every chain it builds (CriticalExtensions.UnprocessableBelow), on each route that can anchor a list. No route
// passes the list's whole chain to the resolver, so without the rule here a list signed through a certificate the
// library cannot process was believed wherever the platform's chain building let it through, as Linux does for the
// policy extensions.
public sealed partial class MsoRevocationTests
{
    private const string PolicyConstraints = "2.5.29.36";
    private const string InhibitAnyPolicy = "2.5.29.54";

    [Fact]
    public async Task ASignerUnderTheIaca_CarryingAPolicyExtension_IsRefused()
    {
        // -06.2 with the issuer in hand: the seam is asked about the IACA alone, never about the list's signer.
        var (signer, key) = ListSignerWith(_builder.IacaCertificate, _builder.IacaKey, PolicyExtension(PolicyConstraints));
        using (signer)
        using (key)
        {
            _list.UseSigner(signer, key, _builder.IacaCertificate);
            _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);
            _http.Serve(ListUri, _list.StatusList(ListUri, bits: 1, 0));

            var result = await VerifyAsync();

            AssertRefusedForTheExtension(result, "CN=Test Extension List Signer", PolicyConstraints);
            if (OperatingSystem.IsLinux())
            {
                // Reported as refused, not as the seam left it: the seam vouched for the IACA, not for this signer.
                Assert.False(Assert.Single(result.Revocation!).Signer!.Trusted);
            }
        }
    }

    [Fact]
    public async Task TheIacaToppingTheListsChain_IsNotJudged()
    {
        // -06.2 with the issuer in hand as the list's top: the certificate that signed the Document Signer is the
        // trust anchor -06.2.1 names, so it is left out, as the resolver leaves out a configured anchor. On Linux the
        // list is then accepted; on every platform the rule never names it.
        using var iacaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var iaca = CertificateAuthority(
            "CN=Test IACA With Policies", iacaKey, issuer: null, issuerKey: null, extra: PolicyExtension(PolicyConstraints, critical: false));
        using var builder = new MdocTestBuilder(iaca, iacaKey) { MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri) };
        using var list = new RevocationListBuilder(iaca, iacaKey) { IncludeIssuerInChain = true };
        _http.Serve(ListUri, list.StatusList(ListUri, bits: 1, 0));
        var verifier = new MdocVerifier(
            new StaticTrustListResolver([], source: "mdoc-test", trustAnchors: [iaca]), clock: null, httpClient: new HttpClient(_http));

        var result = await verifier.VerifyAsync(Credential(builder), Context(builder));

        Assert.DoesNotContain(result.Errors, e => e.Message.Contains("'CN=Test IACA With Policies' has a", StringComparison.Ordinal));
        if (OperatingSystem.IsLinux())
        {
            Assert.True(result.IsValid, Codes(result));
        }
    }

    [Fact]
    public async Task AnIntermediateBelowTheNamedCertificate_CarryingAPolicyExtension_IsRefused()
    {
        // -06.1: the reference names the root, and the list's chain runs signer, intermediate. The intermediate is
        // below the anchor, so it is judged.
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = CertificateAuthority("CN=Test Revocation Root", rootKey, issuer: null, issuerKey: null);
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ca = CertificateAuthority(
            "CN=Test Revocation Intermediate", caKey, root, rootKey, extra: PolicyExtension(PolicyConstraints));
        using var list = new RevocationListBuilder(ca, caKey) { IncludeIssuerInChain = true };
        _http.Serve(ListUri, list.StatusList(ListUri, bits: 1, 0));
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri, certificate: root.RawData);

        AssertRefusedForTheExtension(await VerifyAsync(), "CN=Test Revocation Intermediate", PolicyConstraints);
    }

    [Fact]
    public async Task WhereOnlyTheSeamCanVouch_TheRuleDoesNotDependOnTheResolver()
    {
        // -06.2 with neither carrying the IACA: the seam is asked about the list's own chain. A resolver that trusts
        // everything, as an integrator's own may, does not stand in for the rule.
        using var iacaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var iaca = CertificateAuthority("CN=Test Named IACA", iacaKey, issuer: null, issuerKey: null, withKeyId: true);
        using var builder = new MdocTestBuilder(iaca, iacaKey)
        {
            MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri),
            X5ChainWithoutIssuer = true,
        };
        var (signer, key) = ListSignerWith(iaca, iacaKey, PolicyExtension(InhibitAnyPolicy));
        using (signer)
        using (key)
        {
            using var list = new RevocationListBuilder(iaca, iacaKey);
            list.UseSigner(signer, key, iaca);
            _http.Serve(ListUri, list.StatusList(ListUri, bits: 1, 0));
            var verifier = new MdocVerifier(new SameAnchorForAll(), clock: null, httpClient: new HttpClient(_http));

            AssertRefusedForTheExtension(
                await verifier.VerifyAsync(Credential(builder), Context(builder)), "CN=Test Extension List Signer", InhibitAnyPolicy);
        }
    }

    [Fact]
    public async Task TheNamedCertificateItself_IsNotJudged()
    {
        // RFC 5280 section 6.1.1 takes the trust anchor as an input, not as a certificate in the path, so the
        // certificate the reference names is left out even where it tops the list's chain. On Linux the list is
        // then accepted; on every platform the rule never names it.
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ca = CertificateAuthority(
            "CN=Test Named Revocation CA", caKey, issuer: null, issuerKey: null, extra: PolicyExtension(PolicyConstraints, critical: false));
        using var list = new RevocationListBuilder(ca, caKey) { IncludeIssuerInChain = true };
        _http.Serve(ListUri, list.StatusList(ListUri, bits: 1, 0));
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri, certificate: ca.RawData);

        var result = await VerifyAsync();

        Assert.DoesNotContain(result.Errors, e => e.Message.Contains("'CN=Test Named Revocation CA' has a", StringComparison.Ordinal));
        if (OperatingSystem.IsLinux())
        {
            Assert.True(result.IsValid, Codes(result));
        }
    }

    /// <summary>
    /// Refused as status_invalid on every platform, and on Linux, where chain building lets the extension through,
    /// for the rule's own reason naming the certificate and the extension.
    /// </summary>
    private static void AssertRefusedForTheExtension(VerificationResult result, string subject, string oid)
    {
        AssertRefused(result, ErrorCodes.StatusInvalid);
        if (OperatingSystem.IsLinux())
        {
            Assert.Contains(result.Errors, e => e.Message.Contains($"'{subject}' has a policy extension {oid}", StringComparison.Ordinal));
        }
    }

    // requireExplicitPolicy 0 for policy constraints; 0 for inhibit anyPolicy. Well formed, and refused all the
    // same: their meaning needs policy processing, which this library does not do.
    private static X509Extension PolicyExtension(string oid, bool critical = true) =>
        new(oid, oid == PolicyConstraints ? [0x30, 0x03, 0x80, 0x01, 0x00] : [0x02, 0x01, 0x00], critical);

    /// <summary>A list signer issued by <paramref name="issuer"/>, carrying <paramref name="extra"/>. The caller owns both.</summary>
    private static (X509Certificate2 Signer, ECDsa Key) ListSignerWith(X509Certificate2 issuer, ECDsa issuerKey, X509Extension extra)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Test Extension List Signer", key, HashAlgorithmName.SHA256);
        if (issuer.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Any())
        {
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        }

        request.CertificateExtensions.Add(extra);
        var signer = request.Create(
            issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey),
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1), Guid.NewGuid().ToByteArray());
        return (signer, key);
    }
}
