using System.Security.Cryptography;
using Tessio.Verifier.Core;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core.Mdoc.Tests;

/// <summary>
/// What belongs here: what an mdoc result says about its MSO revocation checks (<see cref="VerificationResult.Revocation"/>),
/// on each route a list's trust can take and on the ways the check is not run. Whether a list passes or fails a credential
/// is the subject of the other parts of this class.
/// </summary>
public sealed partial class MsoRevocationTests
{
    private static string Sha256(byte[] der) => Convert.ToHexString(SHA256.HashData(der));

    [Theory]
    [InlineData(false)] // the MSO carries its IACA, so the list is held to that IACA by signature
    [InlineData(true)] // it does not, so the seam places the list's own chain
    public async Task A_good_status_list_reports_its_list_and_its_signer_under_the_iaca(bool msoWithoutIaca)
    {
        _builder.X5ChainWithoutIssuer = msoWithoutIaca;
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(1, ListUri);
        _http.Serve(ListUri, _list.StatusList(ListUri, bits: 1, 1, 0));

        var result = await VerifyAsync();

        Assert.True(result.IsValid, Codes(result));
        var check = Assert.Single(result.Revocation!);
        Assert.Equal(RevocationMechanism.MsoStatusList, check.Mechanism);
        Assert.Equal(RevocationOutcome.Good, check.Outcome);
        Assert.Equal(ListUri, check.Uri);
        var signer = check.Signer!;
        Assert.Equal(_list.SignerCertificate.Subject, signer.Identifier);
        Assert.True(signer.Trusted);
        Assert.Equal("mdoc-test", signer.TrustListSource);
        Assert.Equal(Sha256(_builder.IacaCertificate.RawData), signer.TrustAnchorThumbprint);
        Assert.Equal(Sha256(_list.SignerCertificate.RawData), signer.SigningCertificateThumbprint);
    }

    [Fact]
    public async Task A_revoked_entry_fails_and_is_reported_revoked()
    {
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(2, ListUri);
        _http.Serve(ListUri, _list.StatusList(ListUri, bits: 1, 0, 0, 1));

        var result = await VerifyAsync();

        Assert.False(result.IsValid);
        var check = Assert.Single(result.Revocation!);
        Assert.Equal(RevocationOutcome.Revoked, check.Outcome);
        Assert.True(check.Signer!.Trusted);
    }

    [Theory]
    [InlineData(true, RevocationOutcome.Revoked)]
    [InlineData(false, RevocationOutcome.Good)]
    public async Task An_identifier_list_is_reported_as_its_own_mechanism(bool listed, string outcome)
    {
        _builder.MsoStatus = RevocationListBuilder.IdentifierListReference(OurId, ListUri);
        _http.Serve(ListUri, listed ? _list.IdentifierList(ListUri, [0x09], OurId) : _list.IdentifierList(ListUri, [0x09]));

        var check = Assert.Single((await VerifyAsync()).Revocation!);

        Assert.Equal(RevocationMechanism.MsoIdentifierList, check.Mechanism);
        Assert.Equal(outcome, check.Outcome);
    }

    [Fact]
    public async Task A_list_anchored_on_the_certificate_its_reference_names_reports_that_certificate()
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ca = CertificateAuthority("CN=Test Revocation CA", caKey, issuer: null, issuerKey: null);
        using var list = new RevocationListBuilder(ca, caKey);
        _http.Serve(ListUri, list.StatusList(ListUri, bits: 1, 0));
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri, certificate: ca.RawData);

        var result = await VerifyAsync();

        Assert.True(result.IsValid, Codes(result));
        var signer = Assert.Single(result.Revocation!).Signer!;
        Assert.True(signer.Trusted);
        Assert.Equal(ca.Subject, signer.TrustAnchorSubject);
        Assert.Equal(Sha256(ca.RawData), signer.TrustAnchorThumbprint);
        // The anchor came from the MSO, not from any trust list.
        Assert.Null(signer.TrustListSource);
        Assert.Equal(Sha256(list.SignerCertificate.RawData), signer.SigningCertificateThumbprint);
    }

    [Fact]
    public async Task A_list_the_seam_refuses_reports_its_signer_untrusted()
    {
        _builder.X5ChainWithoutIssuer = true;
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);
        _http.Serve(ListUri, _list.StatusList(ListUri, bits: 1, 0));

        var result = await VerifyAsync(Verifier(trust: new RefusesAllButTheDocumentSigner(_builder.DsCertificate)));

        Assert.False(result.IsValid);
        var check = Assert.Single(result.Revocation!);
        Assert.Equal(RevocationOutcome.NotEstablished, check.Outcome);
        Assert.False(check.Signer!.Trusted);
        Assert.Null(check.Signer.SigningCertificateThumbprint);
    }

    [Fact]
    public async Task A_list_the_seam_trusts_on_another_anchor_reports_its_signer_untrusted()
    {
        _builder.X5ChainWithoutIssuer = true;
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);
        _http.Serve(ListUri, _list.StatusList(ListUri, bits: 1, 0));

        var result = await VerifyAsync(Verifier(trust: new AnchorPerLeaf(_builder.DsCertificate)));

        Assert.False(result.IsValid);
        var signer = Assert.Single(result.Revocation!).Signer!;
        Assert.False(signer.Trusted);
        Assert.Null(signer.SigningCertificateThumbprint);
    }

    [Fact]
    public async Task A_list_trusted_by_a_resolver_that_trusts_by_key_names_no_signing_certificate()
    {
        // The seam places the list's own chain on the Document Signer's anchor, but cannot say it matched a configured
        // certificate, so the certificate is not recorded as what signed: the rule the issuer is held to.
        _builder.X5ChainWithoutIssuer = true;
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);
        _http.Serve(ListUri, _list.StatusList(ListUri, bits: 1, 0));

        var result = await VerifyAsync(Verifier(trust: new SameAnchorForAll()));

        Assert.True(result.IsValid, Codes(result));
        var signer = Assert.Single(result.Revocation!).Signer!;
        Assert.True(signer.Trusted);
        Assert.Null(signer.SigningCertificateThumbprint);
    }

    [Fact]
    public async Task A_list_not_signed_under_the_document_signers_own_iaca_names_no_signer()
    {
        // The MSO carries its IACA, so the seam vouches for that IACA. The list's chain then fails to reach it.
        // The seam's verdict was about the IACA, not about this list, so the list's signer is not reported trusted.
        using var other = new MdocTestBuilder("CN=Test Other IACA");
        using var foreign = new RevocationListBuilder(other.IacaCertificate, other.IacaKey);
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);
        _http.Serve(ListUri, foreign.StatusList(ListUri, bits: 1, 0));

        var result = await VerifyAsync(Verifier(extraAnchors: other.IacaCertificate));

        Assert.False(result.IsValid);
        var check = Assert.Single(result.Revocation!);
        Assert.Equal(RevocationOutcome.NotEstablished, check.Outcome);
        Assert.Null(check.Signer);
    }

    [Fact]
    public async Task A_list_that_could_not_be_fetched_names_no_signer()
    {
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);

        var check = Assert.Single((await VerifyAsync()).Revocation!);

        Assert.Equal(RevocationOutcome.NotEstablished, check.Outcome);
        Assert.Null(check.Signer);
    }

    [Fact]
    public async Task An_unreadable_status_element_is_one_check_with_no_mechanism()
    {
        _builder.MsoStatus = [0xA1, 0x63, (byte)'f', (byte)'o', (byte)'o', 0x01];

        var check = Assert.Single((await VerifyAsync()).Revocation!);

        Assert.Null(check.Mechanism);
        Assert.Equal(RevocationOutcome.NotEstablished, check.Outcome);
    }

    [Fact]
    public async Task A_check_answered_from_the_cache_reports_the_same_signer()
    {
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);
        _http.Serve(ListUri, _list.StatusList(ListUri, bits: 1, 0));
        var verifier = Verifier();

        var first = await VerifyAsync(verifier);
        var second = await VerifyAsync(verifier);

        Assert.Single(_http.Requested);
        Assert.Equal(Assert.Single(first.Revocation!), Assert.Single(second.Revocation!));
        Assert.NotNull(second.Revocation![0].Signer);
    }

    [Fact]
    public async Task An_mso_with_no_status_reports_an_empty_list_and_status_checking_off_reports_nothing()
    {
        var none = await VerifyAsync();
        Assert.True(none.IsValid, Codes(none));
        Assert.Empty(none.Revocation!);

        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);
        var off = await VerifyAsync(Verifier(options: new MdocVerifierOptions { CheckStatus = false }));
        Assert.True(off.IsValid, Codes(off));
        Assert.Null(off.Revocation);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_resolver_that_checked_the_chains_crls_puts_that_check_first(bool msoStatus)
    {
        // The test Document Signer names no CRL, so its status is not established. Its anchor does not require it, so
        // the credential passes. The result is what says the chain's status was never established.
        if (msoStatus)
        {
            _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);
            _http.Serve(ListUri, _list.StatusList(ListUri, bits: 1, 0));
        }

        var trust = new StaticTrustListResolver([], "mdoc-test", [_builder.IacaCertificate], null,
            new CertificateRevocationPolicy { FetchTimeout = TimeSpan.FromSeconds(2), HttpClient = new HttpClient(_http) });

        var result = await VerifyAsync(Verifier(trust: trust));

        Assert.True(result.IsValid, Codes(result));
        var chain = result.Revocation![0];
        Assert.Equal(RevocationMechanism.Crl, chain.Mechanism);
        Assert.Equal(RevocationOutcome.NotEstablished, chain.Outcome);
        Assert.Null(chain.Uri);
        Assert.Null(chain.Signer);
        Assert.Equal(msoStatus ? [RevocationMechanism.Crl, RevocationMechanism.MsoStatusList] : [RevocationMechanism.Crl],
            result.Revocation.Select(c => c.Mechanism));
    }

    [Fact]
    public async Task A_credential_that_fails_before_its_status_reports_nothing()
    {
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);
        _http.Serve(ListUri, _list.StatusList(ListUri, bits: 1, 0));

        var result = await VerifyAsync(Verifier(trust: new StaticTrustListResolver([], source: "mdoc-test", trustAnchors: [])));

        Assert.False(result.IsValid);
        Assert.Null(result.Revocation);
        Assert.Empty(_http.Requested);
    }
}
