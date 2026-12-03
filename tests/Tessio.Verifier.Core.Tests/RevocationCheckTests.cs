using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core.Tests;

/// <summary>
/// What belongs here: what an SD-JWT VC result says about its Token Status List check
/// (<see cref="VerificationResult.Revocation"/>), on every way the check can end and on the ways it is not run.
/// Whether the check passes or fails a credential is <c>StatusListTests</c>' subject; this file asks only what the
/// result reports about it.
/// </summary>
public sealed class RevocationCheckTests
{
    private const string StatusUri = "https://issuer.example/statuslists/1";

    private static VerificationContext Context() => new()
    {
        Nonce = TestCredentialBuilder.DefaultNonce,
        Audience = TestCredentialBuilder.DefaultAudience,
    };

    private static async Task<(VerificationResult Result, FakeHttpHandler Http)> VerifyAsync(
        TestCredentialBuilder builder, string? statusListJwt, ITrustListResolver? trust = null,
        SdJwtVcVerifierOptions? options = null, SdJwtVcVerifier? verifier = null)
    {
        var http = new FakeHttpHandler().Map(
            "https://issuer.example/.well-known/jwt-vc-issuer",
            $$"""{"issuer":"{{builder.Issuer}}","jwks":{{builder.BuildJwksJson()}}}""");
        if (statusListJwt is not null)
        {
            http.Map(StatusUri, statusListJwt);
        }

        verifier ??= new SdJwtVcVerifier(trust ?? new FakeTrustListResolver(), options, new HttpClient(http));
        var result = await verifier.VerifyAsync(
            new PresentedCredential { Format = "dc+sd-jwt", RawValue = builder.Build() }, Context());
        return (result, http);
    }

    private static TestCredentialBuilder WithStatus(long idx) => new() { Status = (idx, StatusUri) };

    private static X509Certificate2 SelfSigned(string commonName)
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={commonName}", ec, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));
    }

    [Fact]
    public async Task A_good_status_is_reported_with_its_list_and_signer()
    {
        using var builder = WithStatus(idx: 1);
        var trust = new FakeTrustListResolver { Anchor = ("CN=Status Anchor", "AB12") };
        var (result, _) = await VerifyAsync(builder, builder.BuildStatusListToken(StatusUri, bits: 1, statuses: [0, 0]), trust);

        Assert.True(result.IsValid, string.Join("; ", result.Errors.Select(e => e.Code)));
        var check = Assert.Single(result.Revocation!);
        Assert.Equal(RevocationMechanism.TokenStatusList, check.Mechanism);
        Assert.Equal(RevocationOutcome.Good, check.Outcome);
        Assert.Equal(StatusUri, check.Uri);
        Assert.Equal(builder.Issuer, check.Signer!.Identifier);
        Assert.True(check.Signer.Trusted);
        Assert.Equal("jwt-vc-issuer-metadata", check.Signer.KeyResolutionMethod);
        Assert.Equal("fake://trust-list", check.Signer.TrustListSource);
        Assert.Equal("CN=Status Anchor", check.Signer.TrustAnchorSubject);
        Assert.Equal("AB12", check.Signer.TrustAnchorThumbprint);
    }

    [Theory]
    [InlineData(1, RevocationOutcome.Revoked)]
    [InlineData(2, RevocationOutcome.Suspended)]
    [InlineData(3, RevocationOutcome.UnrecognisedValue)]
    public async Task A_marked_credential_fails_and_says_what_the_list_found(byte value, string outcome)
    {
        using var builder = WithStatus(idx: 1);
        var (result, _) = await VerifyAsync(builder, builder.BuildStatusListToken(StatusUri, bits: 2, statuses: [0, value]));

        Assert.False(result.IsValid);
        var check = Assert.Single(result.Revocation!);
        Assert.Equal(outcome, check.Outcome);
        Assert.True(check.Signer!.Trusted);
    }

    [Fact]
    public async Task An_unreachable_list_is_not_established_and_names_no_signer()
    {
        using var builder = WithStatus(idx: 0);
        var (result, _) = await VerifyAsync(builder, statusListJwt: null);

        Assert.False(result.IsValid);
        var check = Assert.Single(result.Revocation!);
        Assert.Equal(RevocationOutcome.NotEstablished, check.Outcome);
        Assert.Equal(StatusUri, check.Uri);
        Assert.Null(check.Signer);
    }

    [Fact]
    public async Task A_refused_signer_is_reported_untrusted_under_its_own_name()
    {
        using var builder = WithStatus(idx: 0);
        using var stranger = SelfSigned("status-signer-nobody-trusts");
        var trust = new FakeTrustListResolver();
        trust.Untrusted.Add(stranger.Subject);
        var token = builder.BuildStatusListToken(StatusUri, bits: 1, statuses: [0], signWith: stranger);

        var (result, _) = await VerifyAsync(builder, token, trust);

        Assert.False(result.IsValid);
        var check = Assert.Single(result.Revocation!);
        Assert.Equal(RevocationOutcome.NotEstablished, check.Outcome);
        Assert.Equal(stranger.Subject, check.Signer!.Identifier);
        Assert.False(check.Signer.Trusted);
        Assert.Null(check.Signer.SigningCertificateThumbprint);
    }

    [Fact]
    public async Task A_signer_anchored_on_a_configured_certificate_is_named_by_its_certificate()
    {
        using var builder = WithStatus(idx: 0);
        using var signer = SelfSigned("delegated-status-issuer");
        var trust = new StaticTrustListResolver([TestCredentialBuilder.DefaultIssuer], "test", [signer]);

        var (result, _) = await VerifyAsync(
            builder, builder.BuildStatusListToken(StatusUri, bits: 1, statuses: [0], signWith: signer), trust);

        Assert.True(result.IsValid, string.Join("; ", result.Errors.Select(e => e.Code)));
        var named = Assert.Single(result.Revocation!).Signer!;
        Assert.Equal(signer.Subject, named.Identifier);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(signer.RawData)), named.SigningCertificateThumbprint);
        // The credential's own issuer came by metadata, so it names no certificate: the two are kept apart.
        Assert.Null(result.Issuer.SigningCertificateThumbprint);
    }

    [Fact]
    public async Task A_token_whose_signature_does_not_verify_reports_its_signer_untrusted_and_unanchored()
    {
        // A trusted signer's certificate in the header, the token signed by another key: the trust seam vouches for
        // the certificate, but nothing shows the token came from its holder.
        using var builder = WithStatus(idx: 0);
        using var genuine = SelfSigned("genuine-status-signer");
        using var forger = SelfSigned("forger");
        var token = builder.BuildStatusListToken(StatusUri, bits: 1, statuses: [0], signWith: forger, rewriteHeaderJson: json =>
            json.Replace(JsonSerializer.Serialize(Convert.ToBase64String(forger.RawData)),
                JsonSerializer.Serialize(Convert.ToBase64String(genuine.RawData)), StringComparison.Ordinal));
        var trust = new StaticTrustListResolver([TestCredentialBuilder.DefaultIssuer], "test", [genuine]);

        var (result, _) = await VerifyAsync(builder, token, trust);

        Assert.False(result.IsValid);
        var signer = Assert.Single(result.Revocation!).Signer!;
        Assert.Equal(genuine.Subject, signer.Identifier);
        Assert.False(signer.Trusted);
        Assert.Null(signer.TrustListSource);
        Assert.Null(signer.TrustAnchorThumbprint);
        Assert.Null(signer.SigningCertificateThumbprint);
    }

    [Fact]
    public async Task A_token_refused_for_its_claims_after_its_signature_verified_still_names_its_signer()
    {
        using var builder = WithStatus(idx: 0);
        using var signer = SelfSigned("delegated-status-issuer");
        var trust = new StaticTrustListResolver([TestCredentialBuilder.DefaultIssuer], "test", [signer]);
        var expired = builder.BuildStatusListToken(
            StatusUri, bits: 1, statuses: [0], signWith: signer, exp: DateTimeOffset.UtcNow.AddHours(-1).ToUnixTimeSeconds());

        var (result, _) = await VerifyAsync(builder, expired, trust);

        Assert.False(result.IsValid);
        var check = Assert.Single(result.Revocation!);
        Assert.Equal(RevocationOutcome.NotEstablished, check.Outcome);
        Assert.True(check.Signer!.Trusted);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(signer.RawData)), check.Signer.SigningCertificateThumbprint);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_resolver_that_checked_the_issuers_chain_puts_that_check_first(bool withStatus)
    {
        using var builder = withStatus ? WithStatus(idx: 0) : new TestCredentialBuilder();
        var trust = new FakeTrustListResolver { CertificateRevocation = RevocationOutcome.Good };

        var (result, _) = await VerifyAsync(builder, builder.BuildStatusListToken(StatusUri, bits: 1, statuses: [0]), trust);

        Assert.True(result.IsValid, string.Join("; ", result.Errors.Select(e => e.Code)));
        Assert.Equal(withStatus ? [RevocationMechanism.Crl, RevocationMechanism.TokenStatusList] : [RevocationMechanism.Crl],
            result.Revocation!.Select(c => c.Mechanism));
        Assert.Equal(RevocationOutcome.Good, result.Revocation![0].Outcome);
    }

    [Fact]
    public async Task A_signer_trusted_by_key_names_no_certificate()
    {
        using var builder = WithStatus(idx: 0);
        using var signer = SelfSigned("delegated-status-issuer");

        // The fake trusts every signer without saying it matched a configured certificate, as a key-trusting resolver would.
        var (result, _) = await VerifyAsync(
            builder, builder.BuildStatusListToken(StatusUri, bits: 1, statuses: [0], signWith: signer));

        Assert.True(result.IsValid, string.Join("; ", result.Errors.Select(e => e.Code)));
        Assert.Null(Assert.Single(result.Revocation!).Signer!.SigningCertificateThumbprint);
    }

    [Fact]
    public async Task A_check_answered_from_the_cache_reports_the_same_signer()
    {
        using var builder = WithStatus(idx: 0);
        var token = builder.BuildStatusListToken(StatusUri, bits: 1, statuses: [0]);
        var http = new FakeHttpHandler()
            .Map("https://issuer.example/.well-known/jwt-vc-issuer",
                $$"""{"issuer":"{{builder.Issuer}}","jwks":{{builder.BuildJwksJson()}}}""")
            .Map(StatusUri, token);
        var verifier = new SdJwtVcVerifier(new FakeTrustListResolver(), options: null, new HttpClient(http));

        var (first, _) = await VerifyAsync(builder, token, verifier: verifier);
        var (second, _) = await VerifyAsync(builder, token, verifier: verifier);

        Assert.Single(http.Requested, StatusUri);
        Assert.Equal(Assert.Single(first.Revocation!), Assert.Single(second.Revocation!));
        Assert.NotNull(second.Revocation![0].Signer);
    }

    [Fact]
    public async Task A_credential_naming_no_status_reports_an_empty_list()
    {
        using var builder = new TestCredentialBuilder();
        var (result, _) = await VerifyAsync(builder, statusListJwt: null);

        Assert.True(result.IsValid);
        Assert.NotNull(result.Revocation);
        Assert.Empty(result.Revocation);
    }

    [Fact]
    public async Task A_status_claim_without_a_status_list_names_no_mechanism()
    {
        using var builder = WithStatus(idx: 0);
        builder.RewritePayloadJson = json => json.Replace("\"status_list\"", "\"other_mechanism\"", StringComparison.Ordinal);

        var (result, _) = await VerifyAsync(builder, statusListJwt: null);

        Assert.False(result.IsValid);
        var check = Assert.Single(result.Revocation!);
        Assert.Null(check.Mechanism);
        Assert.Equal(RevocationOutcome.NotEstablished, check.Outcome);
        Assert.Null(check.Uri);
    }

    [Fact]
    public async Task With_status_checking_off_nothing_is_reported()
    {
        using var builder = WithStatus(idx: 0);
        var (result, _) = await VerifyAsync(
            builder, statusListJwt: null, options: new SdJwtVcVerifierOptions { CheckStatus = false });

        Assert.True(result.IsValid);
        Assert.Null(result.Revocation);
    }

    [Fact]
    public async Task A_credential_that_fails_before_its_status_reports_nothing()
    {
        using var builder = WithStatus(idx: 0);
        var (result, http) = await VerifyAsync(
            builder, builder.BuildStatusListToken(StatusUri, bits: 1, statuses: [0]), new FakeTrustListResolver(trusted: false));

        Assert.False(result.IsValid);
        Assert.Null(result.Revocation);
        Assert.DoesNotContain(StatusUri, http.Requested);
    }
}
