using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Core.Tests;

/// <summary>
/// What belongs here: the certificate an SD-JWT VC verdict names as the one that signed it, on which routes and
/// verdicts it is named and on which it is not.
/// </summary>
public sealed class SdJwtSigningCertificateTests
{
    private static VerificationContext Context() => new()
    {
        Nonce = TestCredentialBuilder.DefaultNonce,
        Audience = TestCredentialBuilder.DefaultAudience,
    };

    private static PresentedCredential Credential(string raw) => new() { Format = "dc+sd-jwt", RawValue = raw };

    private static void AssertNames(X509Certificate2 signer, IssuerInfo issuer)
    {
        Assert.Equal(signer.GetCertHashString(HashAlgorithmName.SHA256), issuer.SigningCertificateThumbprint);
        Assert.Equal(new DateTimeOffset(signer.NotBefore.ToUniversalTime()), issuer.SigningCertificateNotBefore);
        Assert.Equal(new DateTimeOffset(signer.NotAfter.ToUniversalTime()), issuer.SigningCertificateNotAfter);
    }

    private static void AssertNamesNone(IssuerInfo issuer)
    {
        Assert.Null(issuer.SigningCertificateThumbprint);
        Assert.Null(issuer.SigningCertificateNotBefore);
        Assert.Null(issuer.SigningCertificateNotAfter);
    }

    [Fact]
    public async Task ATrustedX5cCredential_NamesItsEndEntityCertificate()
    {
        using var builder = new TestCredentialBuilder();
        var signer = builder.UseCertificate();

        var result = await new SdJwtVcVerifier(new FakeTrustListResolver { AnchorIsConfiguredCertificate = true })
            .VerifyAsync(Credential(builder.Build()), Context());

        Assert.True(result.Issuer.Trusted);
        Assert.Equal("x5c", result.Issuer.KeyResolutionMethod);
        AssertNames(signer, result.Issuer);
    }

    [Fact]
    public async Task ATrustedVerdictFromAResolverThatTrustsByKey_NamesNoCertificate()
    {
        // Such a resolver could have trusted a presenter's own certificate around a trusted key, so the verdict does
        // not say which certificate was relied on.
        using var builder = new TestCredentialBuilder();
        builder.UseCertificate();

        var result = await new SdJwtVcVerifier(new FakeTrustListResolver { AnchorIsConfiguredCertificate = false })
            .VerifyAsync(Credential(builder.Build()), Context());

        Assert.True(result.Issuer.Trusted);
        AssertNamesNone(result.Issuer);
    }

    [Fact]
    public async Task AnUntrustedX5cCredential_NamesNoCertificate()
    {
        // The signature verified with its key, but nothing vouched for the certificate, so it is not recorded as what
        // signed: one rule for every format, including those whose chain travels outside the signature.
        // The resolver reports a configured anchor all the same, as the real one does on a refusal that knows its
        // anchor, so only the verdict itself keeps the certificate unnamed.
        using var builder = new TestCredentialBuilder();
        builder.UseCertificate();

        var result = await new SdJwtVcVerifier(new FakeTrustListResolver(trusted: false) { AnchorIsConfiguredCertificate = true })
            .VerifyAsync(Credential(builder.Build()), Context());

        Assert.False(result.Issuer.Trusted);
        AssertNamesNone(result.Issuer);
    }

    [Fact]
    public async Task AMetadataCredential_NamesNoCertificate()
    {
        using var builder = new TestCredentialBuilder();
        var http = new FakeHttpHandler().Map(
            "https://issuer.example/.well-known/jwt-vc-issuer",
            $$"""{"issuer":"{{builder.Issuer}}","jwks":{{builder.BuildJwksJson()}}}""");

        var result = await new SdJwtVcVerifier(new FakeTrustListResolver(), httpClient: new HttpClient(http))
            .VerifyAsync(Credential(builder.Build()), Context());

        Assert.True(result.IsValid, string.Join("; ", result.Errors.Select(e => e.Code)));
        AssertNamesNone(result.Issuer);
    }

    [Fact]
    public async Task AnX5cCredentialWhoseSignatureDoesNotVerify_NamesNoCertificate()
    {
        using var builder = new TestCredentialBuilder();
        builder.UseCertificate();
        var parts = builder.Build().Split('~');
        // One character of the issuer JWT's signature changed, so the certificate stays and its key no longer verifies.
        var issuerJwt = parts[0].ToCharArray();
        issuerJwt[^2] = issuerJwt[^2] == 'A' ? 'B' : 'A';
        parts[0] = new string(issuerJwt);

        var result = await new SdJwtVcVerifier(new FakeTrustListResolver())
            .VerifyAsync(Credential(string.Join('~', parts)), Context());

        Assert.Contains(result.Errors, e => e.Code == ErrorCodes.SignatureInvalid);
        AssertNamesNone(result.Issuer);
    }
}
