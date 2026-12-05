using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Core.Tests;

/// <summary>
/// What belongs here: an SD-JWT VC's x5c signing certificate must have a key that may verify a signature over data,
/// read from its key usage. No extended key usage is checked on this route.
/// </summary>
public sealed class X5cKeyUsageTests
{
    private static VerificationContext Context() => new()
    {
        Nonce = TestCredentialBuilder.DefaultNonce,
        Audience = TestCredentialBuilder.DefaultAudience,
    };

    private static PresentedCredential Credential(string raw) => new() { Format = "dc+sd-jwt", RawValue = raw };

    [Theory]
    [InlineData(X509KeyUsageFlags.DigitalSignature, true)]
    [InlineData(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, false)]
    [InlineData(X509KeyUsageFlags.NonRepudiation, true)]
    public async Task A_signing_certificate_whose_key_may_sign_verifies(X509KeyUsageFlags flags, bool critical)
    {
        using var builder = new TestCredentialBuilder();
        builder.UseCertificate(keyUsage: new X509KeyUsageExtension(flags, critical));

        var result = await new SdJwtVcVerifier(new FakeTrustListResolver()).VerifyAsync(Credential(builder.Build()), Context());

        Assert.True(result.IsValid, string.Join("; ", result.Errors.Select(e => $"{e.Code}: {e.Message}")));
    }

    [Theory]
    [InlineData(X509KeyUsageFlags.KeyEncipherment)]
    [InlineData(X509KeyUsageFlags.DataEncipherment)]
    [InlineData(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign)]
    public async Task A_signing_certificate_whose_key_may_not_sign_data_is_refused(X509KeyUsageFlags flags)
    {
        using var builder = new TestCredentialBuilder();
        builder.UseCertificate(keyUsage: new X509KeyUsageExtension(flags, critical: true));

        var result = await new SdJwtVcVerifier(new FakeTrustListResolver()).VerifyAsync(Credential(builder.Build()), Context());

        Assert.False(result.IsValid);
        var error = Assert.Single(result.Errors);
        Assert.Equal(ErrorCodes.IssuerKeyUnresolvable, error.Code);
        Assert.Contains("digitalSignature", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(X509KeyUsageFlags.DigitalSignature, true)]
    [InlineData(X509KeyUsageFlags.KeyEncipherment, false)]
    public async Task A_status_list_signer_is_held_to_the_same_key_usage(X509KeyUsageFlags flags, bool valid)
    {
        // The status list token's x5c goes through the same resolution as the credential's.
        const string statusUri = "https://issuer.example/statuslists/1";
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Status Signer", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(flags, critical: true));
        using var signer = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMonths(1));
        using var builder = new TestCredentialBuilder { Status = (0, statusUri) };
        var http = new FakeHttpHandler()
            .Map("https://issuer.example/.well-known/jwt-vc-issuer", $$"""{"issuer":"{{builder.Issuer}}","jwks":{{builder.BuildJwksJson()}}}""")
            .Map(statusUri, builder.BuildStatusListToken(statusUri, bits: 1, statuses: [0], signWith: signer));
        using var anchor = X509CertificateLoader.LoadCertificate(signer.RawData);
        var verifier = new SdJwtVcVerifier(
            new Trust.StaticTrustListResolver([TestCredentialBuilder.DefaultIssuer], "test", [anchor]), options: null, new HttpClient(http));

        var result = await verifier.VerifyAsync(Credential(builder.Build()), Context());

        if (valid)
        {
            Assert.True(result.IsValid, string.Join("; ", result.Errors.Select(e => $"{e.Code}: {e.Message}")));
            return;
        }

        var error = Assert.Single(result.Errors);
        // An unusable signer key is answered as the status list's key not resolving, as any other one is.
        Assert.Equal("status_unresolvable", error.Code);
        Assert.Contains("digitalSignature", error.Message, StringComparison.Ordinal);
    }
}
