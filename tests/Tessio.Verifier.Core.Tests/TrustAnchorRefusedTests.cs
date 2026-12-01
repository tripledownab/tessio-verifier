using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core.Tests;

/// <summary>
/// A refusal the deployment made of an anchor a source would have trusted is reported as <c>trust_anchor_refused</c>,
/// not as an untrusted issuer, on both SD-JWT VC routes. The mdoc route is covered in the mdoc tests.
/// </summary>
public class TrustAnchorRefusedTests
{
    private const string Refused = "The anchor was refused by the deployment.";

    private static VerificationContext Context() => new()
    {
        Nonce = TestCredentialBuilder.DefaultNonce,
        Audience = TestCredentialBuilder.DefaultAudience,
    };

    private static PresentedCredential Credential(string raw) => new() { Format = "dc+sd-jwt", RawValue = raw };

    [Fact]
    public async Task X5cRoute_ARefusedAnchor_IsReportedAsRefused_NotAsTheIssuer()
    {
        using var builder = new TestCredentialBuilder();
        builder.UseCertificate();

        var result = await new SdJwtVcVerifier(new Refusing()).VerifyAsync(Credential(builder.Build()), Context());

        Assert.False(result.IsValid);
        var codes = result.Errors.Select(e => e.Code).ToList();
        Assert.Contains(ErrorCodes.TrustAnchorRefused, codes);
        Assert.DoesNotContain(ErrorCodes.IssuerUntrusted, codes);
        Assert.Equal(Refused, Assert.Single(result.Errors, e => e.Code == ErrorCodes.TrustAnchorRefused).Message);
    }

    [Fact]
    public async Task MetadataRoute_ARefusal_IsReportedAsRefused_WithoutFetchingTheKey()
    {
        using var builder = new TestCredentialBuilder();
        var http = new FakeHttpHandler().Map(
            "https://issuer.example/.well-known/jwt-vc-issuer",
            $$"""{"issuer":"{{builder.Issuer}}","jwks":{{builder.BuildJwksJson()}}}""");

        var result = await new SdJwtVcVerifier(new Refusing(), httpClient: new HttpClient(http))
            .VerifyAsync(Credential(builder.Build()), Context());

        Assert.Equal(ErrorCodes.TrustAnchorRefused, Assert.Single(result.Errors).Code);
        Assert.Empty(http.Requested);
    }

    [Fact]
    public void TheCodeIsTheDocumentedString()
    {
        // The string is the contract: callers group and match on it. The conformance harness lists it as a literal.
        Assert.Equal("trust_anchor_refused", ErrorCodes.TrustAnchorRefused);
    }

    [Fact]
    public async Task OnATrustedVerdict_TheFlagChangesNothing()
    {
        // Trusted keeps the meaning its frozen contract gave it: the flag explains a refusal and never makes one.
        using var builder = new TestCredentialBuilder();
        builder.UseCertificate();

        var result = await new SdJwtVcVerifier(new TrustedButFlagged()).VerifyAsync(Credential(builder.Build()), Context());

        Assert.True(result.IsValid);
    }

    private sealed class Refusing : ITrustListResolver
    {
        public Task<IssuerTrustStatus> ResolveAsync(string issuer, ReadOnlyMemory<byte>[] x5c, CancellationToken ct = default) =>
            Task.FromResult(new IssuerTrustStatus { Trusted = false, Reason = Refused, TrustAnchorRefused = true });
    }

    private sealed class TrustedButFlagged : ITrustListResolver
    {
        public Task<IssuerTrustStatus> ResolveAsync(string issuer, ReadOnlyMemory<byte>[] x5c, CancellationToken ct = default) =>
            Task.FromResult(new IssuerTrustStatus { Trusted = true, TrustListSource = "flagged", TrustAnchorRefused = true });
    }
}
