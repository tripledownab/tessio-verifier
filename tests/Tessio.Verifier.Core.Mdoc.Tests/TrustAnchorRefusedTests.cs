using Tessio.Verifier.Core;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core.Mdoc.Tests;

/// <summary>
/// An mdoc whose anchor the deployment refused is reported as <c>trust_anchor_refused</c>, not as an untrusted Document
/// Signer, with the resolver's reason as the message. The SD-JWT VC routes are covered in the Core tests.
/// </summary>
public sealed class TrustAnchorRefusedTests : IDisposable
{
    private const string Refused = "The anchor was refused by the deployment.";

    private readonly MdocTestBuilder _builder = new();

    public void Dispose() => _builder.Dispose();

    private PresentedCredential Credential() => new() { Format = MdocVerifier.Format, RawValue = _builder.BuildBase64Url() };

    private MdocVerificationContext Context() => new()
    {
        ExpectedDocType = MdocTestBuilder.DefaultDocType,
        ClientId = _builder.ClientId,
        Nonce = _builder.Nonce,
        EncryptionKeyThumbprint = _builder.EncryptionKeyThumbprint,
        ResponseUri = _builder.ResponseUri,
    };

    [Fact]
    public async Task ARefusedAnchor_IsReportedAsRefused_NotAsAnUntrustedIssuer()
    {
        var result = await new MdocVerifier(new Refusing(listExpired: false)).VerifyAsync(Credential(), Context());

        Assert.False(result.IsValid);
        var error = Assert.Single(result.Errors, e => e.Code == MdocErrorCodes.TrustAnchorRefused);
        Assert.Equal(Refused, error.Message);
        Assert.DoesNotContain(result.Errors, e => e.Code == MdocErrorCodes.IssuerUntrusted);
    }

    /// <summary>The deployment refused the anchor whatever state the list is in, so its refusal names the cause.</summary>
    [Fact]
    public async Task ARefusedAnchor_OnALapsedList_IsReportedAsRefused()
    {
        var result = await new MdocVerifier(new Refusing(listExpired: true)).VerifyAsync(Credential(), Context());

        Assert.Contains(result.Errors, e => e.Code == MdocErrorCodes.TrustAnchorRefused);
        Assert.DoesNotContain(result.Errors, e => e.Code == MdocErrorCodes.TrustListExpired);
    }

    [Fact]
    public async Task OnATrustedVerdict_TheFlagChangesNothing()
    {
        var result = await new MdocVerifier(new TrustedButFlagged()).VerifyAsync(Credential(), Context());

        Assert.True(result.IsValid, string.Join(", ", result.Errors.Select(e => e.Code)));
    }

    [Fact]
    public void TheMdocAliasIsTheSameString()
    {
        Assert.Equal("trust_anchor_refused", MdocErrorCodes.TrustAnchorRefused);
    }

    private sealed class TrustedButFlagged : ITrustListResolver
    {
        public Task<IssuerTrustStatus> ResolveAsync(string issuer, ReadOnlyMemory<byte>[] x5c, CancellationToken ct = default) =>
            Task.FromResult(new IssuerTrustStatus { Trusted = true, TrustListSource = "flagged", TrustAnchorRefused = true });
    }

    private sealed class Refusing(bool listExpired) : ITrustListResolver
    {
        public Task<IssuerTrustStatus> ResolveAsync(string issuer, ReadOnlyMemory<byte>[] x5c, CancellationToken ct = default) =>
            Task.FromResult(new IssuerTrustStatus
            {
                Trusted = false,
                Reason = Refused,
                TrustAnchorRefused = true,
                TrustListExpired = listExpired,
            });
    }
}
