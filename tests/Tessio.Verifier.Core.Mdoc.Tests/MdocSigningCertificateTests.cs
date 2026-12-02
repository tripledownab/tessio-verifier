using System.Security.Cryptography;
using Tessio.Verifier.Core;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core.Mdoc.Tests;

/// <summary>
/// What belongs here: the Document Signer an mdoc verdict names as the certificate that signed it, on which verdicts
/// it is named and on which it is not.
/// </summary>
public sealed class MdocSigningCertificateTests : IDisposable
{
    private readonly MdocTestBuilder _builder = new();

    public void Dispose() => _builder.Dispose();

    private static MdocVerifier VerifierTrusting(MdocTestBuilder builder) => new(
        new StaticTrustListResolver(
            [builder.DsCertificate.Subject], source: "mdoc-test", trustAnchors: [builder.IacaCertificate]));

    private Task<VerificationResult> VerifyAsync(MdocVerifier verifier) => verifier.VerifyAsync(
        new PresentedCredential { Format = MdocVerifier.Format, RawValue = _builder.BuildBase64Url() },
        new MdocVerificationContext
        {
            ExpectedDocType = MdocTestBuilder.DefaultDocType,
            ClientId = _builder.ClientId,
            Nonce = _builder.Nonce,
            EncryptionKeyThumbprint = _builder.EncryptionKeyThumbprint,
            ResponseUri = _builder.ResponseUri,
        });

    private void AssertNamesTheDocumentSigner(IssuerInfo issuer)
    {
        var signer = _builder.DsCertificate;
        Assert.Equal(signer.GetCertHashString(HashAlgorithmName.SHA256), issuer.SigningCertificateThumbprint);
        Assert.Equal(new DateTimeOffset(signer.NotBefore.ToUniversalTime()), issuer.SigningCertificateNotBefore);
        Assert.Equal(new DateTimeOffset(signer.NotAfter.ToUniversalTime()), issuer.SigningCertificateNotAfter);
        Assert.Equal(TimeSpan.Zero, issuer.SigningCertificateNotAfter!.Value.Offset);
    }

    [Fact]
    public async Task ATrustedVerdict_NamesTheDocumentSigner_NotTheAnchor()
    {
        // The default x5chain carries the Document Signer then the IACA, so naming any certificate but the first fails.
        var result = await VerifyAsync(VerifierTrusting(_builder));

        Assert.True(result.IsValid, string.Join("; ", result.Errors.Select(e => e.Code)));
        AssertNamesTheDocumentSigner(result.Issuer);
        Assert.NotEqual(result.Issuer.TrustAnchorThumbprint, result.Issuer.SigningCertificateThumbprint);
    }

    [Fact]
    public async Task ATrustedCredentialThatFailsLater_StillNamesTheDocumentSigner()
    {
        // An expired MSO from a trusted signer: the record of a refused credential is the one most often questioned,
        // and here trust rested on the certificate even though the credential failed.
        _builder.ValidFrom = DateTimeOffset.UtcNow.AddDays(-2);
        _builder.ValidUntil = DateTimeOffset.UtcNow.AddDays(-1);

        var result = await VerifyAsync(VerifierTrusting(_builder));

        Assert.True(result.Issuer.Trusted);
        Assert.Contains(result.Errors, e => e.Code == MdocErrorCodes.CredentialExpired);
        AssertNamesTheDocumentSigner(result.Issuer);
    }

    [Fact]
    public async Task AnUntrustedVerdict_NamesNoCertificate_ThoughTheSignatureVerified()
    {
        // Another builder's IACA: the signature verifies, nothing vouches for the signer. The x5chain sits in the
        // unprotected header, so with nothing vouching, the certificate is only what the presenter sent.
        using var other = new MdocTestBuilder();

        var result = await VerifyAsync(VerifierTrusting(other));

        Assert.Contains(result.Errors, e => e.Code == ErrorCodes.IssuerUntrusted);
        AssertNamesNone(result.Issuer);
    }

    [Fact]
    public async Task ASignatureThatDoesNotVerify_NamesNoCertificate()
    {
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _builder.SignerKeyOverride = other;

        var result = await VerifyAsync(VerifierTrusting(_builder));

        Assert.Contains(result.Errors, e => e.Code == MdocErrorCodes.SignatureInvalid);
        AssertNamesNone(result.Issuer);
    }

    private static void AssertNamesNone(IssuerInfo issuer)
    {
        Assert.Null(issuer.SigningCertificateThumbprint);
        Assert.Null(issuer.SigningCertificateNotBefore);
        Assert.Null(issuer.SigningCertificateNotAfter);
    }
}
