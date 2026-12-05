using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tessio.Verifier.Core;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core.Mdoc.Tests;

/// <summary>
/// A Document Signer's key usage must allow it to sign the MSO: digitalSignature or nonRepudiation. A signer with no
/// key usage is not restricted. Extended key usage is not checked.
/// </summary>
public sealed class DocumentSignerPurposeTests
{
    private const string MdlDs = "1.0.18013.5.1.2";
    private const string CodeSigning = "1.3.6.1.5.5.7.3.3";
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    private static readonly Dictionary<string, Func<X509Extension[]>> Accepted = new(StringComparer.Ordinal)
    {
        ["no key usage"] = () => [],
        ["digitalSignature, critical"] = () => [KeyUsage(X509KeyUsageFlags.DigitalSignature, critical: true)],
        ["digitalSignature with another bit"] = () => [KeyUsage(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true)],
        ["nonRepudiation alone"] = () => [KeyUsage(X509KeyUsageFlags.NonRepudiation, critical: true)],
        ["the ISO profile: digitalSignature and critical mdlDS"] = () =>
            [KeyUsage(X509KeyUsageFlags.DigitalSignature, critical: true), Eku(critical: true, MdlDs)],
        // Extended key usage is not checked: signers trusted for age verification carry these (KeyPurpose).
        ["code signing as its only extended key usage"] = () =>
            [KeyUsage(X509KeyUsageFlags.DigitalSignature, critical: true), Eku(critical: false, CodeSigning)],
        ["a TLS purpose as its only extended key usage"] = () => [Eku(critical: false, ServerAuth)],
    };

    private static readonly Dictionary<string, Func<X509Extension[]>> Refused = new(StringComparer.Ordinal)
    {
        ["key encipherment only"] = () => [KeyUsage(X509KeyUsageFlags.KeyEncipherment, critical: true)],
        ["certificate and CRL signing only"] = () => [KeyUsage(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: false)],
        ["a key usage that does not decode"] = () => [new X509Extension("2.5.29.15", [0x04, 0x01, 0x80], critical: false)],
        // BIT STRING with 7 unused bits: the nonRepudiation bit is set only in an unused position, so it is not set.
        ["nonRepudiation only in an unused bit"] = () => [new X509Extension("2.5.29.15", [0x03, 0x02, 0x07, 0x40], critical: false)],
    };

    public static TheoryData<string> AcceptedCases() => [.. Accepted.Keys];

    public static TheoryData<string> RefusedCases() => [.. Refused.Keys];

    [Theory]
    [MemberData(nameof(AcceptedCases))]
    public async Task A_signer_whose_key_may_sign_data_verifies(string name)
    {
        using var builder = new MdocTestBuilder(dsExtensions: Accepted[name]());

        var result = await Verify(builder);

        Assert.True(result.IsValid, string.Join("; ", result.Errors.Select(e => $"{e.Code}: {e.Message}")));
    }

    [Theory]
    [MemberData(nameof(RefusedCases))]
    public async Task A_signer_whose_key_may_not_sign_data_is_refused(string name)
    {
        using var builder = new MdocTestBuilder(dsExtensions: Refused[name]());

        var result = await Verify(builder);

        Assert.False(result.IsValid);
        var error = Assert.Single(result.Errors);
        Assert.Equal(MdocErrorCodes.IssuerKeyUnresolvable, error.Code);
        Assert.Contains("neither digitalSignature nor nonRepudiation", error.Message, StringComparison.Ordinal);
        Assert.Contains("Test Document Signer", error.Message, StringComparison.Ordinal);
    }

    private static Task<VerificationResult> Verify(MdocTestBuilder builder) =>
        new MdocVerifier(new StaticTrustListResolver(
                [builder.DsCertificate.Subject], source: "mdoc-test", trustAnchors: [builder.IacaCertificate]))
            .VerifyAsync(
                new PresentedCredential { Format = MdocVerifier.Format, RawValue = builder.BuildBase64Url() },
                new MdocVerificationContext
                {
                    ExpectedDocType = MdocTestBuilder.DefaultDocType,
                    ClientId = builder.ClientId,
                    Nonce = builder.Nonce,
                    EncryptionKeyThumbprint = builder.EncryptionKeyThumbprint,
                    ResponseUri = builder.ResponseUri,
                });

    private static X509KeyUsageExtension KeyUsage(X509KeyUsageFlags flags, bool critical) => new(flags, critical);

    private static X509EnhancedKeyUsageExtension Eku(bool critical, params string[] purposes)
    {
        var oids = new OidCollection();
        foreach (var purpose in purposes)
        {
            oids.Add(new Oid(purpose));
        }

        return new X509EnhancedKeyUsageExtension(oids, critical);
    }
}
