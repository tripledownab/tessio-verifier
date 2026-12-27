using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tessio.Verifier.Core;

namespace Tessio.Verifier.Core.Mdoc.Tests;

// What belongs here: an MSO revocation list's signing certificate held to the same key usage as any signer
// (KeyPurpose): its key must be one that may verify a signature over data.
public sealed partial class MsoRevocationTests
{
    [Theory]
    [InlineData(X509KeyUsageFlags.DigitalSignature, true)]
    [InlineData(X509KeyUsageFlags.NonRepudiation, true)]
    [InlineData(X509KeyUsageFlags.KeyEncipherment, false)]
    public async Task AListSignersKeyUsage_DecidesWhetherItsSignatureCounts(X509KeyUsageFlags flags, bool valid)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Test Key Usage List Signer", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_builder.IacaCertificate, true, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(flags, critical: true));
        using var signer = request.Create(
            _builder.IacaCertificate.SubjectName, X509SignatureGenerator.CreateForECDsa(_builder.IacaKey),
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1), Guid.NewGuid().ToByteArray());
        using var list = new RevocationListBuilder(_builder.IacaCertificate, _builder.IacaKey);
        list.UseSigner(signer, key, _builder.IacaCertificate);
        _builder.MsoStatus = RevocationListBuilder.StatusListReference(0, ListUri);
        _http.Serve(ListUri, list.StatusList(ListUri, bits: 1, 0));

        var result = await VerifyAsync();

        if (valid)
        {
            Assert.True(result.IsValid, Codes(result));
            return;
        }

        AssertRefused(result, ErrorCodes.StatusInvalid, ErrorReasons.ListSignatureInvalid);
        Assert.Contains(result.Errors, e => e.Message.Contains("neither digitalSignature nor nonRepudiation", StringComparison.Ordinal));
    }
}
