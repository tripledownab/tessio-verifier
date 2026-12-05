using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Core.Mdoc.Tests;

// What belongs here: the zero knowledge path's check that the document signer's key may sign an MSO, whose signature
// the proof stands in for. The rule itself is DocumentSignerPurposeTests'.
public sealed partial class ZkVerificationTests
{
    [Fact]
    public async Task A_signer_whose_key_may_not_sign_data_is_refused_before_the_proof()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Encryption Only", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment, critical: true));
        using var encryptionOnly = request.CreateSelfSigned(Now.AddDays(-1), Now.AddDays(1));
        var zk = new StandInProofVerifier();

        var result = await Verify(
            AvZkResponses.Build(new() { Chain = encryptionOnly.RawData }), zk,
            trust: new Tessio.Verifier.Trust.StaticTrustListResolver(
                [encryptionOnly.Subject], source: "test", trustAnchors: [encryptionOnly], clock: new Fixed(Now)));

        var error = Assert.Single(result.Errors);
        Assert.Equal(MdocErrorCodes.IssuerKeyUnresolvable, error.Code);
        Assert.Contains("neither digitalSignature nor nonRepudiation", error.Message, StringComparison.Ordinal);
        Assert.Empty(zk.Requests);
    }
}
