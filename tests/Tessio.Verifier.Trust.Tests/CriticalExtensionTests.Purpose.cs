using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust.Tests;

// What belongs here: KeyPurpose.PurposeRefusal, the one reader of a certificate's extended key usage for a role that
// requires a purpose. Its callers' own tests cover a certificate with the purpose, without it and with none; the
// paths here are the ones a caller cannot reach with an ordinary certificate.
public sealed partial class CriticalExtensionTests
{
    private const string ExtendedKeyUsageOid = "2.5.29.37";
    private const string RequiredPurpose = "1.0.18013.5.1.8";
    private const string OtherPurpose = "1.3.6.1.5.5.7.3.1";

    private static readonly string[] Required = [RequiredPurpose];

    [Theory]
    [InlineData(new byte[] { 0x30, 0x00 })]
    [InlineData(new byte[] { 0x04, 0x01, 0x00 })]
    public void An_extended_key_usage_that_does_not_decode_is_refused(byte[] value)
    {
        using var intermediate = Intermediate();
        using var leaf = Leaf(intermediate, new X509Extension(ExtendedKeyUsageOid, value, critical: false));

        Assert.Contains("does not decode", KeyPurpose.PurposeRefusal(leaf, "test certificate", Required));
    }

    [Theory]
    [InlineData(RequiredPurpose, OtherPurpose)]
    [InlineData(OtherPurpose, RequiredPurpose)]
    public void A_certificate_with_two_extended_key_usages_is_refused_if_either_lacks_the_purpose(string first, string second)
    {
        using var intermediate = Intermediate();
        using var issued = Leaf(
            intermediate,
            Purposes(first),
            RepeatedExtension.Placeheld(Purposes(second)));
        using var leaf = RepeatedExtension.Rename(issued, ExtendedKeyUsageOid, _intermediateKey);

        Assert.Contains("does not carry the extended key usage", KeyPurpose.PurposeRefusal(leaf, "test certificate", Required));
    }

    [Fact]
    public void A_certificate_carrying_the_purpose_among_others_is_accepted()
    {
        using var intermediate = Intermediate();
        using var leaf = Leaf(intermediate, Purposes(OtherPurpose, RequiredPurpose));

        Assert.Null(KeyPurpose.PurposeRefusal(leaf, "test certificate", Required));
    }

    private static X509EnhancedKeyUsageExtension Purposes(params string[] oids)
    {
        var collection = new OidCollection();
        foreach (var oid in oids)
        {
            collection.Add(new Oid(oid));
        }

        return new X509EnhancedKeyUsageExtension(collection, critical: false);
    }
}
