using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust.Tests;

// What belongs here: certificates that carry one extension twice, which RFC 5280 section 4.2 forbids ("A
// certificate MUST NOT include more than one instance of a particular extension"). The rule refuses them, and
// KeyPurpose, the one reader of key usage, fails closed on them.
//
// ON LINUX THE PLATFORM REFUSES THEM FIRST: chain building does not link a certificate that repeats an extension,
// below the anchor or as the anchor (the two resolver tests below), so a chain with one never reaches the rule
// there. The rule is therefore asserted on the decoder directly. The resolver tests show the chain is refused
// and, on Linux, that the platform refused it. Whether other platforms link such a certificate is not known,
// which is what the rule is for.
public sealed partial class CriticalExtensionTests
{
    private const string KeyUsageOid = "2.5.29.15";
    private const string SubjectAltNameOid = "2.5.29.17";

    [Fact]
    public void The_rule_refuses_a_certificate_that_repeats_an_extension()
    {
        using var intermediate = IntermediateWithTwoKeyUsages();

        Assert.Equal(
            $"The certificate 'CN=Intermediate' carries extension {KeyUsageOid} more than once.",
            CriticalExtensions.Unprocessable(intermediate));
    }

    [Fact]
    public void The_rule_refuses_a_repeated_extension_that_is_not_critical()
    {
        // Not critical, so nothing else in the rule reads it: only the repetition refuses it.
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("issuer.example");
        var name = names.Build(critical: false);
        using var intermediate = Intermediate();
        using var issued = Leaf(intermediate, name, RepeatedExtension.Placeheld(name));
        using var leaf = RepeatedExtension.Rename(issued, SubjectAltNameOid, _intermediateKey);

        Assert.Equal(
            $"The certificate 'CN=Leaf' carries extension {SubjectAltNameOid} more than once.",
            CriticalExtensions.Unprocessable(leaf));
    }

    [Fact]
    public async Task A_chain_through_a_certificate_that_repeats_an_extension_is_refused()
    {
        using var intermediate = IntermediateWithTwoKeyUsages();
        using var leaf = Leaf(intermediate);

        var status = await Resolve(leaf, intermediate);

        Assert.False(status.Trusted);
        if (OperatingSystem.IsLinux())
        {
            // The platform's refusal, not the rule's: if this starts naming the repetition, chain building began
            // linking such a certificate and the remark above is out of date.
            Assert.Contains("does not anchor on a configured trust anchor", status.Reason, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task On_Linux_a_chain_anchored_on_a_certificate_that_repeats_an_extension_is_refused_by_the_platform()
    {
        // The anchor is never judged by the rule (RFC 5280 section 6.1.1), so on a platform that linked it the chain
        // would build. KeyPurpose then still reads both copies when the anchor is asked to sign a CRL (CrlCheckerTests).
        var request = new CertificateRequest("CN=Root", _rootKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(RepeatedExtension.Placeheld(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true)));
        using var issued = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        using var root = RepeatedExtension.Rename(issued, KeyUsageOid, _rootKey);
        using var intermediate = Intermediate();
        using var leaf = Leaf(intermediate);

        var status = await new StaticTrustListResolver([Issuer], trustAnchors: [root])
            .ResolveAsync(Issuer, [leaf.RawData, intermediate.RawData]);

        if (OperatingSystem.IsLinux())
        {
            Assert.False(status.Trusted);
        }
    }

    [Theory]
    [InlineData(X509KeyUsageFlags.DigitalSignature, X509KeyUsageFlags.KeyEncipherment)]
    [InlineData(X509KeyUsageFlags.KeyEncipherment, X509KeyUsageFlags.DigitalSignature)]
    public void A_signer_with_two_key_usages_is_refused_if_either_forbids_signing(X509KeyUsageFlags first, X509KeyUsageFlags second)
    {
        using var intermediate = Intermediate();
        using var issued = Leaf(
            intermediate,
            new X509KeyUsageExtension(first, critical: true),
            RepeatedExtension.Placeheld(new X509KeyUsageExtension(second, critical: true)));
        using var leaf = RepeatedExtension.Rename(issued, KeyUsageOid, _intermediateKey);

        Assert.NotNull(KeyPurpose.SignatureRefusal(leaf, "signing certificate"));
    }

    [Fact]
    public async Task A_certificate_renamed_into_an_extension_it_carries_once_is_trusted()
    {
        // The control for the fixtures above: a renamed and re-signed certificate that repeats nothing builds and
        // passes, so a refusal above comes from the repetition and not from the re-signing.
        using var issued = Intermediate(RepeatedExtension.Placeheld(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true)));
        using var intermediate = RepeatedExtension.Rename(issued, KeyUsageOid, _rootKey);
        using var leaf = Leaf(intermediate);

        Assert.Null(CriticalExtensions.Unprocessable(intermediate));
        var status = await Resolve(leaf, intermediate);
        Assert.True(status.Trusted, status.Reason);
    }

    // The CA's usual key usage, then a second copy that takes CRL signing away: a reader of one copy sees only the first.
    private X509Certificate2 IntermediateWithTwoKeyUsages()
    {
        using var issued = Intermediate(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true),
            RepeatedExtension.Placeheld(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, critical: true)));
        return RepeatedExtension.Rename(issued, KeyUsageOid, _rootKey);
    }
}
