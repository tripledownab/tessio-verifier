using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust.Tests;

/// <summary>
/// What makes a CRL an answer about a certificate (RFC 5280 section 6.3.3), with CRLs written by hand so
/// each case differs from a good one in one field.
/// </summary>
/// <remarks>
/// What belongs here: the CRL and the distribution points. How long a CRL is kept is in
/// <c>CrlCacheTests</c>. What a verdict does with the answer is in <c>CertificateRevocationTests</c>.
/// </remarks>
public sealed class CrlCheckerTests : CrlTestBase
{
    [Fact]
    public async Task A_good_crl_that_does_not_list_the_certificate_says_not_revoked()
    {
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl();

        Assert.Equal(CrlAnswer.NotRevoked, (await Check(subject)).Answer);
    }

    [Fact]
    public async Task A_good_crl_that_lists_the_certificate_says_revoked()
    {
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        Assert.Equal(CrlAnswer.Revoked, (await Check(subject)).Answer);
    }

    [Fact]
    public async Task A_version_1_crl_without_extensions_is_an_answer()
    {
        // RFC 5280 section 5.1.2.1 requires version 2 only when extensions are present.
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl(version1: true, revoked: subject.SerialNumberBytes.ToArray());

        Assert.Equal(CrlAnswer.Revoked, (await Check(subject)).Answer);
    }

    [Fact]
    public async Task A_pem_crl_is_read_as_its_der()
    {
        // RFC 5280 asks for DER. Some issuers serve PEM (RFC 7468 section 6, "X509 CRL").
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = System.Text.Encoding.ASCII.GetBytes(
            PemEncoding.WriteString("X509 CRL", Crl(revoked: subject.SerialNumberBytes.ToArray())));

        Assert.Equal(CrlAnswer.Revoked, (await Check(subject)).Answer);
    }

    public static TheoryData<string, string> NotAnAnswer => new()
    {
        { "no-next-update", "not current" },
        { "future", "not current" },
        { "other-name", "another name" },
        { "tampered", "does not verify" },
        { "unknown-critical", "does not process" },
        { "delta", "does not process" },
        { "critical-entry", "does not process" },
        { "idp-other-url", "another distribution point" },
        { "idp-some-reasons", "only some revocation reasons" },
        { "idp-indirect", "does not cover" },
        { "idp-ca-only", "does not cover" },
        { "not-a-crl", "is not a CRL" },
        { "pem-other-label", "is not a CRL" },
        { "delta-not-critical", "does not process" },
        { "idp-twice", "does not process" },
        { "idp-trailing-bytes", "does not read" },
        { "idp-attribute-only", "does not cover" },
        { "idp-unknown-field", "does not read" },
        { "two-algorithms", "is not a CRL" },
    };

    [Theory]
    [MemberData(nameof(NotAnAnswer))]
    public async Task A_crl_that_differs_from_a_good_one_in_one_field_is_no_answer(string variant, string why)
    {
        using var subject = Subject(Cdp("ca.crl"));
        var serial = subject.SerialNumberBytes.ToArray();
        _server.Served["ca.crl"] = variant switch
        {
            "no-next-update" => Crl(revoked: serial, noNextUpdate: true),
            "future" => Crl(revoked: serial, thisUpdate: _clock.GetUtcNow().AddHours(1)),
            "other-name" => Crl(revoked: serial, issuerName: new X500DistinguishedName("CN=Someone Else").RawData),
            "tampered" => Tampered(Crl(revoked: serial)),
            "unknown-critical" => Crl(revoked: serial, extensions: [("1.2.3.4", true, [5, 0])]),
            "delta" => Crl(revoked: serial, extensions: [(CrlDocument.DeltaCrlIndicatorOid, true, [2, 1, 1])]),
            "critical-entry" => Crl(revoked: serial, criticalEntryExtension: true),
            "idp-other-url" => Crl(revoked: serial, extensions: [Idp(_server.Url("other.crl"))]),
            "idp-some-reasons" => Crl(revoked: serial, extensions: [Idp(_server.Url("ca.crl"), someReasons: true)]),
            "idp-indirect" => Crl(revoked: serial, extensions: [Idp(_server.Url("ca.crl"), indirect: true)]),
            "idp-ca-only" => Crl(revoked: serial, extensions: [Idp(_server.Url("ca.crl"), caOnly: true)]),
            "pem-other-label" => System.Text.Encoding.ASCII.GetBytes(PemEncoding.WriteString("CERTIFICATE", Crl(revoked: serial))),
            // A delta CRL indicator must be critical. It is refused even when it is not.
            "delta-not-critical" => Crl(revoked: serial, extensions: [(CrlDocument.DeltaCrlIndicatorOid, false, [2, 1, 1])]),
            // The first copy covers everything and the second makes the CRL indirect; reading one is not enough.
            "idp-twice" => Crl(revoked: serial, extensions: [Idp(_server.Url("ca.crl")), Idp(_server.Url("ca.crl"), indirect: true)]),
            "idp-trailing-bytes" => Crl(revoked: serial, extensions: [Trailing(Idp(_server.Url("ca.crl")))]),
            "idp-attribute-only" => Crl(revoked: serial, extensions: [Idp(_server.Url("ca.crl"), attributeOnly: true)]),
            "idp-unknown-field" => Crl(revoked: serial, extensions: [Idp(_server.Url("ca.crl"), unknownField: true)]),
            "two-algorithms" => Crl(revoked: serial, innerAlgorithm: "1.2.840.10045.4.3.3"),
            _ => [1, 2, 3],
        };

        var (answer, reason) = await Check(subject);

        Assert.Equal(CrlAnswer.Unknown, answer);
        // The whole reason on failure: Assert.Contains cuts it off after the URL, which once left a CI failure here
        // with its cause unrecorded.
        Assert.True(reason?.Contains(why, StringComparison.Ordinal) == true, $"Expected \"{why}\" in: {reason}");
    }

    [Fact]
    public async Task A_crl_for_end_entities_only_gives_no_answer_about_a_ca()
    {
        using var subject = Subject(Cdp("ca.crl"), isCa: true);
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray(), extensions: [Idp(_server.Url("ca.crl"), userOnly: true)]);

        var (answer, why) = await Check(subject);

        Assert.Equal(CrlAnswer.Unknown, answer);
        Assert.Contains("does not cover", why, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_serial_with_its_high_bit_set_is_matched()
    {
        // DER adds a leading zero to keep such an INTEGER positive, on both sides.
        using var subject = Subject(Cdp("ca.crl"), serial: [0x80, 1, 2, 3]);
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        Assert.Equal(CrlAnswer.Revoked, (await Check(subject)).Answer);
    }

    [Fact]
    public async Task An_rsa_crl_is_an_answer()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=CRL Test RSA CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ca = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        using var subject = Subject(Cdp("rsa.crl"), ca, signer: X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1));
        var builder = new CertificateRevocationListBuilder();
        builder.AddEntry(subject);
        _server.Served["rsa.crl"] = builder.Build(
            ca, System.Numerics.BigInteger.One, _clock.GetUtcNow().AddDays(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1,
            _clock.GetUtcNow().AddMinutes(-5));

        Assert.Equal(CrlAnswer.Revoked, (await Checker().CheckAsync(subject, ca, default)).Answer);
    }

    [Fact]
    public async Task A_certificate_whose_basic_constraints_do_not_read_gives_no_answer_rather_than_throwing()
    {
        using var subject = Subject(Cdp("ca.crl"), extra: new X509Extension("2.5.29.19", [4, 0], true));
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray(), extensions: [Idp(_server.Url("ca.crl"))]);

        Assert.Equal(CrlAnswer.Unknown, (await Check(subject)).Answer);
    }

    [Fact]
    public async Task An_issuer_whose_key_usage_does_not_read_gives_no_answer_rather_than_throwing()
    {
        var request = new CertificateRequest("CN=CRL Test CA", _caKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509Extension("2.5.29.15", [4, 0], true));
        // Without its private key: attaching one reads the key usage, which this one makes throw.
        using var ca = request.Create(
            request.SubjectName, X509SignatureGenerator.CreateForECDsa(_caKey),
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1), [9]);
        using var subject = Subject(Cdp("ca.crl"), ca);
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        Assert.Equal(CrlAnswer.Unknown, (await Checker().CheckAsync(subject, ca, default)).Answer);
    }

    [Fact]
    public async Task An_issuing_distribution_point_naming_this_url_is_an_answer()
    {
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray(), extensions: [Idp(_server.Url("ca.crl"), userOnly: true)]);

        Assert.Equal(CrlAnswer.Revoked, (await Check(subject)).Answer);
    }

    [Fact]
    public async Task An_issuer_whose_key_may_not_sign_crls_gives_no_answer()
    {
        using var ca = CaRequest("CN=CRL Test CA", crlSign: false).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        using var subject = Subject(Cdp("ca.crl"), ca);
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        var (answer, reason) = await Checker().CheckAsync(subject, ca, default);

        Assert.Equal(CrlAnswer.Unknown, answer);
        Assert.Contains("not allowed to sign CRLs", reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_issuer_whose_key_usage_does_not_decode_gives_no_answer()
    {
        // An OCTET STRING where the key usage BIT STRING belongs. Issued through a generator, because the platform
        // will not pair a key with a certificate whose extensions do not read.
        var request = new CertificateRequest("CN=CRL Test CA", _caKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509Extension("2.5.29.15", [0x04, 0x01, 0x06], critical: true));
        using var ca = request.Create(
            new X500DistinguishedName("CN=CRL Test CA"), X509SignatureGenerator.CreateForECDsa(_caKey),
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1), RandomNumberGenerator.GetBytes(8));
        using var subject = Subject(Cdp("ca.crl"), ca);
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        var (answer, reason) = await Checker().CheckAsync(subject, ca, default);

        Assert.Equal(CrlAnswer.Unknown, answer);
        Assert.Contains("not allowed to sign CRLs", reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task An_issuer_with_two_key_usages_must_allow_crl_signing_in_both(bool firstAllows, bool secondAllows)
    {
        // RFC 5280 section 4.2 forbids the second copy. The issuer can be the configured anchor, which no extension
        // rule judges, so the CRL check reads every copy itself rather than the first one the platform parses.
        var request = CaRequest("CN=CRL Test CA", crlSign: firstAllows);
        request.CertificateExtensions.Add(RepeatedExtension.Placeheld(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | (secondAllows ? X509KeyUsageFlags.CrlSign : X509KeyUsageFlags.None), true)));
        using var issued = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        using var ca = RepeatedExtension.Rename(issued, "2.5.29.15", _caKey);
        using var subject = Subject(Cdp("ca.crl"), ca);
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        var (answer, reason) = await Checker().CheckAsync(subject, ca, default);

        Assert.Equal(CrlAnswer.Unknown, answer);
        Assert.Contains("not allowed to sign CRLs", reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_distribution_point_limited_by_reason_or_to_another_issuer_is_not_followed()
    {
        // RFC 5280 section 4.2.1.13: a reasons field or a cRLIssuer means the CRL behind it is partial or indirect.
        using var subject = Subject(Cdp("ca.crl", reasons: true));
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        var (answer, reason) = await Check(subject);

        Assert.Equal(CrlAnswer.Unknown, answer);
        Assert.Contains("name no HTTP location", reason, StringComparison.Ordinal);
        Assert.Empty(_server.Requested);
    }

    [Fact]
    public async Task A_second_distribution_point_answers_when_the_first_does_not()
    {
        using var subject = Subject(Cdp("missing.crl", also: "ca.crl"));
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        Assert.Equal(CrlAnswer.Revoked, (await Check(subject)).Answer);
        // Fetched together, so the order they are asked in is not fixed.
        Assert.Contains("ca.crl", _server.Requested);
    }
}
