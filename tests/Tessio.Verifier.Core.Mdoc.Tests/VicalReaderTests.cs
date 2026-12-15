using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core.Mdoc.Tests;

public sealed class VicalReaderTests : IDisposable
{
    private readonly VicalBuilder _vical = new();

    public void Dispose() => _vical.Dispose();

    private Task<VicalReadResult> Read(byte[] bytes, X509Certificate2? anchor = null, TimeProvider? clock = null) =>
        VicalReader.ReadAsync(bytes, new StaticTrustListResolver([], "test", [anchor ?? _vical.Root], clock), clock);

    [Fact]
    public async Task A_list_in_a_providers_shape_verifies_and_lists_its_issuer_cas()
    {
        var result = await Read(_vical.Build());

        Assert.True(result.Verified, result.Problem);
        var vical = result.Vical;
        Assert.Equal("Test Provider", vical.Provider);
        Assert.Equal("1.0", vical.Version);
        Assert.Equal(7UL, vical.IssueId);
        Assert.Equal(_vical.NextUpdate!.Value.ToUnixTimeSeconds(), vical.NextUpdate!.Value.ToUnixTimeSeconds());
        Assert.Equal(_vical.Signer.Subject, vical.SignerSubject);
        var entry = Assert.Single(vical.Entries);
        Assert.Equal(_vical.Iaca.RawData, entry.Certificate.ToArray());
        Assert.Equal([VicalBuilder.Mdl], entry.DocTypes);
        Assert.Equal("US-TS", entry.StateOrProvinceName);
        Assert.Equal("US", entry.IssuingCountry);
    }

    [Fact]
    public async Task Anchors_are_listed_only_for_the_document_types_an_entry_names()
    {
        _vical.DocTypes = [VicalBuilder.Mdl];
        var vical = (await Read(_vical.Build())).Vical!;

        Assert.Single(vical.AnchorsFor(VicalBuilder.Mdl));
        Assert.Empty(vical.AnchorsFor("org.iso.23220.photoid.1"));
    }

    [Fact]
    public async Task A_tagged_message_and_an_x5chain_in_the_protected_header_are_read_too()
    {
        _vical.Tagged = true;
        Assert.True((await Read(_vical.Build())).Verified);

        _vical.Tagged = false;
        _vical.ChainInProtectedHeader = true;
        Assert.True((await Read(_vical.Build())).Verified);
    }

    [Fact]
    public async Task A_changed_signature_is_refused()
    {
        var bytes = _vical.Build();
        bytes[^1] ^= 0x01;

        var result = await Read(bytes);

        Assert.False(result.Verified);
        Assert.Contains("signature does not verify", result.Problem);
    }

    [Fact]
    public async Task A_signer_that_does_not_chain_to_the_configured_root_is_refused()
    {
        using var other = new VicalBuilder();

        var result = await Read(_vical.Build(), anchor: other.Root);

        Assert.False(result.Verified);
        Assert.Contains("is not trusted", result.Problem);
    }

    [Fact]
    public async Task A_signer_outside_its_validity_window_is_refused_through_the_resolver()
    {
        var later = new FixedClock(DateTimeOffset.UtcNow.AddYears(4));

        var result = await Read(_vical.Build(), clock: later);

        Assert.False(result.Verified);
        Assert.Contains("is not trusted", result.Problem);
    }

    [Theory]
    [InlineData("1.0.18013.5.1.8", true)]
    [InlineData("1.0.23220.4.1.8", false)]
    [InlineData("1.3.6.1.5.5.7.3.1", false)]
    public async Task The_signer_must_carry_the_vical_signers_extended_key_usage(string purpose, bool accepted)
    {
        (_vical.Signer, _vical.SignerKey) = _vical.IssueSigner([purpose]);

        var result = await Read(_vical.Build());

        Assert.Equal(accepted, result.Verified);
        if (!accepted)
        {
            Assert.Contains("does not carry the extended key usage its role requires", result.Problem);
        }
    }

    [Fact]
    public async Task A_signer_with_no_key_usage_is_refused()
    {
        (_vical.Signer, _vical.SignerKey) = _vical.IssueSigner([VicalBuilder.SignerPurpose], usage: null);

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("has no key usage, which its role requires", result.Problem);
    }

    [Fact]
    public async Task An_entry_whose_profiles_name_another_use_is_not_an_anchor_and_one_naming_the_iaca_is()
    {
        _vical.CertificateProfiles = ["urn:example:reader-authentication-root"];
        var other = (await Read(_vical.Build())).Vical!;
        Assert.Empty(other.AnchorsFor(VicalBuilder.Mdl));
        Assert.Equal(["urn:example:reader-authentication-root"], Assert.Single(other.Entries).CertificateProfiles);

        _vical.CertificateProfiles = ["urn:example:reader-authentication-root", "urn:oid:1.0.18013.5.1.7"];
        Assert.Single((await Read(_vical.Build())).Vical!.AnchorsFor(VicalBuilder.Mdl));
    }

    [Theory]
    [InlineData("2099-01-01T00:00:00")]
    [InlineData("12/31/2099")]
    public async Task A_date_that_is_not_rfc_3339_with_an_offset_is_refused(string text)
    {
        _vical.NotAfterText = text;

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("not an RFC 3339 date-time with an offset", result.Problem);
    }

    [Fact]
    public async Task A_date_without_tag_0_is_refused()
    {
        _vical.UntaggedDates = true;

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("not tagged 0", result.Problem);
    }

    [Fact]
    public async Task Bytes_after_the_payload_are_refused()
    {
        _vical.TrailingByte = true;

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("bytes after its map", result.Problem);
    }

    [Fact]
    public async Task A_long_signer_name_does_not_push_the_reason_out_of_the_line()
    {
        (_vical.Signer, _vical.SignerKey) = _vical.IssueSigner([VicalBuilder.SignerPurpose], commonName: new string('x', 1500));
        using var other = new VicalBuilder();

        var result = await Read(_vical.Build(), anchor: other.Root);

        Assert.False(result.Verified);
        Assert.Contains("does not anchor on a configured trust anchor", result.Problem);
    }

    [Fact]
    public async Task A_signer_with_no_extended_key_usage_is_refused()
    {
        (_vical.Signer, _vical.SignerKey) = _vical.IssueSigner([]);

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("no extended key usage", result.Problem);
    }

    [Fact]
    public async Task A_signer_whose_key_usage_forbids_signing_is_refused()
    {
        (_vical.Signer, _vical.SignerKey) = _vical.IssueSigner([VicalBuilder.SignerPurpose], X509KeyUsageFlags.KeyEncipherment);

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("allows neither digitalSignature nor nonRepudiation", result.Problem);
    }

    [Fact]
    public async Task A_key_on_another_curve_than_the_algorithm_names_is_refused()
    {
        // ES256 is chosen by the hash; the key is on P-384.
        (_vical.Signer, _vical.SignerKey) = _vical.IssueSigner(
            [VicalBuilder.SignerPurpose], curve: ECCurve.NamedCurves.nistP384);
        _vical.Hash = HashAlgorithmName.SHA256;

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("not on the curve its algorithm names", result.Problem);
    }

    [Fact]
    public async Task A_list_past_its_own_notAfter_is_refused_and_one_before_it_is_read()
    {
        _vical.NotAfter = DateTimeOffset.UtcNow.AddMinutes(-1);
        var past = await Read(_vical.Build());
        Assert.False(past.Verified);
        Assert.Contains("notAfter", past.Problem);

        _vical.NotAfter = DateTimeOffset.UtcNow.AddDays(1);
        Assert.True((await Read(_vical.Build())).Verified);
    }

    [Fact]
    public async Task A_list_past_its_nextUpdate_is_still_read_because_that_policy_is_the_callers()
    {
        _vical.NextUpdate = DateTimeOffset.UtcNow.AddHours(-2);

        var result = await Read(_vical.Build());

        Assert.True(result.Verified, result.Problem);
        Assert.True(result.Vical.NextUpdate < DateTimeOffset.UtcNow);
    }

    [Fact]
    public async Task A_list_without_a_date_is_refused()
    {
        _vical.OmitDate = true;

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("lacks one of version, vicalProvider, date or certificateInfos", result.Problem);
    }

    [Fact]
    public async Task A_structure_version_this_reader_does_not_know_is_refused()
    {
        _vical.Version = "2.0";

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("version is '2.0'", result.Problem);
    }

    [Fact]
    public async Task An_entry_whose_serial_number_is_not_its_certificates_is_refused()
    {
        _vical.Serial = [0x01, 0x02, 0x03];

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("serialNumber its certificate does not have", result.Problem);
    }

    [Fact]
    public async Task An_entry_whose_ski_is_not_its_certificates_is_refused()
    {
        _vical.Ski = new byte[20];

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("ski its certificate does not have", result.Problem);
    }

    [Fact]
    public async Task An_entry_with_no_document_type_is_refused()
    {
        _vical.DocTypes = [];

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("lacks one of certificate, serialNumber, ski or a docType", result.Problem);
    }

    [Fact]
    public async Task A_reason_naming_the_signer_leaves_as_one_line()
    {
        // The signer's subject comes from the downloaded list, so a line break in it must not split a log line.
        (_vical.Signer, _vical.SignerKey) = _vical.IssueSigner([VicalBuilder.SignerPurpose], commonName: "Signer\nINFO forged line");
        using var other = new VicalBuilder();

        var result = await Read(_vical.Build(), anchor: other.Root);

        Assert.False(result.Verified);
        Assert.Contains("forged line", result.Problem);
        Assert.DoesNotContain('\n', result.Problem);
    }

    [Fact]
    public async Task A_signed_field_of_the_wrong_type_is_refused_without_throwing()
    {
        _vical.IssueIdAsText = true;

        var result = await Read(_vical.Build());

        Assert.False(result.Verified);
        Assert.Contains("not a well-formed VICAL", result.Problem);
    }

    [Theory]
    [InlineData(new byte[0])]
    [InlineData(new byte[] { 0xA0 })]
    [InlineData(new byte[] { 0x84, 0x40, 0xA0, 0xF6, 0x40 })]
    public async Task Bytes_that_are_not_a_vical_are_refused_without_throwing(byte[] bytes)
    {
        var result = await Read(bytes);

        Assert.False(result.Verified);
        Assert.NotNull(result.Problem);
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
