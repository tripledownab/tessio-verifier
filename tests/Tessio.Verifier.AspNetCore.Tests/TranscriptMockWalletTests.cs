using System.Formats.Cbor;
using System.Security.Cryptography;
using Tessio.Verifier.AspNetCore.Testing;
using Tessio.Verifier.Core;
using Tessio.Verifier.Core.Mdoc;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.AspNetCore.Tests;

/// <summary>
/// What belongs here: the mock wallet's answers over a session transcript the caller built, verified through the full
/// mdoc pipeline with that transcript. These stand in for an mdoc read in person by a reader this library does not
/// run, so a host can test its own in-person route end to end.
/// </summary>
public sealed class TranscriptMockWalletTests : IDisposable
{
    private const string AvDocType = MockWalletResponses.EuAgeVerificationDocType;

    private readonly MockWalletResponses _wallet = new();
    private readonly ECDsa _readerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose()
    {
        _wallet.Dispose();
        _readerKey.Dispose();
    }

    /// <summary>
    /// A SessionTranscript of the in-person shape, [DeviceEngagementBytes, EReaderKeyBytes, Handover]. Its contents
    /// only need to be CBOR and to differ between <paramref name="engagement"/> values: the verifier signs and checks
    /// over the bytes, whatever they hold.
    /// </summary>
    private static byte[] Transcript(byte engagement)
    {
        var w = new CborWriter();
        w.WriteStartArray(3);
        w.WriteTag(CborTag.EncodedCborDataItem);
        w.WriteByteString([0x81, engagement]);
        w.WriteTag(CborTag.EncodedCborDataItem);
        w.WriteByteString([0xA0]);
        w.WriteNull();
        w.WriteEndArray();
        return w.Encode();
    }

    private Task<VerificationResult> VerifyAsync(
        string deviceResponse, byte[] transcript, bool acceptDeviceMac = false, MdocMacKeySource? macKeys = null)
    {
        var verifier = new MdocVerifier(
            new StaticTrustListResolver([_wallet.MdocIssuerId], source: "transcript-test", trustAnchors: [_wallet.MdocIacaCertificate]),
            new MdocVerifierOptions { AcceptDeviceMac = acceptDeviceMac },
            TimeProvider.System);
        return verifier.VerifyAsync(
            new PresentedCredential { Format = MdocVerifier.Format, RawValue = deviceResponse },
            new MdocVerificationContext { ExpectedDocType = AvDocType, SessionTranscript = transcript, MacKeySource = macKeys });
    }

    private static string Errors(VerificationResult result) =>
        string.Join("; ", result.Errors.Select(e => $"{e.Code}: {e.Message}"));

    [Fact]
    public async Task A_signed_answer_verifies_over_the_transcript_it_was_made_for()
    {
        var transcript = Transcript(1);

        var result = await VerifyAsync(_wallet.CreateMdocResponseOverTranscript(transcript), transcript);

        Assert.True(result.IsValid, Errors(result));
        Assert.Equal(MdocDeviceAuthentication.Signature, result.DeviceAuthentication);
        Assert.Equal(true, Assert.IsType<Dictionary<string, object?>>(result.DisclosedClaims[AvDocType])["age_over_18"]);
    }

    [Fact]
    public async Task A_signed_answer_is_refused_over_another_transcript()
    {
        var result = await VerifyAsync(_wallet.CreateMdocResponseOverTranscript(Transcript(1)), Transcript(2));

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Code == MdocErrorCodes.DeviceAuthInvalid);
    }

    [Fact]
    public async Task A_value_the_caller_chose_is_the_value_reported()
    {
        var transcript = Transcript(1);

        var result = await VerifyAsync(
            _wallet.CreateMdocResponseOverTranscript(transcript, claimValues: new Dictionary<string, object> { ["age_over_18"] = false }),
            transcript);

        Assert.True(result.IsValid, Errors(result));
        Assert.Equal(false, Assert.IsType<Dictionary<string, object?>>(result.DisclosedClaims[AvDocType])["age_over_18"]);
    }

    [Fact]
    public async Task Values_given_alone_disclose_their_own_names_not_the_default()
    {
        // Every mock answer shares this rule (NamesToDisclose). A name other than the default shows it is the values'
        // names that are disclosed, which a test using age_over_18 cannot tell from the default.
        var transcript = Transcript(1);

        var result = await VerifyAsync(
            _wallet.CreateMdocResponseOverTranscript(transcript, claimValues: new Dictionary<string, object> { ["age_over_21"] = true }),
            transcript);

        Assert.True(result.IsValid, Errors(result));
        var elements = Assert.IsType<Dictionary<string, object?>>(result.DisclosedClaims[AvDocType]);
        Assert.Equal(["age_over_21"], elements.Keys);
    }

    [Fact]
    public async Task A_mac_answer_verifies_with_the_readers_private_key_where_mac_is_accepted()
    {
        var transcript = Transcript(1);
        using var macKeys = MdocMacKeySource.FromPrivateKey(_readerKey.ExportParameters(includePrivateParameters: true));

        var result = await VerifyAsync(
            _wallet.CreateMdocMacResponseOverTranscript(transcript, _readerKey.ExportParameters(includePrivateParameters: false)),
            transcript, acceptDeviceMac: true, macKeys);

        Assert.True(result.IsValid, Errors(result));
        Assert.Equal(MdocDeviceAuthentication.Mac, result.DeviceAuthentication);
    }

    [Fact]
    public async Task A_mac_answer_is_refused_where_mac_is_not_accepted()
    {
        var transcript = Transcript(1);
        using var macKeys = MdocMacKeySource.FromPrivateKey(_readerKey.ExportParameters(includePrivateParameters: true));

        var result = await VerifyAsync(
            _wallet.CreateMdocMacResponseOverTranscript(transcript, _readerKey.ExportParameters(includePrivateParameters: false)),
            transcript, acceptDeviceMac: false, macKeys);

        // Refused for the option, not for a bad MAC: the same answer verifies where the option is on (above).
        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e =>
            e.Code == MdocErrorCodes.DeviceAuthInvalid && e.Message.Contains("AcceptDeviceMac", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_mac_answer_is_refused_over_another_transcript()
    {
        using var macKeys = MdocMacKeySource.FromPrivateKey(_readerKey.ExportParameters(includePrivateParameters: true));

        var result = await VerifyAsync(
            _wallet.CreateMdocMacResponseOverTranscript(Transcript(1), _readerKey.ExportParameters(includePrivateParameters: false)),
            Transcript(2), acceptDeviceMac: true, macKeys);

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Code == MdocErrorCodes.DeviceAuthInvalid);
    }

    [Fact]
    public async Task A_mac_answer_is_refused_by_a_reader_holding_another_key()
    {
        // The MAC is keyed to the reader key the caller passed. A verifier with a different private key cannot check it.
        var transcript = Transcript(1);
        using var otherReader = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var macKeys = MdocMacKeySource.FromPrivateKey(otherReader.ExportParameters(includePrivateParameters: true));

        var result = await VerifyAsync(
            _wallet.CreateMdocMacResponseOverTranscript(transcript, _readerKey.ExportParameters(includePrivateParameters: false)),
            transcript, acceptDeviceMac: true, macKeys);

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Code == MdocErrorCodes.DeviceAuthInvalid);
    }

    [Fact]
    public void A_reader_key_with_its_private_part_is_refused() =>
        Assert.Equal("readerKey", Assert.Throws<ArgumentException>(() => _wallet.CreateMdocMacResponseOverTranscript(
            Transcript(1), _readerKey.ExportParameters(includePrivateParameters: true))).ParamName);

    [Fact]
    public void A_reader_key_with_no_public_point_is_refused() =>
        Assert.Equal("readerKey", Assert.Throws<ArgumentException>(() => _wallet.CreateMdocMacResponseOverTranscript(
            Transcript(1), new ECParameters { Curve = ECCurve.NamedCurves.nistP256 })).ParamName);

    [Fact]
    public void A_reader_key_on_another_curve_is_refused()
    {
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        Assert.Equal("readerKey", Assert.Throws<ArgumentException>(() => _wallet.CreateMdocMacResponseOverTranscript(
            Transcript(1), p384.ExportParameters(includePrivateParameters: false))).ParamName);
    }
}
