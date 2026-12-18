using System.Text.Json.Nodes;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Tessio.Verifier.Core.Mdoc.Tests;

namespace Tessio.Verifier.OpenId4Vp.Tests;

/// <summary>
/// verifier_info (OpenID4VP 1.0 §5.1): carried as given by the builders that write a request object or DC API
/// parameters and refused by the AV Profile builder. Its shape is checked before it leaves the verifier.
/// </summary>
public sealed class VerifierInfoTests : IDisposable
{
    private const string Dcql =
        """{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]},"claims":[{"path":["birthdate"]}]}]}""";

    private const string RegistrationCertificate = """[{"format":"registration_cert","data":"eyJhbGciOiJFUzI1NiJ9.e30.c2ln","credential_ids":["pid"]}]""";

    private readonly TestReaderCertificates _certificates = new();

    public void Dispose() => _certificates.Dispose();

    private SignedPresentationRequestBuilder Signed() => new(new PresentationRequestBuilderOptions
    {
        SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(_certificates.ReaderKey), SecurityAlgorithms.EcdsaSha256),
        SigningCertificateChain = [_certificates.Reader],
    });

    private PresentationRequestOptions Options(string? verifierInfoJson) => new()
    {
        ClientId = ClientIdentifier.X509Hash(_certificates.Reader),
        Nonce = "nonce-123",
        DcqlQueryJson = Dcql,
        ResponseUri = new Uri("https://verifier.example/verify/callback"),
        ResponseMode = ResponseMode.DirectPost,
        VerifierInfoJson = verifierInfoJson,
    };

    private static JsonObject PayloadOf(PresentationRequest request) =>
        JsonNode.Parse(Base64UrlEncoder.Decode(new JsonWebToken(request.SignedRequestObject).EncodedPayload))!.AsObject();

    [Fact]
    public async Task A_signed_request_object_carries_verifier_info_as_given()
    {
        var payload = PayloadOf(await Signed().BuildAsync(Options(RegistrationCertificate)));

        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(RegistrationCertificate), payload["verifier_info"]));
    }

    [Fact]
    public async Task Without_it_the_request_object_has_no_verifier_info()
    {
        var payload = PayloadOf(await Signed().BuildAsync(Options(null)));

        Assert.False(payload.ContainsKey("verifier_info"));
    }

    [Fact]
    public async Task Data_may_be_an_object_and_credential_ids_may_be_left_out()
    {
        const string json = """[{"format":"example","data":{"policy":"x"}}]""";

        var payload = PayloadOf(await Signed().BuildAsync(Options(json)));

        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(json), payload["verifier_info"]));
    }

    [Theory]
    [InlineData("not json", "not JSON")]
    [InlineData("""{"format":"x","data":"y"}""", "non-empty array")]
    [InlineData("[]", "non-empty array")]
    [InlineData("""["registration_cert"]""", "[0] must be an object")]
    [InlineData("""[{"data":"y"}]""", "[0].format")]
    [InlineData("""[{"format":"","data":"y"}]""", "[0].format")]
    [InlineData("""[{"format":"x","data":"y"},{"format":"x"}]""", "[1].data")]
    [InlineData("""[{"format":"x","data":7}]""", "[0].data")]
    [InlineData("""[{"format":"x","data":""}]""", "[0].data")]
    [InlineData("""[{"format":"x","data":"y","credential_ids":[]}]""", "[0].credential_ids")]
    [InlineData("""[{"format":"x","data":"y","credential_ids":[7]}]""", "[0].credential_ids")]
    [InlineData("""[{"format":"x","data":"y","credential_ids":"pid"}]""", "[0].credential_ids")]
    [InlineData("""[{"format":"x","data":"y","credential_ids":["pid","mdl"]}]""", "names mdl")]
    [InlineData("""[{"format":7,"data":"y"}]""", "[0].format")]
    [InlineData("""[{"format":"  ","data":"y"}]""", "[0].format")]
    [InlineData("""[{"format":"x","data":["y"]}]""", "[0].data")]
    [InlineData("""[{"format":"x","data":{}}]""", "[0].data")]
    public async Task A_malformed_value_is_refused_when_the_request_is_built(string json, string reason)
    {
        var error = await Assert.ThrowsAsync<ArgumentException>(() => Signed().BuildAsync(Options(json)));

        Assert.Contains(reason, error.Message, StringComparison.Ordinal);
        Assert.Equal("options.VerifierInfoJson", error.ParamName);
    }

    [Fact]
    public async Task Credential_ids_under_a_query_that_is_not_an_object_are_refused_as_an_argument()
    {
        var options = Options(RegistrationCertificate) with { DcqlQueryJson = "[]" };

        var error = await Assert.ThrowsAsync<ArgumentException>(() => Signed().BuildAsync(options));

        Assert.Contains("names pid", error.Message, StringComparison.Ordinal);
    }

    private static DcApiPresentationRequestOptions DcApiOptions(string? clientId) => new()
    {
        Nonce = "n-0S6_WzA2Mj",
        DcqlQueryJson = Dcql,
        EncryptedResponse = false,
        ExpectedOrigins = ["https://verifier.example"],
        ClientMetadataJson = ClientMetadata.Build("dc+sd-jwt", null),
        ClientId = clientId,
        VerifierInfoJson = RegistrationCertificate,
    };

    [Fact]
    public void A_signed_dc_api_request_carries_verifier_info_inside_the_signed_object()
    {
        var builder = new DcApiPresentationRequestBuilder(new PresentationRequestBuilderOptions
        {
            SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(_certificates.ReaderKey), SecurityAlgorithms.EcdsaSha256),
            SigningCertificateChain = [_certificates.Reader],
        });

        var data = JsonNode.Parse(builder.Build(DcApiOptions(ClientIdentifier.X509Hash(_certificates.Reader))).DataJson)!;
        var signed = JsonNode.Parse(Base64UrlEncoder.Decode(new JsonWebToken((string)data["request"]!).EncodedPayload))!;

        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(RegistrationCertificate), signed["verifier_info"]));
    }

    [Fact]
    public void An_unsigned_dc_api_request_carries_verifier_info_too()
    {
        // SPEC: OpenID4VP 1.0 Appendix A.2 lists verifier_info for this transport and excludes only client_id and
        // expected_origins from unsigned requests.
        var data = JsonNode.Parse(new DcApiPresentationRequestBuilder(TimeProvider.System).Build(DcApiOptions(null)).DataJson)!;

        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(RegistrationCertificate), data["verifier_info"]));
    }

    [Fact]
    public async Task The_av_profile_builder_refuses_verifier_info_rather_than_drop_it()
    {
        const string responseUri = "https://verifier.example/wallet/direct_post";
        var builder = new AvPresentationRequestBuilder(new AvPresentationRequestBuilderOptions
        {
            AuthorizationEndpoint = "av://",
        });
        var options = Options(RegistrationCertificate) with
        {
            ClientId = $"redirect_uri:{responseUri}",
            ResponseUri = new Uri(responseUri),
            // The profile is mdoc only. It refuses any other query before it reaches verifier_info.
            DcqlQueryJson = OpenId4Vp.Dcql.Mdoc("eu.europa.ec.av.1", "eu.europa.ec.av.1", "age_over_18"),
        };

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => builder.BuildAsync(options));

        Assert.Contains("verifier_info", error.Message, StringComparison.Ordinal);
    }
}
