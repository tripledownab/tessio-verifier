using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tessio.Verifier.OpenId4Vp;

namespace Tessio.Verifier.AspNetCore.Tests;

/// <summary>
/// The address the hosted routes hand a wallet for a request carried in plain query parameters, as the EU Age
/// Verification profile sends it. Its dcql_query is JSON, so the address is only valid while that JSON stays
/// percent-encoded: <see cref="Uri.ToString"/> decodes braces and quotes, which a strict server refuses outright.
/// </summary>
public sealed class AvRequestUrlTests
{
    [Fact]
    public async Task TheStartPage_ShowsTheRequestStillPercentEncoded()
    {
        await using var host = new SameDeviceHost(builder: _ => new AvRequests());

        var page = await host.Client.GetStringAsync("/verify/start");

        var shown = WebUtility.HtmlDecode(Regex.Match(page, "<p class=\"req\"><code>([^<]+)</code></p>").Groups[1].Value);
        AssertEncoded(shown);
    }

    [Fact]
    public async Task TheSameDeviceRoute_HandsOutTheRequestStillPercentEncoded()
    {
        await using var host = new SameDeviceHost(builder: _ => new AvRequests());

        // Posted here rather than through the host's helper, which reads the demo request object this request lacks.
        using var response = await host.Client.PostAsync(
            "/verify/same-device", new StringContent("{}", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        AssertEncoded(body.RootElement.GetProperty("walletUrl").GetString()!);
    }

    private static void AssertEncoded(string address)
    {
        Assert.Contains("dcql_query=%7B", address, StringComparison.Ordinal);
        Assert.DoesNotContain('{', address);
        Assert.DoesNotContain('"', address);
    }

    /// <summary>
    /// What a host serving the AV profile registers: the profile's builder, its request carried as a
    /// <see cref="PresentationRequest.ByValue"/> with no request object, client_id the profile's own.
    /// </summary>
    private sealed class AvRequests : IPresentationRequestBuilder
    {
        public async Task<PresentationRequest> BuildAsync(PresentationRequestOptions options, CancellationToken ct = default)
        {
            var built = await new AvPresentationRequestBuilder(new AvPresentationRequestBuilderOptions()).BuildAsync(
                options with
                {
                    ClientId = $"redirect_uri:{options.ResponseUri}",
                    // The profile is mdoc only. The host's default query and metadata are for an SD-JWT VC.
                    DcqlQueryJson = Dcql.Mdoc("eu.europa.ec.av.1", "eu.europa.ec.av.1", "age_over_18"),
                    ClientMetadataJson = null,
                }, ct);
            return new PresentationRequest.ByValue
            {
                ClientId = built.ClientId,
                Nonce = built.Nonce,
                State = built.State,
                AuthorizationRequestUri = built.AuthorizationRequestUri,
                SignedRequestObject = "",
                ExpiresAt = built.ExpiresAt,
            };
        }
    }
}
