using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Tessio.Verifier.AspNetCore.Tests;

/// <summary>
/// The routes mapped inside a route group, <c>app.MapGroup(...).MapTessioVerifier()</c>: every address they hand a
/// wallet or a browser has to carry the group's part of the path, with the values the request matched when the group
/// has parameters. Without it the address names a path the host does not serve.
/// </summary>
public sealed class RouteGroupTests
{
    // A group, the prefix it is mapped with and the path the routes are then served at. The two-segment prefix is
    // there because a miscount of the prefix's own segments shows only with more than one.
    public static TheoryData<string?, string?, string> Groups() => new()
    {
        { "/g", null, "/g/verify" },
        { "/t/{tenant}", null, "/t/acme/verify" },
        { "/t/{tenant}", "/api/verify", "/t/acme/api/verify" },
        { null, "/api/verify", "/api/verify" },
    };

    private static async Task<JsonElement> StartSameDeviceAsync(SameDeviceHost host, string served)
    {
        var started = await host.Client.PostAsync($"{served}/same-device",
            new StringContent("{}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, started.StatusCode);
        using var body = JsonDocument.Parse(await started.Content.ReadAsStringAsync());
        return PathBaseTests.RequestClaims(body.RootElement.GetProperty("walletUrl").GetString()!);
    }

    /// <summary>
    /// Declines the request with <paramref name="state"/> at <paramref name="callbackPath"/>, asserts the
    /// <c>redirect_uri</c> names a return page under <paramref name="served"/> and that the host serves that page with
    /// its own URLs under it.
    /// </summary>
    private static async Task DeclineAndFollowAsync(SameDeviceHost host, string callbackPath, string state, string served)
    {
        var declined = await host.Client.PostAsync(callbackPath, new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["error"] = "access_denied",
                ["state"] = state,
            }));

        Assert.Equal(HttpStatusCode.OK, declined.StatusCode);
        using var answer = JsonDocument.Parse(await declined.Content.ReadAsStringAsync());
        var redirect = new Uri(answer.RootElement.GetProperty("redirect_uri").GetString()!);
        HandedOutAddresses.ReturnPathIsUnder(served, redirect.AbsolutePath);

        var returned = await host.Client.GetAsync(redirect.PathAndQuery);
        Assert.Equal(HttpStatusCode.OK, returned.StatusCode);
        var page = await returned.Content.ReadAsStringAsync();
        HandedOutAddresses.StreamUrlIsUnder(served, page);
        HandedOutAddresses.RedeemUrlIsUnder(served, page);
    }

    [Theory]
    [MemberData(nameof(Groups))]
    public async Task TheStartPage_HandsOutAddressesUnderTheGroup(string? group, string? prefix, string served)
    {
        await using var host = new SameDeviceHost(routeGroup: group, routePrefix: prefix);

        var page = await host.Client.GetStringAsync($"{served}/start");

        HandedOutAddresses.StreamUrlIsUnder(served, page);
        HandedOutAddresses.StatusLinkIsUnder(served, page);
        var walletUrl = WebUtility.HtmlDecode(Regex.Match(page, "openid4vp://[^\"<]+").Value);
        Assert.Equal(
            $"{served}/callback",
            new Uri(PathBaseTests.RequestClaims(walletUrl).GetProperty("response_uri").GetString()!).AbsolutePath);
    }

    [Theory]
    [MemberData(nameof(Groups))]
    public async Task TheCrossDeviceCallback_RedirectsToAReturnPageTheHostServes(string? group, string? prefix, string served)
    {
        // Made in the store rather than by /start, whose mock wallet would answer the session before the decline does.
        await using var host = new SameDeviceHost(routeGroup: group, routePrefix: prefix);
        var session = await host.CreateCrossDeviceSessionAsync();

        await DeclineAndFollowAsync(host, $"{served}/callback", session.Request.State!, served);
    }

    [Theory]
    [MemberData(nameof(Groups))]
    public async Task TheSameDeviceRequestAndItsCallback_HandOutAddressesTheHostServes(
        string? group, string? prefix, string served)
    {
        await using var host = new SameDeviceHost(routeGroup: group, routePrefix: prefix);

        var claims = await StartSameDeviceAsync(host, served);

        var responseUri = new Uri(claims.GetProperty("response_uri").GetString()!);
        Assert.Equal($"{served}/callback/same-device", responseUri.AbsolutePath);
        await DeclineAndFollowAsync(host, responseUri.AbsolutePath, claims.GetProperty("state").GetString()!, served);
    }

    [Fact]
    public async Task ARequestWithATrailingSlash_IsAnsweredUnderTheSamePrefix()
    {
        // Routing matches /start/ as /start, so the slash must not count as a segment of the route's own.
        await using var host = new SameDeviceHost(routeGroup: "/g");

        var page = await host.Client.GetStringAsync("/g/verify/start/");

        HandedOutAddresses.StreamUrlIsUnder("/g/verify", page);
    }

    [Fact]
    public async Task AGroupParameterValueThatIsNotPlain_IsRefused()
    {
        await using var host = new SameDeviceHost(routeGroup: "/t/{tenant}");

        var page = await host.Client.GetAsync("/t/a%20b/verify/start");

        Assert.Equal(HttpStatusCode.BadRequest, page.StatusCode);
    }
}
