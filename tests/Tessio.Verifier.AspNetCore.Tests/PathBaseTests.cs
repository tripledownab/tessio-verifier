using System.Net;
using System.Text;
using System.Text.Json;
using System.Web;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Tessio.Verifier.AspNetCore.Tests;

/// <summary>
/// A host mounted under a path base, as <c>app.UsePathBase("/x")</c> or a reverse proxy sets it: every URI the
/// routes hand a wallet or a browser has to carry it. Without it the URI names an address the host does not serve.
/// </summary>
public sealed class PathBaseTests
{
    private const string PathBase = "/x";

    private static Task<HttpContext> SendAsync(SameDeviceHost host, string method, string path, string contentType, byte[] body) =>
        SendUnderAsync(host, PathBase, method, path, contentType, body);

    private static async Task<HttpContext> SendUnderAsync(
        SameDeviceHost host, string pathBase, string method, string path, string contentType, byte[] body)
    {
        var server = (TestServer)host.Services.GetRequiredService<IServer>();
        return await server.SendAsync(context =>
        {
            context.Request.Method = method;
            // The value as the server holds it, already decoded: a string would be decoded once more on the way in,
            // and a value holding "%20" would then never be tried.
            context.Request.PathBase = new PathString(pathBase);
            context.Request.Path = path;
            context.Request.ContentType = contentType;
            context.Request.Body = new MemoryStream(body);
        });
    }

    private static async Task<JsonElement> JsonOf(HttpContext answered) =>
        (await JsonDocument.ParseAsync(answered.Response.Body)).RootElement.Clone();

    private static async Task<string> TextOf(HttpContext answered) =>
        await new StreamReader(answered.Response.Body).ReadToEndAsync();

    /// <summary>The claims of the unsigned demo request object inside <paramref name="walletUrl"/>.</summary>
    private static JsonElement RequestClaims(string walletUrl)
    {
        var requestObject = HttpUtility.ParseQueryString(new Uri(walletUrl).Query)["request"]!;
        using var claims = JsonDocument.Parse(WebEncoders.Base64UrlDecode(requestObject.Split('.')[1]));
        return claims.RootElement.Clone();
    }

    private static async Task<JsonElement> StartSameDeviceAsync(SameDeviceHost host)
    {
        var started = await SendAsync(host, "POST", "/verify/same-device", "application/json", "{}"u8.ToArray());
        Assert.Equal(StatusCodes.Status200OK, started.Response.StatusCode);
        return RequestClaims((await JsonOf(started)).GetProperty("walletUrl").GetString()!);
    }

    [Fact]
    public async Task TheResponseUriAWalletIsGiven_CarriesThePathBase()
    {
        await using var host = new SameDeviceHost();

        var claims = await StartSameDeviceAsync(host);

        Assert.Equal(
            $"{PathBase}/verify/callback/same-device",
            new Uri(claims.GetProperty("response_uri").GetString()!).AbsolutePath);
    }

    [Fact]
    public async Task TheRedirectUriAWalletIsAnsweredWith_CarriesThePathBase()
    {
        await using var host = new SameDeviceHost();
        var claims = await StartSameDeviceAsync(host);
        var declined = Encoding.UTF8.GetBytes(
            $"error=access_denied&state={Uri.EscapeDataString(claims.GetProperty("state").GetString()!)}");

        var answered = await SendAsync(
            host, "POST", "/verify/callback/same-device", "application/x-www-form-urlencoded", declined);

        Assert.Equal(StatusCodes.Status200OK, answered.Response.StatusCode);
        var redirect = new Uri((await JsonOf(answered)).GetProperty("redirect_uri").GetString()!);
        Assert.StartsWith($"{PathBase}/verify/", redirect.AbsolutePath, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheStartPage_HandsTheBrowserAndTheWalletAddressesUnderThePathBase()
    {
        await using var host = new SameDeviceHost();

        var page = await TextOf(await SendAsync(host, "GET", "/verify/start", "", []));

        // The script's stream and same-device URLs and the status link, then the wallet's response_uri inside
        // the request the page shows.
        Assert.Contains($"\"streamUrl\":\"{PathBase}/verify/", page, StringComparison.Ordinal);
        Assert.Contains($"href=\"{PathBase}/verify/", page, StringComparison.Ordinal);
        Assert.DoesNotContain("\"/verify/", page, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"/verify/", page, StringComparison.Ordinal);
        var walletUrl = WebUtility.HtmlDecode(
            System.Text.RegularExpressions.Regex.Match(page, "openid4vp://[^\"<]+").Value);
        Assert.Equal(
            $"{PathBase}/verify/callback",
            new Uri(RequestClaims(walletUrl).GetProperty("response_uri").GetString()!).AbsolutePath);
    }

    // A path base can come from a forwarded header. Each of these would put a wrong address in front of a wallet or
    // a browser: another site, a URI that is not one, a path collapsed in one place and kept in another. The values
    // with "%" are what X-Forwarded-Prefix: /%2520 and the like leave once decoded.
    public static TheoryData<string, string, string, string> RefusedPathBases()
    {
        var data = new TheoryData<string, string, string, string>();
        foreach (var pathBase in new[]
        {
            "//evil.example", "/x//y", "/x//", "/a b", "/é", "/x/../..", "/x/./y",
            "/%20", "/%2E%2E", "/a/%2E%2E", "/%3C", "/%2F%2Fevil.example",
        })
        {
            data.Add(pathBase, "GET", "/verify/start", "");
            data.Add(pathBase, "POST", "/verify/same-device", "application/json");
            data.Add(pathBase, "POST", "/verify/callback", "application/x-www-form-urlencoded");
            data.Add(pathBase, "POST", "/verify/callback/same-device", "application/x-www-form-urlencoded");
            data.Add(pathBase, "GET", "/verify/any-session/return", "");
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(RefusedPathBases))]
    public async Task APathBaseThatIsNotPlainSegments_IsRefusedBeforeAnythingIsBuilt(
        string pathBase, string method, string path, string contentType)
    {
        await using var host = new SameDeviceHost();
        var body = contentType.EndsWith("json", StringComparison.Ordinal) ? "{}"u8.ToArray()
            : contentType.Length > 0 ? "state=s"u8.ToArray()
            : [];

        var answered = await SendUnderAsync(host, pathBase, method, path, contentType, body);

        Assert.Equal(StatusCodes.Status400BadRequest, answered.Response.StatusCode);
        Assert.False(answered.Response.Headers.ContainsKey("Set-Cookie"));
        var text = await TextOf(answered);
        Assert.DoesNotContain(pathBase, text, StringComparison.Ordinal);
        if (path.Contains("/callback", StringComparison.Ordinal))
        {
            // The callback answers an unknown state 400 too, so the reason is what shows the path base was refused.
            Assert.Contains("path base", text, StringComparison.Ordinal);
        }
    }

    // One trailing slash is what a proxy sending X-Forwarded-Prefix: / or /x/ leaves. It is dropped, not refused.
    [Theory]
    [InlineData("/a/b-c_d.e~f", "/a/b-c_d.e~f")]
    [InlineData("/!$&'()*+,;=:@", "/!$&'()*+,;=:@")]
    [InlineData("/x/", "/x")]
    [InlineData("/", "")]
    public async Task APathBaseOfPlainSegments_IsCarried(string pathBase, string carried)
    {
        await using var host = new SameDeviceHost();

        var started = await SendUnderAsync(host, pathBase, "POST", "/verify/same-device", "application/json", "{}"u8.ToArray());

        Assert.Equal(StatusCodes.Status200OK, started.Response.StatusCode);
        var claims = RequestClaims((await JsonOf(started)).GetProperty("walletUrl").GetString()!);
        Assert.Equal(
            $"{carried}/verify/callback/same-device",
            new Uri(claims.GetProperty("response_uri").GetString()!).AbsolutePath);
    }

    [Theory]
    [InlineData("/", "")]
    [InlineData("/x/", "/x")]
    [InlineData("", "")]
    public void UnderAnEmptyPrefix_ATrailingSlashIsDropped_SoNoAddressStartsWithTwo(string pathBase, string expected)
    {
        var context = new DefaultHttpContext();
        context.Request.PathBase = new PathString(pathBase);

        Assert.True(new RoutePrefix("").TryFor(context.Request, out var publicPrefix));
        Assert.Equal(expected, publicPrefix);
    }

    [Fact]
    public async Task MappedAtTheRoot_UnderAPathBaseOfSlash_NoAddressStartsWithTwoSlashes()
    {
        // "/" as the prefix normalises to an empty one, the case where a kept trailing slash would show. The path base
        // is set directly, as a forwarded "X-Forwarded-Prefix: /" leaves it.
        using var host = new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services => services.AddRouting().AddTessioVerifier(_ => { }))
                .Configure(app => app
                    .Use((context, next) =>
                    {
                        context.Request.PathBase = new PathString("/");
                        return next(context);
                    })
                    .UseRouting()
                    .UseEndpoints(e => e.MapTessioVerifier("/"))))
            .Start();

        var page = await host.GetTestClient().GetStringAsync("/start");

        Assert.Contains("\"streamUrl\":\"/", page, StringComparison.Ordinal);
        Assert.DoesNotContain("\"streamUrl\":\"//", page, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"//", page, StringComparison.Ordinal);
    }

    [Fact]
    public void AConfiguredPrefixWithATrailingSlash_IsMappedWithoutIt()
    {
        var context = new DefaultHttpContext();
        context.Request.PathBase = new PathString("/x");
        var prefix = new RoutePrefix("/verify/");

        Assert.Equal("/verify", prefix.Template);
        Assert.True(prefix.TryFor(context.Request, out var publicPrefix));
        Assert.Equal("/x/verify", publicPrefix);
    }

    // The configured prefix is written into every address as the path base is, so it is held to the same rule.
    [Theory]
    [InlineData("/my verify")]
    [InlineData("/v%41")]
    [InlineData("/v/../w")]
    [InlineData("/a//b")]
    [InlineData("/t/{tenant}")]
    [InlineData(null)]
    public void AConfiguredPrefixThatIsNotPlainSegments_IsRefusedWhenTheRoutesAreMapped(string? routePrefix)
    {
        var mapping = new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services => services
                    .AddRouting()
                    .AddTessioVerifier(options => options.RoutePrefix = routePrefix!))
                .Configure(app => app.UseRouting().UseEndpoints(e => e.MapTessioVerifier())));

        // An ArgumentException names what was refused: the rule's own message, or the option left null.
        var refused = Assert.ThrowsAny<ArgumentException>(() => mapping.Start());
        Assert.True(
            refused.Message.Contains("route prefix", StringComparison.Ordinal)
                || refused.ParamName == nameof(VerifierOptions.RoutePrefix),
            refused.Message);
    }

    [Fact]
    public async Task TheReturnPage_StreamsAndRedeemsUnderThePathBase()
    {
        await using var host = new SameDeviceHost();
        var session = await host.CreateCrossDeviceSessionAsync();

        var page = await TextOf(await SendAsync(
            host, "GET", $"/verify/{Uri.EscapeDataString(session.SessionId)}/return", "", []));

        Assert.Contains($"\"streamUrl\":\"{PathBase}/verify/", page, StringComparison.Ordinal);
        Assert.Contains($"\"redeemUrl\":\"{PathBase}/verify/", page, StringComparison.Ordinal);
    }
}
