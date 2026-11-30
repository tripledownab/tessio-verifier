using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Tessio.Verifier.AspNetCore.Tests;

/// <summary>
/// <see cref="VerifierOptions.ReturnRedirect"/>: which processed wallet responses carry a <c>redirect_uri</c>.
/// HAIP 1.0 section 5.1 requires it in the same-device flow whatever the option says, so most of these tests
/// are about the same-device answers <see cref="ReturnRedirect.SameDeviceOnly"/> must not lose.
/// </summary>
public sealed class ReturnRedirectTests
{
    private static async Task<bool> CarriesRedirect(HttpResponseMessage callback)
    {
        Assert.Equal(HttpStatusCode.OK, callback.StatusCode);
        return (await callback.Content.ReadFromJsonAsync<JsonElement>()).TryGetProperty("redirect_uri", out _);
    }

    [Fact]
    public async Task ByDefault_ACrossDeviceResponse_IsRedirected()
    {
        await using var host = new SameDeviceHost();
        var session = await host.CreateCrossDeviceSessionAsync();

        Assert.True(await CarriesRedirect(await host.PresentAsync(session.Request.State!, session.Request.Nonce)));
    }

    [Fact]
    public async Task SameDeviceOnly_AnswersACrossDeviceResponse_WithoutOne_AndStillCompletesIt()
    {
        await using var host = new SameDeviceHost(returnRedirect: ReturnRedirect.SameDeviceOnly);
        var session = await host.CreateCrossDeviceSessionAsync();

        Assert.False(await CarriesRedirect(await host.PresentAsync(session.Request.State!, session.Request.Nonce)));
        var after = await host.SessionAsync(session.SessionId);
        Assert.Equal(VerificationSessionStatus.Completed, after.Status);
        Assert.True(after.Result!.IsValid);
    }

    [Fact]
    public async Task SameDeviceOnly_StillRedirectsASameDevicePresentation_WhoseCodeThenRedeems()
    {
        await using var host = new SameDeviceHost(returnRedirect: ReturnRedirect.SameDeviceOnly);
        var started = await host.StartSameDeviceAsync();

        var (_, sessionId, code) = await SameDeviceHost.RedirectOf(await host.PresentAsync(started));

        Assert.Equal("redeemed", await host.RedeemAsync(sessionId, code, started.Cookie));
    }

    [Fact]
    public async Task SameDeviceOnly_ReadsTheFlowFromTheStoredRequest_NotThePathThePostArrivedOn()
    {
        // A same-device request's answer posted to the cross-device path: the hold reads the stored request, so
        // the answer is held and its code can only reach the browser through the redirect.
        await using var host = new SameDeviceHost(returnRedirect: ReturnRedirect.SameDeviceOnly);
        var started = await host.StartSameDeviceAsync();

        Assert.True(await CarriesRedirect(await host.PresentAsync(started.State, started.Nonce, "/verify/callback")));
    }

    [Fact]
    public async Task SameDeviceOnly_StillRedirectsASameDeviceWalletError()
    {
        // Nothing is held, so no response code says this is same-device, and it is posted to the cross-device path,
        // so the path does not either: the stored request has to.
        await using var host = new SameDeviceHost(returnRedirect: ReturnRedirect.SameDeviceOnly);
        var started = await host.StartSameDeviceAsync();

        var declined = await host.Client.PostAsync("/verify/callback",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["error"] = "access_denied",
                ["state"] = started.State,
            }));

        Assert.True(await CarriesRedirect(declined));
    }

    [Fact]
    public async Task SameDeviceOnly_StillRedirectsAHeldPresentation_WhoseRequestLostTheMark()
    {
        // The store bound the session, so the presentation is held, but the request does not say same-device. The
        // held code reaches the browser only through the redirect, so the hold alone has to keep it.
        await using var host = new SameDeviceHost(returnRedirect: ReturnRedirect.SameDeviceOnly);
        var store = host.Services.GetRequiredService<InMemorySessionStore>();
        var options = host.Services.GetRequiredService<IOptions<VerifierOptions>>().Value;
        var session = await store.CreateBoundAsync(
            DemoRequestOptionsFactory.Create(options, new Uri("http://localhost/verify/callback")),
            SameDeviceSecrets.Hash(SameDeviceSecrets.NewSecret()));

        Assert.True(await CarriesRedirect(await host.PresentAsync(session.Request.State!, session.Request.Nonce)));
        Assert.Equal(VerificationSessionStatus.Pending, (await host.SessionAsync(session.SessionId)).Status);
    }

    [Theory]
    [InlineData(true)] // the wallet declines
    [InlineData(false)] // the wallet presents for another nonce, so verification fails
    public async Task SameDeviceOnly_StillRedirectsARefusal_ForABoundSessionWhoseStoredRequestLostTheMark(bool declined)
    {
        // Nothing is held, so no code says same-device, and the stored request no longer does either. The wallet
        // was given the request the route minted, which names the same-device callback, so that is where it posts.
        await using var host = new SameDeviceHost(returnRedirect: ReturnRedirect.SameDeviceOnly);
        var store = host.Services.GetRequiredService<InMemorySessionStore>();
        var options = host.Services.GetRequiredService<IOptions<VerifierOptions>>().Value;
        var session = await store.CreateBoundAsync(
            DemoRequestOptionsFactory.Create(options, new Uri("http://localhost/verify/callback")),
            SameDeviceSecrets.Hash(SameDeviceSecrets.NewSecret()));

        var answer = declined
            ? await host.Client.PostAsync("/verify/callback/same-device", new FormUrlEncodedContent(
                new Dictionary<string, string> { ["error"] = "access_denied", ["state"] = session.Request.State! }))
            : await host.PresentAsync(session.Request.State!, "another-nonce", "/verify/callback/same-device");

        Assert.True(await CarriesRedirect(answer));
        Assert.Equal(VerificationSessionStatus.Completed, (await host.SessionAsync(session.SessionId)).Status);
    }

    [Fact]
    public async Task AValueSetOutsideTheEnumAfterMapping_FailsBeforeTheSessionIsTouched()
    {
        // The options object is mutable after startup. The callback reads the setting before it processes anything,
        // so the failure cannot leave a completed session behind a 500.
        await using var host = new SameDeviceHost();
        var session = await host.CreateCrossDeviceSessionAsync();
        host.Services.GetRequiredService<IOptions<VerifierOptions>>().Value.ReturnRedirect = (ReturnRedirect)7;

        await Assert.ThrowsAsync<InvalidOperationException>(() => host.PresentAsync(session.Request.State!, session.Request.Nonce));

        Assert.Equal(VerificationSessionStatus.Pending, (await host.SessionAsync(session.SessionId)).Status);
    }

    [Fact]
    public void AValueOutsideTheEnum_IsRefusedWhenTheEndpointsAreMapped()
    {
        var thrown = Assert.Throws<InvalidOperationException>(() => new SameDeviceHost(returnRedirect: (ReturnRedirect)7));

        Assert.Contains("ReturnRedirect", thrown.Message, StringComparison.Ordinal);
    }
}
