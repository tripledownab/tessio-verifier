using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Tessio.Verifier.AspNetCore;

/// <summary>
/// The wallet's <c>response_uri</c>, <c>POST {prefix}/callback</c> and its same-device twin: reading the form,
/// handing it to <see cref="WalletCallbackProcessor"/>, and answering the wallet with a status and, unless
/// <see cref="VerifierOptions.ReturnRedirect"/> drops it for a cross-device session, a <c>redirect_uri</c>.
/// </summary>
internal static class WalletCallbackEndpoint
{
    /// <summary>
    /// The callback path under the route prefix for a cross-device request, the start page's own. A
    /// same-device request names <see cref="SameDeviceRequests.CallbackPath"/> instead.
    /// </summary>
    public const string CallbackPath = "/callback";

    public static async Task HandleAsync(HttpContext http, RoutePrefix prefix, JsonSerializerOptions serializerOptions)
    {
        // Before anything is processed: the answer's redirect_uri is built from this origin, and a response
        // processed for a request the endpoint then cannot answer would leave the session changed and the wallet
        // with an error.
        if (!RequestOrigin.TryGet(http.Request, out var origin))
        {
            await RefuseAsync(http, "The request's host does not make a URI.", serializerOptions).ConfigureAwait(false);
            return;
        }

        if (!prefix.TryFor(http.Request, out var publicPrefix))
        {
            await RefuseAsync(http, "The request's path base does not make a URI.", serializerOptions).ConfigureAwait(false);
            return;
        }

        // Read before processing for the same reason: an option the endpoint cannot act on must throw while the
        // session is still untouched.
        var redirectCrossDevice = RedirectsCrossDevice(http);

        // SPEC: OpenID4VP 1.0 §8.2 — wallets POST application/x-www-form-urlencoded to response_uri. Only that
        // type reaches the form reader: HasFormContentType also admits multipart, which the response parser refuses
        // anyway, so reading one would only expose the multipart reader to any caller.
        if (!IsUrlEncodedForm(http.Request))
        {
            await RefuseAsync(http, "Expected an application/x-www-form-urlencoded wallet response.", serializerOptions)
                .ConfigureAwait(false);
            return;
        }

        IFormCollection form;
        try
        {
            form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception e) when (e is InvalidDataException or NotSupportedException)
        {
            // The form reader refuses a body it cannot decode: InvalidDataException for a NUL in a name or value,
            // NotSupportedException for a charset .NET disables (UTF-7). Only the framework's read runs inside this
            // try, so either is the caller's input, answered as a bad request.
            await RefuseAsync(http, "The wallet response form could not be read.", serializerOptions).ConfigureAwait(false);
            return;
        }

        var response = new Tessio.Verifier.OpenId4Vp.WalletResponseData
        {
            ContentType = http.Request.ContentType ?? "application/x-www-form-urlencoded",
            Form = form.ToDictionary(
                static f => f.Key,
                static f => (IReadOnlyList<string>)f.Value.Where(v => v is not null).Cast<string>().ToArray(),
                StringComparer.Ordinal),
            Body = ReadOnlyMemory<byte>.Empty,
        };

        var processor = http.RequestServices.GetRequiredService<WalletCallbackProcessor>();
        var result = await processor.ProcessAsync(response, http.RequestAborted).ConfigureAwait(false);

        (http.Response.StatusCode, var error) = result.Outcome switch
        {
            CallbackOutcome.Completed => (StatusCodes.Status200OK, (string?)null),
            // Verified and waiting for its browser: processed, as far as the wallet is concerned.
            CallbackOutcome.Held => (StatusCodes.Status200OK, null),
            // SPEC: OpenID4VP 1.0 section 8.2: a processed Authorization Error Response is answered 200 too.
            CallbackOutcome.WalletError => (StatusCodes.Status200OK, null),
            CallbackOutcome.UnknownSession => (StatusCodes.Status400BadRequest, "unknown_session"),
            CallbackOutcome.SessionNotPending => (StatusCodes.Status409Conflict, "session_not_pending"),
            // The response may be perfectly well formed. It is the stored session that cannot be checked
            // against, so this is a conflict with the session's state rather than a bad request.
            CallbackOutcome.SessionNotVerifiable => (StatusCodes.Status409Conflict, "session_not_verifiable"),
            // The response was read and checked, and the credential failed. The session stays open for another
            // response (VerifierOptions.CompleteOnlyOnValidResponse), so the wallet is told the answer was refused.
            CallbackOutcome.PresentationRejected => (StatusCodes.Status400BadRequest, "invalid_response"),
            _ => (StatusCodes.Status400BadRequest, "invalid_response"),
        };

        // A same-device session is always answered with one, as HAIP 1.0 section 5.1 requires. It counts as
        // same-device by its stored request, a held code (both in CallbackResult.SameDevice) or the path the wallet
        // posted to. The path can only add a redirect, never remove one, so trusting it here is safe where trusting
        // it for the hold would not be. It covers the session the store bound whose stored request lost its mark:
        // nothing else tells the endpoint about that binding when the response is refused.
        var redirect = result.SameDevice || SameDeviceRequests.IsCallbackPath(http.Request.Path) || redirectCrossDevice;
        object answer = error is not null ? new { error }
            : redirect ? new { redirect_uri = RedirectUri(origin, publicPrefix, result) }
            : new { };
        await http.Response.WriteAsJsonAsync(answer, serializerOptions, http.RequestAborted).ConfigureAwait(false);
    }

    /// <summary>
    /// Whether a cross-device response is answered with a <c>redirect_uri</c>: unless the host chose
    /// <see cref="ReturnRedirect.SameDeviceOnly"/>, which OpenID4VP 1.0 section 8.2 allows there.
    /// </summary>
    private static bool RedirectsCrossDevice(HttpContext http) =>
        http.RequestServices.GetRequiredService<Microsoft.Extensions.Options.IOptions<VerifierOptions>>().Value
            .ReturnRedirect switch
        {
            ReturnRedirect.Always => true,
            ReturnRedirect.SameDeviceOnly => false,
            // MapTessioVerifier refuses any other value at startup, so reaching here means the options changed since.
            var other => throw new InvalidOperationException($"VerifierOptions.ReturnRedirect is {(int)other}, which is not a ReturnRedirect value."),
        };

    /// <summary>
    /// Where the wallet sends the user after a processed response: the session's return page, with a response
    /// code in the fragment.
    /// </summary>
    /// <remarks>
    /// <para>
    /// SPEC: HAIP 1.0 section 5.1 requires this response to carry <c>redirect_uri</c> for the same-device
    /// flow. OpenID4VP 1.0 section 8.2: "The Verifier MUST include a fresh, cryptographically random value in
    /// the URL", which "can be added as a path component, as a fragment or as a parameter". A fragment, so
    /// the code never reaches a server log or a Referer header.
    /// </para>
    /// <para>
    /// EVERY ONE CARRIES A CODE. Only the code for a held same-device presentation can be redeemed. The
    /// others are fresh and stored nowhere, so the browser lands on the return page, whose redemption finds
    /// nothing and shows the session as it stands. Under the default <see cref="ReturnRedirect.Always"/> a
    /// wallet gets the same shape of answer in both flows. <see cref="ReturnRedirect.SameDeviceOnly"/> gives
    /// up that sameness: a cross-device response is answered with an empty object.
    /// </para>
    /// </remarks>
    private static string RedirectUri(string origin, string publicPrefix, CallbackResult result) =>
        $"{origin}{publicPrefix}/{Uri.EscapeDataString(result.SessionId!)}/return"
        + $"#response_code={result.ResponseCode ?? SameDeviceSecrets.NewSecret()}";

    private static bool IsUrlEncodedForm(HttpRequest request) =>
        Microsoft.Net.Http.Headers.MediaTypeHeaderValue.TryParse(request.ContentType, out var type)
        && type.MediaType.Equals("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase);

    /// <summary>A body that is not a wallet response form the endpoint can read: 400 <c>invalid_request</c>.</summary>
    private static Task RefuseAsync(HttpContext http, string message, JsonSerializerOptions serializerOptions)
    {
        http.Response.StatusCode = StatusCodes.Status400BadRequest;
        return http.Response.WriteAsJsonAsync(new { error = "invalid_request", message }, serializerOptions, http.RequestAborted);
    }
}
