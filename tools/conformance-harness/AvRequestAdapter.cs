using Tessio.Verifier.OpenId4Vp;

namespace Tessio.Verifier.ConformanceHarness;

/// <summary>
/// Serves EU Age Verification requests through the endpoints that take an <see cref="IPresentationRequestBuilder"/>:
/// <see cref="AvPresentationRequestBuilder"/> builds the request and this carries it in the
/// <see cref="PresentationRequest.ByValue"/> shape a host keeps for that profile, with no request object.
/// </summary>
/// <remarks>
/// Everything passes through unchanged. The builder refuses a client identifier other than redirect_uri followed
/// by the response_uri or client_metadata carrying an encryption key, rather than having either rewritten. The
/// client identifier is fixed at startup to the start page's response_uri, so a same-device request, which mints
/// another, is refused under this profile; the suite never makes one.
/// </remarks>
internal sealed class AvRequestAdapter(IAvPresentationRequestBuilder builder) : IPresentationRequestBuilder
{
    public async Task<PresentationRequest> BuildAsync(PresentationRequestOptions options, CancellationToken ct = default)
    {
        var built = await builder.BuildAsync(options, ct).ConfigureAwait(false);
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
