using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Tessio.Verifier.OpenId4Vp;

/// <summary>
/// Builds EU Age Verification authorization requests: DCQL in plain query parameters, no request object.
/// </summary>
/// <remarks>
/// <para>
/// Not a relaxed <see cref="SignedPresentationRequestBuilder"/>. That one always produces a JAR and
/// delivers it as <c>request</c> or <c>request_uri</c>; this one produces no request object at all. Two
/// implementations rather than a flag, because a flag on a signing builder is one misconfiguration away
/// from silently disabling signing on the profile that depends on it.
/// </para>
/// <para>
/// Why the profile drops JAR, since it reads like a weakening: JAR's integrity protection depends on a
/// trust list of relying parties. The AV solution has none, so an attacker can obtain a valid certificate
/// and substitute their own signed request. Signing would look like protection while providing none.
/// Integrity rests on TLS and the Web PKI instead.
/// </para>
/// </remarks>
// SPEC: EU AV Profile, Annex A A.6, from eu-digital-identity-wallet/av-doc-technical-specification,
// docs/annexes/annex-A/annex-A-av-profile.md. A.6 settles delivery: "The request and request_uri parameters MUST NOT
// be used". The A.11 worked example illustrates it and says of itself that it is non-normative: where an
// example and a normative reference diverge the normative reference prevails.
public sealed class AvPresentationRequestBuilder : IAvPresentationRequestBuilder
{
    private readonly AvPresentationRequestBuilderOptions _options;
    private readonly TimeProvider _clock;

    /// <summary>Creates a builder from the supplied options.</summary>
    public AvPresentationRequestBuilder(AvPresentationRequestBuilderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _clock = options.Clock ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public Task<AvPresentationRequest> BuildAsync(
        PresentationRequestOptions options, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        // Refuse rather than correct. Silently rewriting either of these would hand the app a request
        // shaped for a different profile and turn a config mistake into a wallet-side failure with no
        // local symptom.
        if (options.ResponseMode is not ResponseMode.DirectPost)
        {
            throw new InvalidOperationException(
                $"The AV Profile requires response_mode=direct_post; got {options.ResponseMode}. It has no " +
                "encrypted response mode, so direct_post.jwt cannot be delivered under it.");
        }

        // SPEC: OpenID4VP 1.0 §5.9.3, the redirect_uri prefix: "All Verifier metadata parameters MUST be passed using
        // the client_metadata parameter". §5.1: vp_formats_supported is "REQUIRED when not available to the
        // Wallet via another mechanism". A.6 says nothing about client_metadata. A.11's example omits it, but an
        // example is one request, not the rule, so the request carries it.
        // SPEC: A.6 — "This transport is for ISO mDoc format attestations only."
        var requested = FormatsRequested(options.DcqlQueryJson);
        if (requested is not [Dcql.MdocFormat])
        {
            throw new InvalidOperationException(
                "The AV Profile's OpenID4VP transport is for mso_mdoc only (Annex A, A.6); the DCQL query "
                + (requested.Count == 0 ? "names no readable credential format." : $"asks for {string.Join(", ", requested)}."));
        }

        var clientMetadata = options.ClientMetadataJson is null
            ? ClientMetadata.Build(Dcql.MdocFormat)
            : Checked(options.ClientMetadataJson);

        // The query string below carries a fixed set of parameters, so a verifier_info value would be dropped
        // without a word. Refused instead.
        if (options.VerifierInfoJson is not null)
        {
            throw new InvalidOperationException(
                "The AV Profile request carries no verifier_info. Leave VerifierInfoJson null. Send a request that needs "
                + "it through another builder.");
        }

        // The same for transaction_data: dropped, it would leave a binding the wallet never saw and the verifier then
        // expects or never checks.
        if (options.TransactionDataJson is not null)
        {
            throw new InvalidOperationException(
                "The AV Profile request carries no transaction_data. Leave TransactionDataJson null. Send a request that "
                + "needs it through another builder.");
        }

        // SPEC: A.6 — "The client identifier scheme MUST be redirect_uri followed by the response_uri".
        // Checked rather than constructed here: the caller owns client_id, and a builder quietly rewriting
        // it would hide a caller that disagrees with itself about who the verifier is.
        var expectedClientId = $"redirect_uri:{options.ResponseUri}";
        if (!string.Equals(options.ClientId, expectedClientId, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"The AV Profile requires client_id '{expectedClientId}' (the redirect_uri scheme followed " +
                $"by the response_uri); got '{options.ClientId}'.");
        }

        var now = _clock.GetUtcNow();
        var expiresAt = now + (options.RequestLifetime ?? _options.DefaultRequestLifetime);

        // Values come from the one place that already knows how to render them, so the two builders cannot
        // drift on response_mode or on how a DCQL string becomes JSON. The JWT-only claims it adds (iat,
        // exp, aud) are dropped below: they are request-object claims, and there is no request object.
        var claims = RequestObjectClaims.Build(options, now, expiresAt);

        var query = new StringBuilder()
            .Append("response_type=").Append(Uri.EscapeDataString(Claim(claims, "response_type")))
            .Append("&response_mode=").Append(Uri.EscapeDataString(Claim(claims, "response_mode")))
            .Append("&client_id=").Append(Uri.EscapeDataString(Claim(claims, "client_id")))
            .Append("&response_uri=").Append(Uri.EscapeDataString(Claim(claims, "response_uri")))
            .Append("&dcql_query=").Append(Uri.EscapeDataString(claims["dcql_query"]!.ToJsonString()))
            .Append("&client_metadata=").Append(Uri.EscapeDataString(clientMetadata))
            .Append("&nonce=").Append(Uri.EscapeDataString(Claim(claims, "nonce")));

        if (options.State is not null)
        {
            query.Append("&state=").Append(Uri.EscapeDataString(options.State));
        }

        return Task.FromResult(new AvPresentationRequest
        {
            ClientId = options.ClientId,
            Nonce = options.Nonce,
            State = options.State,
            AuthorizationRequestUri = new Uri($"{_options.AuthorizationEndpoint}?{query}"),
            ExpiresAt = expiresAt,
        });
    }

    /// <summary>The distinct credential formats the DCQL query asks for; empty when it cannot be read.</summary>
    private static List<string> FormatsRequested(string dcqlQueryJson)
    {
        try
        {
            return JsonNode.Parse(dcqlQueryJson)?["credentials"]?.AsArray()
                .Select(c => c?["format"]?.GetValue<string>() ?? "")
                .Distinct(StringComparer.Ordinal).ToList() ?? [];
        }
        catch (Exception e) when (e is JsonException or ArgumentException or InvalidOperationException)
        {
            return [];
        }
    }

    /// <summary>
    /// A caller's client_metadata, refused unless vp_formats_supported names mso_mdoc alone with an object value
    /// (OpenID4VP 1.0 Appendix B.2.2: "the value MUST be an object") and unless it carries no jwks and no
    /// encryption values. OpenID4VP also allows jwks for a key the wallet needs to build a presentation; this
    /// profile's request uses none. Its direct_post response is not encrypted either, so neither belongs here.
    /// </summary>
    private static string Checked(string clientMetadataJson)
    {
        JsonObject? metadata;
        try
        {
            // client_metadata is a few levels deep. One deeper than this is refused here, rather than handed out and
            // then refused by the verifier, which reads it back inside a document of its own.
            metadata = JsonNode.Parse(clientMetadataJson, documentOptions: new JsonDocumentOptions { MaxDepth = 16 }) as JsonObject;
            _ = metadata?.Count; // reads every member, so a duplicated one fails here rather than later
        }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
            metadata = null;
        }

        if (metadata?["vp_formats_supported"] is not JsonObject formats
            || formats.Count != 1 || formats[Dcql.MdocFormat] is not JsonObject)
        {
            throw new InvalidOperationException(
                "client_metadata must be a JSON object whose vp_formats_supported names mso_mdoc alone, with an "
                + "object value (OpenID4VP 1.0 §5.1, Appendix B.2.2). Leave ClientMetadataJson null for the library's.");
        }

        if (metadata.ContainsKey("jwks") || metadata.ContainsKey("encrypted_response_enc_values_supported"))
        {
            throw new InvalidOperationException(
                "The AV Profile request uses no verifier key and its direct_post response is not encrypted, so "
                + "client_metadata carries no jwks and no encrypted_response_enc_values_supported.");
        }

        return clientMetadataJson;
    }

    private static string Claim(JsonObject claims, string name) =>
        claims[name]?.GetValue<string>()
        ?? throw new InvalidOperationException($"The request object claims are missing '{name}'.");
}
