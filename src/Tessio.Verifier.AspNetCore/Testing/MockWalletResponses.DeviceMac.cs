// What belongs in this file: mdoc answers that authenticate with deviceMac, for a host's tests of what it does with
// one (a host recording which device authentication verified, say) as much as for this repository's own.
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Tessio.Verifier.Core.Mdoc;
using Tessio.Verifier.OpenId4Vp;

namespace Tessio.Verifier.AspNetCore.Testing;

public sealed partial class MockWalletResponses
{
    /// <summary>
    /// An encrypted <c>direct_post.jwt</c> answer to a redirect session whose mdoc authenticates with deviceMac,
    /// keyed to the encryption key the session's request published, as a wallet would key it.
    /// </summary>
    public WalletResponseData CreateEncryptedMdocMacResponse(
        VerificationSession session, string docType = EuAgeVerificationDocType, string? mdocNamespace = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        var recipientJwkJson = RequestParameters.TryGetEncryptionJwkJson(session.Request)
            ?? throw new InvalidOperationException("The session published no encryption key, so a deviceMac has no reader key.");
        var transcript = SessionTranscriptBuilder.Build(
            session.Request.ClientId,
            session.Request.Nonce,
            RequestParameters.TryGetEncryptionKeyThumbprint(session.Request),
            RequestParameters.TryGetResponseUri(session.Request)
                ?? throw new InvalidOperationException("The session's request carries no response_uri."));
        var deviceResponse = _mdocIssuer.IssueDeviceResponseOverTranscript(
            ["age_over_18"], docType, mdocNamespace ?? docType, transcript, macReaderKey: ReaderKeyOf(recipientJwkJson));

        var payload = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["vp_token"] = new Dictionary<string, string[]> { ["credential"] = [deviceResponse] },
            ["state"] = session.Request.State ?? string.Empty,
        });
        return new WalletResponseData
        {
            ContentType = "application/x-www-form-urlencoded",
            Form = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                ["response"] = new[] { EcdhEsJweEncryptor.Encrypt(payload, recipientJwkJson) },
            },
            Body = ReadOnlyMemory<byte>.Empty,
        };
    }

    /// <summary>
    /// An answer to a Digital Credentials API request whose mdoc authenticates with deviceMac. Keyed to the key the
    /// request published, or to <paramref name="readerKey"/> when given, for a request that published none.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// <paramref name="readerKey"/> is not on P-256, has no public point or carries its private part.
    /// </exception>
    public string CreateDcApiMdocMacResponse(DcApiPresentationRequest request, string origin, ECParameters? readerKey = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        var encrypted = RequestParameters.AsksForEncryptedResponse(request);
        var transcript = SessionTranscriptBuilder.BuildForDcApi(
            origin, request.Nonce, encrypted ? RequestParameters.TryGetEncryptionKeyThumbprint(request) : null);
        var key = (readerKey is { } given ? ReaderPublicKey(given, nameof(readerKey)) : (ECParameters?)null)
            ?? (RequestParameters.TryGetEncryptionJwkJson(request) is { } jwkJson
                ? ReaderKeyOf(jwkJson)
                : throw new InvalidOperationException("The request published no key; pass the reader key to MAC with."));
        var deviceResponse = _mdocIssuer.IssueDeviceResponseOverTranscript(
            ["age_over_18"], EuAgeVerificationDocType, EuAgeVerificationDocType, transcript, macReaderKey: key);
        return DcApiData(request, deviceResponse);
    }

    /// <summary>
    /// Refuses a reader key a wallet could not use: one off P-256, which the MAC derivation needs, one with no public
    /// point and one carrying the reader's private part. Without this the first two fail deep inside the key agreement
    /// and a private one is taken silently. Kept apart from the verifier's own key checks, as the mock's MAC is
    /// (MockMdocIssuer.DeviceMac.cs).
    /// </summary>
    /// <exception cref="ArgumentException">The key is not on P-256, has no public point or carries its private part.</exception>
    private static ECParameters ReaderPublicKey(ECParameters readerKey, string paramName)
    {
        if (!(readerKey.Curve.IsNamed && readerKey.Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value))
        {
            throw new ArgumentException("The reader key must be on P-256.", paramName);
        }

        if (readerKey.Q.X is null || readerKey.Q.Y is null)
        {
            throw new ArgumentException("The reader key has no public point.", paramName);
        }

        return readerKey.D is null
            ? readerKey
            : throw new ArgumentException(
                "Pass the reader's public key. A wallet keys its MAC to it and never holds the reader's private part.", paramName);
    }

    private static ECParameters ReaderKeyOf(string jwkJson)
    {
        var jwk = new JsonWebKey(jwkJson);
        return new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = Base64UrlEncoder.DecodeBytes(jwk.X), Y = Base64UrlEncoder.DecodeBytes(jwk.Y) },
        };
    }
}
