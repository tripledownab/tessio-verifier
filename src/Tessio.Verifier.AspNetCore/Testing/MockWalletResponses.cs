using System.Security.Cryptography.X509Certificates;
using Tessio.Verifier.OpenId4Vp;

namespace Tessio.Verifier.AspNetCore.Testing;

/// <summary>
/// Builds the wallet response for a session the way MOCK mode does, but callable by a consumer.
/// </summary>
/// <remarks>
/// MOCK mode only fires from the built-in <c>/start</c> endpoint. A host that self-drives the protocol
/// (serving its own <c>request_uri</c> and <c>response_uri</c>) cannot reuse it, so it has no way to
/// exercise its own callback in an automated test. This helper closes that gap: it mints a real,
/// signed SD-JWT VC presentation bound to the session and wraps it exactly as a wallet would POST it.
/// Additive to contracts-v0; nothing existing changes.
/// <para>
/// Trust: the presentation is signed by an ephemeral mock issuer. Register
/// <see cref="IssuerCertificate"/> for <see cref="IssuerId"/> on the trust list under test, or
/// verification will correctly reject it as untrusted.
/// </para>
/// </remarks>
public sealed partial class MockWalletResponses : IDisposable
{
    /// <summary>
    /// docType of the EU age-verification attestation, the mdoc-only credential purpose-built for age
    /// checks. It carries <c>age_over_N</c> booleans and no identity attributes.
    /// </summary>
    public const string EuAgeVerificationDocType = "eu.europa.ec.av.1";

    private readonly MockCredentialIssuer _issuer = new();
    private readonly MockMdocIssuer _mdocIssuer = new();

    /// <summary>The mock issuer identifier. Its host matches the certificate SAN.</summary>
    public static string IssuerId => MockCredentialIssuer.Issuer;

    /// <summary>The mock issuer's self-signed certificate, to register as the trust anchor under test.</summary>
    public X509Certificate2 IssuerCertificate => _issuer.Certificate;

    /// <summary>The mdoc IACA root, to register as the trust anchor when verifying an mdoc response.</summary>
    public X509Certificate2 MdocIacaCertificate => _mdocIssuer.IacaCertificate;

    /// <summary>
    /// The mdoc issuer identifier, which is the Document Signer certificate's subject rather than a URL.
    /// This is the value to put on the trust list; the docType is not an issuer.
    /// </summary>
    public string MdocIssuerId => _mdocIssuer.DsCertificate.Subject;

    /// <summary>
    /// Issues an SD-JWT VC presentation bound to the session's nonce, audience and transaction data,
    /// wrapped in the cleartext <c>direct_post</c> form a wallet POSTs to the <c>response_uri</c>.
    /// </summary>
    /// <param name="session">The pending session to answer. Its request supplies nonce, audience and state.</param>
    /// <param name="claims">Claims to disclose. Defaults to <c>age_over_18</c>.</param>
    /// <param name="vct">Credential type. Defaults to the demo VCT.</param>
    /// <param name="audience">
    /// KB-JWT audience. Defaults to the session's <c>client_id</c>, which is what the verifier checks.
    /// </param>
    /// <param name="claimValues">
    /// Values to disclose, by claim name, overriding the sample persona. See the remarks on
    /// <see cref="CreateMdocResponse"/> for why a test needs to choose these.
    /// </param>
    /// <returns>A response ready to hand to a callback endpoint or <c>IWalletResponseVerifier</c>.</returns>
    public WalletResponseData CreateSdJwtResponse(
        VerificationSession session,
        IEnumerable<string>? claims = null,
        string? vct = null,
        string? audience = null,
        IReadOnlyDictionary<string, object>? claimValues = null)
    {
        ArgumentNullException.ThrowIfNull(session);

        var presentation = _issuer.IssuePresentation(
            NamesToDisclose(claims, claimValues),
            vct ?? DemoRequestOptionsFactory.DefaultVct,
            session.Request.Nonce,
            audience ?? session.Request.ClientId,
            RequestParameters.TryGetTransactionData(session.Request),
            claimValues);

        return new WalletResponseData
        {
            ContentType = "application/x-www-form-urlencoded",
            Form = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                ["vp_token"] = new[] { $$"""{"credential":["{{presentation}}"]}""" },
                ["state"] = new[] { session.Request.State ?? string.Empty },
            },
            Body = ReadOnlyMemory<byte>.Empty,
        };
    }

    /// <summary>
    /// The SD-JWT counterpart wrapped as an ENCRYPTED <c>direct_post.jwt</c> response: the form carries a
    /// single <c>response</c> JWE, ECDH-ES direct + A256GCM, encrypted to the key the session advertised.
    /// </summary>
    /// <remarks>
    /// This exists because <see cref="CreateSdJwtResponse"/> is cleartext, so a host that only used it
    /// never exercised the decryption path a real HAIP wallet forces. The verifier resolves its
    /// per-request key by the <c>kid</c> echoed here, so this is the shape that proves keys are resolved
    /// per request rather than from one shared key.
    /// </remarks>
    public WalletResponseData CreateEncryptedSdJwtResponse(
        VerificationSession session,
        IEnumerable<string>? claims = null,
        string? vct = null,
        string? audience = null,
        IReadOnlyDictionary<string, object>? claimValues = null)
    {
        ArgumentNullException.ThrowIfNull(session);

        var recipientJwkJson = RequestParameters.TryGetEncryptionJwkJson(session.Request)
            ?? throw new InvalidOperationException(
                "This session advertised no encryption key, so it cannot receive an encrypted response. " +
                "Build it with ResponseMode.DirectPostJwt and register a ResponseEncryptionKeyStore key.");

        var presentation = _issuer.IssuePresentation(
            NamesToDisclose(claims, claimValues),
            vct ?? DemoRequestOptionsFactory.DefaultVct,
            session.Request.Nonce,
            audience ?? session.Request.ClientId,
            RequestParameters.TryGetTransactionData(session.Request),
            claimValues);

        var payload = System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["vp_token"] = new Dictionary<string, string[]> { ["credential"] = [presentation] },
            ["state"] = session.Request.State ?? string.Empty,
        });

        return new WalletResponseData
        {
            ContentType = "application/x-www-form-urlencoded",
            Form = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                ["response"] = new[] { Tessio.Verifier.OpenId4Vp.EcdhEsJweEncryptor.Encrypt(payload, recipientJwkJson) },
            },
            Body = ReadOnlyMemory<byte>.Empty,
        };
    }

    /// <summary>
    /// Issues an ISO 18013-5 mdoc DeviceResponse bound to the session, wrapped in the cleartext
    /// <c>direct_post</c> form a wallet POSTs to the <c>response_uri</c>.
    /// </summary>
    /// <remarks>
    /// The mdoc counterpart of <see cref="CreateSdJwtResponse"/>. It matters separately because the two
    /// formats fail in different places: an mdoc device signature covers the session transcript
    /// (client_id, nonce, response_uri), so a host that only ever exercises SD-JWT has never tested the
    /// binding a real mdoc wallet actually performs. The EU age-verification attestation is mdoc-only,
    /// which makes this the shape an age check has to handle.
    /// <para>
    /// Trust: register <see cref="MdocIacaCertificate"/> as the trust anchor under test, not
    /// <see cref="IssuerCertificate"/>. The mdoc chain is issued by a separate ephemeral IACA root.
    /// </para>
    /// </remarks>
    /// <param name="session">The pending session to answer. Supplies client_id, nonce, response_uri and state.</param>
    /// <param name="claimNames">
    /// Elements to disclose. Defaults to the keys of <paramref name="claimValues"/> when that is given,
    /// and to <c>age_over_18</c> otherwise. The default matters: these two parameters used to be
    /// independent, so passing values alone disclosed <c>age_over_18</c> and silently ignored every name
    /// the caller had asked for. A test written that way is green whatever the code under test does.
    /// </param>
    /// <param name="docType">mdoc docType. Defaults to the EU age-verification attestation.</param>
    /// <param name="mdocNamespace">Namespace holding the elements. Defaults to <paramref name="docType"/>.</param>
    /// <param name="encryptionKeyThumbprint">
    /// Set only for an encrypted <c>direct_post.jwt</c> response, whose transcript binds the key thumbprint.
    /// </param>
    /// <param name="claimValues">
    /// Values to disclose, by claim name, overriding the sample persona (which answers every age question
    /// with true).
    /// </param>
    /// <remarks>
    /// Choosing values matters more than it looks. A wallet answering <c>age_over_18</c> with <c>false</c>
    /// produces a completely valid presentation: correct issuer, valid signature, intact device binding.
    /// A host that can only ever be handed a true one cannot tell whether it reads the disclosed answer or
    /// merely the signature, and those two behaviours differ by whether a minor passes an age check.
    /// </remarks>
    public WalletResponseData CreateMdocResponse(
        VerificationSession session,
        IEnumerable<string>? claimNames = null,
        string? docType = null,
        string? mdocNamespace = null,
        byte[]? encryptionKeyThumbprint = null,
        IReadOnlyDictionary<string, object>? claimValues = null)
    {
        ArgumentNullException.ThrowIfNull(session);

        var type = docType ?? EuAgeVerificationDocType;

        // An encrypted response binds the encryption key thumbprint into the session transcript. Without
        // it the device signature simply fails to verify, which reads as a crypto bug rather than the
        // missing argument it is, so refuse up front and say which one is missing.
        var encrypted = RequestParameters.AsksForEncryptedResponse(session.Request);
        if (encrypted && encryptionKeyThumbprint is null)
        {
            throw new ArgumentNullException(
                nameof(encryptionKeyThumbprint),
                "This session uses direct_post.jwt, whose session transcript covers the response encryption " +
                "key thumbprint. Pass ResponseEncryptionKeyProvider.ThumbprintBytes, or build the session " +
                "with ResponseMode.DirectPost.");
        }
        // The device signature covers the response_uri, which is read back from the request this session
        // issued: from its signed request object, or from its plain query parameters. Guessing one would
        // produce a response that fails verification for a reason unrelated to whatever the test is
        // actually checking, so say so plainly instead.
        var responseUri = RequestParameters.TryGetResponseUri(session.Request)
            ?? throw new InvalidOperationException(
                "An mdoc response needs a request carrying response_uri, because the device signature " +
                "covers it. Build the session with a signing credential source, or with the AV builder.");

        var deviceResponse = _mdocIssuer.IssueDeviceResponse(
            NamesToDisclose(claimNames, claimValues),
            type,
            mdocNamespace ?? type,
            session.Request.ClientId,
            session.Request.Nonce,
            encryptionKeyThumbprint,
            responseUri,
            claimValues);

        return new WalletResponseData
        {
            ContentType = "application/x-www-form-urlencoded",
            Form = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                ["vp_token"] = new[] { $$"""{"credential":["{{deviceResponse}}"]}""" },
                ["state"] = new[] { session.Request.State ?? string.Empty },
            },
            Body = ReadOnlyMemory<byte>.Empty,
        };
    }

    /// <summary>
    /// Answers an ISO/IEC 18013-7 Annex C request the way a wallet reached over the W3C Digital
    /// Credentials API does: mints an mdoc DeviceResponse whose device signature covers the derived
    /// Annex C session transcript, and seals it to the request's recipient key. Returns the
    /// base64url <c>EncryptedResponse</c> the browser would deliver.
    /// </summary>
    /// <param name="encryptionInfo">The request's encoded EncryptionInfo, byte for byte as issued.</param>
    /// <param name="origin">The origin of the page making the browser call.</param>
    /// <param name="claimNames">
    /// Elements to disclose. Defaults to the keys of <paramref name="claimValues"/> when that is given,
    /// and to <c>age_over_18</c> otherwise. The default matters: these two parameters used to be
    /// independent, so passing values alone disclosed <c>age_over_18</c> and silently ignored every name
    /// the caller had asked for. A test written that way is green whatever the code under test does.
    /// </param>
    /// <param name="docType">mdoc docType. Defaults to the EU age-verification attestation.</param>
    /// <param name="mdocNamespace">Namespace holding the elements. Defaults to <paramref name="docType"/>.</param>
    /// <param name="claimValues">Values to disclose, by claim name, overriding the sample persona.</param>
    public string CreateAnnexCEncryptedResponse(
        byte[] encryptionInfo,
        string origin,
        IEnumerable<string>? claimNames = null,
        string? docType = null,
        string? mdocNamespace = null,
        IReadOnlyDictionary<string, object>? claimValues = null)
    {
        ArgumentNullException.ThrowIfNull(encryptionInfo);

        var type = docType ?? EuAgeVerificationDocType;
        var transcript = Core.Mdoc.Iso18013AnnexC.BuildSessionTranscript(encryptionInfo, origin);
        var deviceResponse = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.DecodeBytes(
            _mdocIssuer.IssueDeviceResponseOverTranscript(
                NamesToDisclose(claimNames, claimValues), type, mdocNamespace ?? type, transcript, claimValues));

        return Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(
            Core.Mdoc.Iso18013AnnexC.SealResponse(deviceResponse, encryptionInfo, origin));
    }

    /// <summary>
    /// Answers an OpenID4VP request sent through the W3C Digital Credentials API with an mdoc DeviceResponse
    /// whose device signature covers the API's transcript (origin, nonce and, under <c>dc_api.jwt</c>, the
    /// encryption key's thumbprint). Returns the JSON of the <c>data</c> object the browser hands the page:
    /// sealed in a <c>response</c> JWE when the request asked for <c>dc_api.jwt</c>, in the clear otherwise.
    /// </summary>
    /// <param name="request">The request to answer. Supplies the nonce, the response mode and the encryption key.</param>
    /// <param name="origin">The origin of the page that called the API, as the browser serializes it.</param>
    /// <param name="claimNames">Elements to disclose; defaults as for <see cref="CreateMdocResponse"/>.</param>
    /// <param name="docType">mdoc docType. Defaults to the EU age-verification attestation.</param>
    /// <param name="mdocNamespace">Namespace holding the elements. Defaults to <paramref name="docType"/>.</param>
    /// <param name="claimValues">Values to disclose, by claim name, overriding the sample persona.</param>
    public string CreateDcApiMdocResponse(
        DcApiPresentationRequest request,
        string origin,
        IEnumerable<string>? claimNames = null,
        string? docType = null,
        string? mdocNamespace = null,
        IReadOnlyDictionary<string, object>? claimValues = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(origin);

        var type = docType ?? EuAgeVerificationDocType;
        var transcript = Core.Mdoc.SessionTranscriptBuilder.BuildForDcApi(
            origin,
            request.Nonce,
            RequestParameters.AsksForEncryptedResponse(request) ? RequestParameters.TryGetEncryptionKeyThumbprint(request) : null);
        var deviceResponse = _mdocIssuer.IssueDeviceResponseOverTranscript(
            NamesToDisclose(claimNames, claimValues), type, mdocNamespace ?? type, transcript, claimValues);

        return DcApiData(request, deviceResponse);
    }

    /// <summary>
    /// Answers an OpenID4VP request sent through the Digital Credentials API with an SD-JWT VC presentation whose
    /// Key Binding JWT names the audience the API requires, <c>origin:</c> and the page's origin. Returns the
    /// <c>data</c> JSON as <see cref="CreateDcApiMdocResponse"/> does.
    /// </summary>
    /// <param name="request">The request to answer.</param>
    /// <param name="origin">The origin of the page that called the API, as the browser serializes it.</param>
    /// <param name="claims">Claims to disclose. Defaults to <c>age_over_18</c>.</param>
    /// <param name="vct">Credential type. Defaults to the demo VCT.</param>
    /// <param name="audience">KB-JWT audience. Defaults to <c>origin:</c> and <paramref name="origin"/>.</param>
    /// <param name="claimValues">Values to disclose, by claim name, overriding the sample persona.</param>
    public string CreateDcApiSdJwtResponse(
        DcApiPresentationRequest request,
        string origin,
        IEnumerable<string>? claims = null,
        string? vct = null,
        string? audience = null,
        IReadOnlyDictionary<string, object>? claimValues = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(origin);

        var presentation = _issuer.IssuePresentation(
            NamesToDisclose(claims, claimValues),
            vct ?? DemoRequestOptionsFactory.DefaultVct,
            request.Nonce,
            audience ?? $"origin:{origin}",
            RequestParameters.TryGetTransactionData(request),
            claimValues);

        return DcApiData(request, presentation);
    }

    /// <summary>
    /// The names an answer discloses: those asked for, else the keys of the values given, else <c>age_over_18</c>.
    /// One rule for every answer, because a caller passing values alone must get those names disclosed, not
    /// <c>age_over_18</c> with its names silently ignored.
    /// </summary>
    private static IEnumerable<string> NamesToDisclose(
        IEnumerable<string>? names, IReadOnlyDictionary<string, object>? values) =>
        names ?? values?.Keys ?? ["age_over_18"];

    /// <summary>The <c>data</c> object for one presentation, sealed when the request asked for that.</summary>
    private static string DcApiData(DcApiPresentationRequest request, string presentation)
    {
        var parameters = System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["vp_token"] = new Dictionary<string, string[]> { ["credential"] = [presentation] },
        });
        if (!RequestParameters.AsksForEncryptedResponse(request))
        {
            return parameters;
        }

        var recipientJwkJson = RequestParameters.TryGetEncryptionJwkJson(request)
            ?? throw new InvalidOperationException(
                "This request asks for dc_api.jwt but advertises no encryption key in client_metadata.jwks.");
        return System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["response"] = Tessio.Verifier.OpenId4Vp.EcdhEsJweEncryptor.Encrypt(parameters, recipientJwkJson),
        });
    }

    /// <summary>Releases the ephemeral issuer keys and certificates.</summary>
    public void Dispose()
    {
        _issuer.Dispose();
        _mdocIssuer.Dispose();
    }
}
