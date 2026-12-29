namespace Tessio.Verifier.Core;

/// <summary>
/// Stable machine-readable error codes carried in <see cref="VerificationError.Code"/>.
/// Codes are part of the observable behavior (log/metric grouping) — treat as append-only.
/// Public so application logic can branch on codes without magic strings.
/// </summary>
public static class ErrorCodes
{
    public const string FormatUnsupported = "format_unsupported";
    public const string StructureInvalid = "structure_invalid";
    public const string TypInvalid = "typ_invalid";
    public const string AlgorithmNotAllowed = "algorithm_not_allowed";
    public const string SignatureInvalid = "signature_invalid";
    public const string IssuerKeyUnresolvable = "issuer_key_unresolvable";
    public const string IssuerMetadataInvalid = "issuer_metadata_invalid";
    /// <summary>No longer emitted. Kept so existing references still compile.</summary>
    /// <remarks>
    /// It refused an <c>x5c</c> credential whose <c>iss</c> no subjectAltName named, which was
    /// draft-ietf-oauth-sd-jwt-vc-09's rule. Drafts -13 and -19 make the certificate subject the issuer
    /// instead, so such a credential now verifies and reports <c>IssuerInfo.ClaimedIssuer</c>.
    /// </remarks>
    public const string IssuerCertificateMismatch = "issuer_certificate_mismatch";
    public const string SdAlgUnsupported = "sd_alg_unsupported";
    public const string DisclosureInvalid = "disclosure_invalid";
    public const string DisclosureUnreferenced = "disclosure_unreferenced";
    public const string DigestDuplicated = "digest_duplicated";
    public const string ClaimNameReserved = "claim_name_reserved";
    public const string ClaimNameDuplicated = "claim_name_duplicated";
    public const string ClaimNotDisclosable = "claim_not_disclosable";
    public const string VctMissing = "vct_missing";
    public const string VctMismatch = "vct_mismatch";
    public const string CredentialExpired = "credential_expired";
    public const string CredentialNotYetValid = "credential_not_yet_valid";
    public const string KeyBindingMissing = "key_binding_missing";
    public const string KeyBindingInvalid = "key_binding_invalid";
    public const string NonceMismatch = "nonce_mismatch";
    public const string AudienceMismatch = "audience_mismatch";
    public const string SdHashMismatch = "sd_hash_mismatch";
    public const string ConfirmationKeyMissing = "confirmation_key_missing";
    public const string IssuerUntrusted = "issuer_untrusted";
    public const string StatusInvalid = "status_invalid";
    public const string StatusUnresolvable = "status_unresolvable";
    public const string CredentialRevoked = "credential_revoked";
    public const string CredentialSuspended = "credential_suspended";
    public const string CredentialStatusUnknown = "credential_status_unknown";
    public const string TransactionDataMissing = "transaction_data_missing";
    public const string TransactionDataHashMismatch = "transaction_data_hash_mismatch";
    public const string TransactionDataAlgUnsupported = "transaction_data_alg_unsupported";

    /// <summary>
    /// The issuer was refused because the trust list that would vouch for it is no longer current, so the
    /// list, not the issuer, is the cause. Reported when the resolver sets
    /// <c>IssuerTrustStatus.TrustListExpired</c>, which it does for a list past its next update (ETSI TS 119 612
    /// V2.4.1 section 5.3.15) and may do for a closed one.
    /// </summary>
    public const string TrustListExpired = "trust_list_expired";

    /// <summary>
    /// The issuer was refused on purpose by the deployment, through the trust anchor that would vouch for it or its
    /// identifier, whatever source trusts it. Reported when the resolver sets <c>IssuerTrustStatus.TrustAnchorRefused</c>.
    /// </summary>
    public const string TrustAnchorRefused = "trust_anchor_refused";

    /// <summary>
    /// The trust seam could not answer, for example because a trust list it reads is unreachable. The
    /// issuer was neither trusted nor refused, so the credential fails closed with this instead.
    /// </summary>
    public const string IssuerTrustUnresolvable = "issuer_trust_unresolvable";

    /// <summary>
    /// A same-device presentation verified, but the redirect back arrived in a different browser from the
    /// one that started the request, so the presentation was rejected. HAIP 1.0 section 5.1: "Verifiers MUST
    /// reject presentations if ... the redirect back arrives in a different user session to the one the
    /// request was initiated in." Emitted by the ASP.NET Core host's same-device flow, not by a credential
    /// verifier.
    /// </summary>
    public const string SessionMismatch = "session_mismatch";

    /// <summary>
    /// The wallet answered with an OpenID4VP Authorization Error Response instead of a presentation, for
    /// example because the holder declined. The wallet's own code is in the error's message. Anyone holding
    /// the request's <c>state</c> can send one, so it says what the sender claimed, not what the holder did.
    /// Emitted by the ASP.NET Core package's wallet response verifier and callback, not by a credential verifier.
    /// </summary>
    public const string WalletError = "wallet_error";

    /// <summary>
    /// The stored request a response is checked against no longer says what was asked for (its DCQL query or the
    /// credential type), so nothing the wallet returned could be checked against it. Emitted for Digital
    /// Credentials API responses by the ASP.NET Core package's wallet response verifier.
    /// </summary>
    public const string RequestUnverifiable = "request_unverifiable";

    /// <summary>
    /// The response arrived after the request it answers expired. Emitted for Digital Credentials API responses by
    /// the ASP.NET Core package's wallet response verifier.
    /// </summary>
    public const string RequestExpired = "request_expired";

    /// <summary>
    /// The wallet's response could not be read: malformed, undecryptable or not in the response mode asked for.
    /// Emitted by the ASP.NET Core package's wallet response verifier.
    /// </summary>
    public const string ResponseInvalid = "response_invalid";

    /// <summary>
    /// The wallet's response was read but carried no credential to verify. Emitted by the ASP.NET Core package's
    /// wallet response verifier.
    /// </summary>
    public const string NoCredentials = "no_credentials";

    private static readonly HashSet<string> Published = PublishedConstants.Of(typeof(ErrorCodes));

    /// <summary>
    /// Whether <paramref name="code"/> is one of the values this class publishes. <see cref="VerificationError.Code"/>
    /// is an init property anyone can set, so code that stores or shows a code as carrying nothing presented checks it
    /// here first, as <see cref="ErrorReasons.IsPublished"/> does for a reason. The mdoc package's own codes are
    /// published by <c>MdocErrorCodes.IsPublished</c>.
    /// </summary>
    public static bool IsPublished(string? code) => code is not null && Published.Contains(code);
}
