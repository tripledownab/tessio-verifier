using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core;

/// <summary>
/// One revocation check a verification ran: which mechanism, what it found, which list it read and who signed that
/// list. <see cref="VerificationResult.Revocation"/> carries one per status reference the credential named, after one
/// for the issuer's certificate chain where the trust resolver checked its CRLs.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why this exists.</b> A revoked credential fails with an error code, so a failing result already says why. A
/// passing one said nothing: it could not tell "its status was checked and found good" from "it was never checked".
/// A record kept to show a check was sound needs that difference and the list that answered.
/// </para>
/// <para>
/// FROZEN contract (contracts-v0). Forward-compatible: new optional inputs may be added as init-only properties. No
/// existing member changes. <see cref="Mechanism"/> and <see cref="Outcome"/> are strings, not enums, so a new
/// mechanism or outcome can be added without breaking a consumer that switches on them.
/// </para>
/// </remarks>
public sealed record RevocationCheck
{
    /// <summary>
    /// The mechanism, one of the <see cref="RevocationMechanism"/> values. Null when the credential's status
    /// reference could not be read far enough to tell which mechanism it named.
    /// </summary>
    public string? Mechanism { get; init; }

    /// <summary>What the check found, one of the <see cref="RevocationOutcome"/> values.</summary>
    public required string Outcome { get; init; }

    /// <summary>The list the check read, as the credential named it. Null when the reference named none usable.</summary>
    public string? Uri { get; init; }

    /// <summary>
    /// Who signed the list and how that signer was trusted, in the form <see cref="VerificationResult.Issuer"/> uses
    /// for the credential's issuer. Null when the check stopped before the trust resolver judged the list's signer.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The list's signer need not be the credential's issuer: an issuer may have its lists signed by another
    /// party. So the anchor that vouched for this signer may differ from the one that vouched for the issuer. A
    /// record that names only the issuer's anchor leaves the revocation answer unattributed.
    /// </para>
    /// <para>
    /// <see cref="IssuerInfo.Trusted"/> says the trust resolver vouched for the signer on an anchor that reaches this
    /// credential and, for a Token Status List, that the token's signature verified against the signer's key. For an
    /// MSO revocation list anchored on the certificate its MSO reference names, that certificate vouched instead and
    /// no resolver was asked. Trusted does not say the list's answer was used: a list refused for its claims (an
    /// expired one, say) can have a trusted signer. <see cref="Outcome"/> says what the list answered.
    /// </para>
    /// <para>
    /// Trusted is false, with the reason in the result's errors, when the trust resolver refused the signer or placed
    /// it on an anchor that does not reach this credential. It is false with no anchor named when a Token Status
    /// List's signature did not verify against its signer's key, as the issuer is on the same failure.
    /// </para>
    /// <para>
    /// Where the check stops before the signer is judged depends on the format. A Token Status List's signer is
    /// judged before the token's claims are read, so a token refused for its claims (expired, the wrong
    /// <c>sub</c>) still names its signer. An MSO revocation list's claims are read first, so the same refusal names
    /// none.
    /// </para>
    /// <para>
    /// A Token Status List answered from the cache reports the judgement made when the list was fetched, which is
    /// the judgement the answer rests on. An MSO revocation list is judged again for every credential it answers, so
    /// it reports that judgement.
    /// </para>
    /// <para>
    /// It does not record whether the signer's own certificate was checked against a CRL. A
    /// <see cref="RevocationMechanism.Crl"/> check covers the credential issuer's chain only.
    /// </para>
    /// </remarks>
    public IssuerInfo? Signer { get; init; }

    /// <summary>The outcome a check's errors amount to.</summary>
    internal static string OutcomeOf(IReadOnlyCollection<VerificationError> errors) =>
        errors.Count == 0
            ? RevocationOutcome.Good
            : errors.Select(e => e.Code).FirstOrDefault(code => code is ErrorCodes.CredentialRevoked
                    or ErrorCodes.CredentialSuspended or ErrorCodes.CredentialStatusUnknown) switch
                {
                    ErrorCodes.CredentialRevoked => RevocationOutcome.Revoked,
                    ErrorCodes.CredentialSuspended => RevocationOutcome.Suspended,
                    ErrorCodes.CredentialStatusUnknown => RevocationOutcome.UnrecognisedValue,
                    _ => RevocationOutcome.NotEstablished,
                };

    /// <summary>
    /// A result's revocation checks: the check the resolver made of the issuer's certificate chain against its CRLs,
    /// where it made one, then <paramref name="statusChecks"/>, those of the credential's own status references.
    /// </summary>
    internal static IReadOnlyList<RevocationCheck> Of(IssuerTrustStatus issuerTrust, IEnumerable<RevocationCheck> statusChecks) =>
        issuerTrust.CertificateRevocation is { } outcome
            ? [new RevocationCheck { Mechanism = RevocationMechanism.Crl, Outcome = outcome }, .. statusChecks]
            : [.. statusChecks];
}

/// <summary>The values of <see cref="RevocationCheck.Mechanism"/>.</summary>
public static class RevocationMechanism
{
    /// <summary>
    /// An SD-JWT VC's <c>status.status_list</c> reference to a Token Status List
    /// (draft-ietf-oauth-status-list-20 section 6.2).
    /// </summary>
    public const string TokenStatusList = "token_status_list";

    /// <summary>An mdoc MSO <c>status</c> reference to a status list in CWT format.</summary>
    public const string MsoStatusList = "mso_status_list";

    /// <summary>An mdoc MSO <c>status</c> reference to an identifier list.</summary>
    public const string MsoIdentifierList = "mso_identifier_list";

    /// <summary>
    /// The CRLs of the issuer's certificate chain, checked by the trust resolver
    /// (<see cref="IssuerTrustStatus.CertificateRevocation"/>). Such a check names no <see cref="RevocationCheck.Uri"/>,
    /// because each certificate in the chain names its own CRLs. It names no <see cref="RevocationCheck.Signer"/>
    /// either: each CRL is signed by the next certificate up the chain the result's issuer already describes.
    /// </summary>
    public const string Crl = "crl";
}
