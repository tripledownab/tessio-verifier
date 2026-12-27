namespace Tessio.Verifier.Core;

/// <summary>
/// Stable machine-readable reasons carried in <see cref="VerificationError.Reason"/>: which of a code's causes
/// a failure is. Like <see cref="ErrorCodes"/>, they are observable behavior, so treat them as append-only and
/// never reuse a value for another cause. Each names a class of cause and carries no value from the presentation,
/// so it can be stored where a <see cref="VerificationError.Message"/> should not be.
/// </summary>
/// <remarks>
/// These apply to <see cref="ErrorCodes.StatusInvalid"/> and <see cref="ErrorCodes.StatusUnresolvable"/>, for the
/// SD-JWT VC status list and the mdoc status and identifier lists alike. A refusal from the trust seam keeps the
/// code the seam chose (<see cref="ErrorCodes.TrustListExpired"/>, for example) and still carries
/// <see cref="ListChainUntrusted"/>.
/// </remarks>
public static class ErrorReasons
{
    /// <summary>The credential's own status reference cannot be read or names nothing to check.</summary>
    public const string StatusReferenceInvalid = "status_reference_invalid";

    /// <summary>The list's URI is not an absolute HTTPS URI.</summary>
    public const string ListUriNotHttps = "list_uri_not_https";

    /// <summary>
    /// The list could not be retrieved: unreachable, refused, timed out or a body past the size limit as served.
    /// </summary>
    public const string ListUnreachable = "list_unreachable";

    /// <summary>The list is past its expiry, so the current status is unknown.</summary>
    public const string ListExpired = "list_expired";

    /// <summary>The list is not valid yet, so the current status is unknown.</summary>
    public const string ListNotYetValid = "list_not_yet_valid";

    /// <summary>
    /// The list is not a well-formed token of its kind: its encoding, structure or declared type is wrong. This also
    /// covers a claim that is present but not of the form its specification requires. So does a bitstring that expands
    /// past the size limit once decompressed.
    /// </summary>
    public const string ListMalformed = "list_malformed";

    /// <summary>A claim the list must carry is absent, such as <c>sub</c>, <c>iat</c> or <c>exp</c>.</summary>
    public const string ListClaimMissing = "list_claim_missing";

    /// <summary>The list declares an algorithm this verifier does not accept or marks critical a header it does not process.</summary>
    public const string ListAlgorithmRefused = "list_algorithm_refused";

    /// <summary>The list's signature does not verify. This also covers a signing key or certificate that may not sign it.</summary>
    public const string ListSignatureInvalid = "list_signature_invalid";

    /// <summary>The list's subject is not the URI the credential references.</summary>
    public const string ListSubjectMismatch = "list_subject_mismatch";

    /// <summary>
    /// The list's certificate chain is unusable or does not lead where it must: not one valid path, not anchored
    /// where the credential says it should be or carrying an extension that cannot be processed.
    /// </summary>
    public const string ListChainInvalid = "list_chain_invalid";

    /// <summary>The trust seam judged the list's signer and did not trust it.</summary>
    public const string ListChainUntrusted = "list_chain_untrusted";

    /// <summary>
    /// The list's signer could not be judged because its key or trust could not be resolved. This also covers a
    /// deployment whose trust configuration gives nothing to hold the list to.
    /// </summary>
    public const string ListTrustUnresolvable = "list_trust_unresolvable";

    /// <summary>The credential's index lies outside the list.</summary>
    public const string StatusIndexOutOfRange = "status_index_out_of_range";

    // Every value above, read from the constants themselves so a reason added there is published without a second edit.
    private static readonly HashSet<string> Published = typeof(ErrorReasons)
        .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
        .Where(f => f.IsLiteral && f.FieldType == typeof(string))
        .Select(f => (string)f.GetRawConstantValue()!)
        .ToHashSet(StringComparer.Ordinal);

    /// <summary>
    /// Whether <paramref name="reason"/> is one of the values this class publishes. <see cref="VerificationError.Reason"/>
    /// is an init property anyone can set, so code that stores or shows a reason as carrying nothing presented checks
    /// it here first.
    /// </summary>
    public static bool IsPublished(string? reason) => reason is not null && Published.Contains(reason);
}
