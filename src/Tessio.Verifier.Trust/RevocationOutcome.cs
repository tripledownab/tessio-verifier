namespace Tessio.Verifier.Trust;

/// <summary>
/// What a revocation check found: the values of <c>RevocationCheck.Outcome</c> in the core package and of
/// <see cref="IssuerTrustStatus.CertificateRevocation"/>. Defined here so the resolver and the verifiers share one set.
/// </summary>
/// <remarks>Strings rather than an enum, so a value can be added without breaking a consumer that switches on them.</remarks>
public static class RevocationOutcome
{
    /// <summary>
    /// The list or CRL was read and trusted. It does not mark the credential or certificate. For a status or revocation
    /// list, whether the list signer's own certificate was checked against a CRL is not part of this answer.
    /// </summary>
    public const string Good = "good";

    /// <summary>It marks the credential or certificate revoked.</summary>
    public const string Revoked = "revoked";

    /// <summary>A status list marks the credential suspended.</summary>
    public const string Suspended = "suspended";

    /// <summary>A status list holds a value this library does not recognise for the credential.</summary>
    public const string UnrecognisedValue = "unrecognised_value";

    /// <summary>
    /// No answer was established. A list or CRL could not be fetched, was malformed, was not current or had a
    /// signer that was not trusted. A credential status check that ends here fails the credential. Its errors say why. A
    /// chain's CRL check that ends here refuses the chain only under an anchor that requires status
    /// (<see cref="CertificateRevocationPolicy.AnchorsRequiringStatus"/>), so a passing result can carry it.
    /// </summary>
    public const string NotEstablished = "not_established";
}
