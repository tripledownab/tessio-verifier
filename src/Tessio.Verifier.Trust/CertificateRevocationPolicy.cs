using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust;

/// <summary>
/// Turns on certificate revocation checking for chains that <see cref="StaticTrustListResolver"/> builds,
/// against the CRLs each certificate names in its CRL Distribution Points.
/// </summary>
/// <remarks>
/// <para>
/// <b>What is checked.</b> Every certificate in a built chain except the anchor itself, which nothing
/// above it can revoke. A certificate listed as revoked is refused under every anchor. A pinned leaf
/// builds no chain and is not checked: pinning trusts those exact bytes. Withdrawing it means
/// removing it from the anchors.
/// </para>
/// <para>
/// <b>When the status cannot be established</b>, because a CRL cannot be fetched, does not verify, has
/// lapsed or is not named at all, the chain is refused only when it anchors on one of
/// <see cref="AnchorsRequiringStatus"/>. Under every other anchor it is trusted as before. Some
/// certificate authorities require relying parties to check status on every certificate they rely on;
/// name their roots here. Many test and pilot issuers publish no CRL or one that does not answer.
/// Requiring status everywhere would refuse every credential they issue.
/// </para>
/// <para>
/// <b>What is fetched and when.</b> The chain is first built with no network access, exactly as without
/// this policy. Only a chain that anchored on a configured anchor and passed every other check is built
/// again with online revocation checking, so a URL is fetched only when it was named by a certificate the
/// anchor vouches for, never one chosen by whoever presented the chain. Issuer certificates are still
/// never downloaded. Where a CRL gives no answer, the platform may also ask an OCSP responder the
/// certificate names in its Authority Information Access.
/// </para>
/// <para>
/// <b>What it costs.</b> The second build blocks the calling thread while it fetches. Each CRL or OCSP
/// fetch may take up to <see cref="FetchTimeout"/>, so a chain with several of them can block several
/// times that. The platform caches what it fetched successfully, in files under the process's home
/// directory, but not a fetch that failed: a certificate authority that does not answer costs the
/// timeout on every check.
/// </para>
/// <para>
/// <b>A chosen verification time</b> governs the certificates' own validity windows, not which CRL is
/// read. Revocation is judged against the CRLs as they are published or as the platform cached them.
/// </para>
/// </remarks>
public sealed class CertificateRevocationPolicy
{
    /// <summary>
    /// Self-signed anchors under which a chain whose revocation status cannot be established is refused,
    /// matched by their DER bytes. Each must also be one of the resolver's trust anchors, which the
    /// resolver checks when it is built. Empty means a missing status never refuses on its own.
    /// </summary>
    public IReadOnlyCollection<X509Certificate2> AnchorsRequiringStatus { get; init; } = [];

    /// <summary>
    /// How long each CRL or OCSP fetch may take before its status counts as unknown, passed to the
    /// platform as <see cref="X509ChainPolicy.UrlRetrievalTimeout"/>. More than zero and at most one
    /// minute.
    /// </summary>
    public TimeSpan FetchTimeout { get; init; } = TimeSpan.FromSeconds(5);
}
