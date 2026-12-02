using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust;

/// <summary>
/// Turns on certificate revocation checking for chains that <see cref="StaticTrustListResolver"/> builds,
/// against the CRLs each certificate names in its CRL Distribution Points.
/// </summary>
/// <remarks>
/// <para>
/// <b>What is checked.</b> Every certificate in a built chain except the anchor itself, which nothing
/// above it can revoke, against a CRL signed by the certificate above it in the chain. A certificate
/// listed as revoked is refused under every anchor. A pinned leaf builds no chain and is not checked:
/// pinning trusts those exact bytes. Withdrawing it means removing it from the anchors.
/// </para>
/// <para>
/// <b>When the status cannot be established</b>, because a CRL cannot be fetched, does not verify, is
/// not current, is not named at all or uses something this verifier does not process (a delta or
/// indirect CRL, one covering only some reasons, an unrecognised critical extension, a signature other
/// than ECDSA or RSA PKCS#1 v1.5 over SHA-2), the chain is refused only when it anchors on one of
/// <see cref="AnchorsRequiringStatus"/>. Under every other anchor it is trusted as before. Some
/// certificate authorities require relying parties to check status on every certificate they rely on;
/// name their roots here. Many test and pilot issuers publish no CRL or one that does not answer.
/// Requiring status everywhere would refuse every credential they issue.
/// </para>
/// <para>
/// <b>What is fetched and when.</b> Only a chain that anchored on a configured anchor and passed every
/// other check has its CRLs fetched, only over HTTP or HTTPS. The fetch goes through the same rules
/// as a status list fetch: with the default client, no address outside the public internet, no
/// redirect, no proxy and a bounded size. A certificate under a trusted anchor can still name any
/// public URL, so an anchor whose private key is published, a test root say, lets anyone choose which
/// public hosts are asked. OCSP is not used.
/// </para>
/// <para>
/// <b>What it costs.</b> Each CRL fetch may take up to <see cref="FetchTimeout"/>. Every URL a
/// certificate names is tried in turn until one answers, certificate by certificate. A CRL that verified
/// is reused for an hour or until its nextUpdate, whichever comes first. It stays in use past the hour
/// while a fetch fails. An older CRL fetched later does not replace it. A fetch that failed is not
/// remembered: a certificate authority that does not answer costs the timeout on every check. A resolver
/// keeps up to 256 CRLs, so build one and keep it.
/// </para>
/// <para>
/// <b>Stricter than RFC 5280 section 6.3.3</b> in three places, each giving an unknown status rather
/// than a wrong one. Names are compared by their encoding. Only the CRL at the URL fetched counts. A
/// CRL must be signed by the key of the certificate's own issuer.
/// </para>
/// <para>
/// <b>A chosen verification time</b> governs the certificates' own validity windows, not which CRL is
/// read. Revocation is judged against the CRLs current at the time of the check.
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
    /// How long each CRL fetch may take before its status counts as unknown. More than zero and at most
    /// one minute. The library's ten second limit on any single request applies as well.
    /// </summary>
    public TimeSpan FetchTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// The client CRLs are fetched with. Null uses the library's own, which refuses any address outside
    /// the public internet, redirects and proxies. It fetches nothing during its TLS handshake. A client
    /// supplied here keeps the size bound and the timeout but none of those rules, so supply one only
    /// where they are enforced some other way.
    /// </summary>
    public HttpClient? HttpClient { get; init; }
}
