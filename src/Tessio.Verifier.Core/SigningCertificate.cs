using System.Security.Cryptography;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core;

/// <summary>
/// What belongs here: naming the certificate that signed a credential on its <see cref="IssuerInfo"/>, the one way
/// every verifier sets the <c>SigningCertificate</c> properties and the rule for when they are set.
/// </summary>
/// <remarks>
/// <para>
/// A caller calls this only once the signature has verified against the key of the chain's first certificate. For a
/// zero knowledge presentation that is the proof. This cannot check that, so it is the caller's half of the rule.
/// </para>
/// <para>
/// <b>Named only where the trust verdict rested on that certificate.</b> Where the chain travels outside what the
/// signature covers (an mdoc's unprotected <c>x5chain</c>, a zero knowledge presentation's <c>msoX5chain</c>), any
/// certificate carrying the same public key passes the signature check. So the signature alone does not say which
/// certificate was relied on. The verdict does, but only when it is trusted and the resolver reports
/// <see cref="IssuerTrustStatus.TrustAnchorIsConfiguredCertificate"/>: an anchor it was given as a certificate and
/// matched by its bytes, which <see cref="StaticTrustListResolver"/> reaches by building the chain from this first
/// certificate. A resolver that trusts by key leaves it false. It could have trusted a presenter's own certificate
/// around a trusted key, so nothing is named. The mdoc revocation check reads the same signal for the same reason.
/// </para>
/// <para>
/// The first certificate is taken here rather than by each caller, so no caller can name another one in the chain.
/// Loaded with <see cref="DerCertificate"/>, the library's one loader for a certificate that arrives from outside,
/// so the bytes hashed are the bytes that were judged.
/// </para>
/// </remarks>
internal static class SigningCertificate
{
    /// <summary>
    /// <paramref name="issuer"/> naming <paramref name="chain"/>'s first certificate as the one that signed, when
    /// <paramref name="trust"/> is trusted on a configured certificate and there is a chain. Otherwise
    /// <paramref name="issuer"/> unchanged.
    /// </summary>
    /// <exception cref="CryptographicException">The first certificate is not exactly one certificate.</exception>
    public static IssuerInfo Name(IssuerInfo issuer, IssuerTrustStatus trust, IReadOnlyList<ReadOnlyMemory<byte>> chain)
    {
        return trust.Trusted && trust.TrustAnchorIsConfiguredCertificate ? NameFirst(issuer, chain) : issuer;
    }

    /// <summary>
    /// <paramref name="issuer"/> naming <paramref name="chain"/>'s first certificate, for a chain this library itself
    /// verified certificate by certificate, by bytes, up to the anchor it relied on. That build already says the first
    /// certificate was the one relied on, so no resolver's word is needed. Unchanged when there is no chain.
    /// </summary>
    /// <remarks>An MSO revocation list anchored on the certificate its MSO reference names is the one such case.</remarks>
    /// <exception cref="CryptographicException">The first certificate is not exactly one certificate.</exception>
    public static IssuerInfo NameFirst(IssuerInfo issuer, IReadOnlyList<ReadOnlyMemory<byte>> chain)
    {
        if (chain.Count == 0)
        {
            return issuer;
        }

        using var certificate = DerCertificate.Load(chain[0].ToArray());
        return issuer with
        {
            SigningCertificateThumbprint = Convert.ToHexString(SHA256.HashData(certificate.RawData)),
            // The platform reports both in local time. A DateTimeOffset at offset zero refuses a local one.
            SigningCertificateNotBefore = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero),
            SigningCertificateNotAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero),
        };
    }
}
