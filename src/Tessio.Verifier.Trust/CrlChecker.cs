// What belongs here: the revocation status of one certificate, from the CRL its issuer publishes. Getting
// that CRL and keeping it between checks are CrlSource's. The platform's chain builder is never asked
// to fetch, because it reaches whatever address a certificate names.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust;

/// <summary>What a CRL said about one certificate.</summary>
internal enum CrlAnswer
{
    /// <summary>A CRL its issuer signed, current and covering it, does not list it.</summary>
    NotRevoked,

    /// <summary>Such a CRL lists it.</summary>
    Revoked,

    /// <summary>No such CRL could be had.</summary>
    Unknown,
}

/// <summary>
/// Checks certificates against the CRLs their issuers publish. One per resolver, so its cache lives as
/// long as the trust configuration it serves.
/// </summary>
/// <remarks>
/// SPEC: RFC 5280 section 6.3, the parts a direct, complete CRL needs. Anything else this does not
/// process (a delta CRL, an indirect one, one partitioned by reason, an unrecognised critical
/// extension, a repeated extension, a signature other than ECDSA or RSA PKCS#1 v1.5 over SHA-256, SHA-384
/// or SHA-512) is no answer, never a guess. No answer refuses only under an anchor that requires status.
/// <para>
/// It is stricter than section 6.3.3 in three places, each giving no answer where the RFC would allow
/// one. Names are compared by their encoding, not by section 7.1's rules, which section 4.1.2.6 makes
/// the same for a conforming CA. Only the CRL at the URL fetched counts, not another name for the
/// same distribution point. And the CRL must be signed by the key of the certificate's own issuer, so a
/// CA that signs CRLs with a separate key (section 5.1.1.3) gives no answer.
/// </para>
/// </remarks>
/// <param name="client">Fetches the CRLs. The resolver passes OutboundFetch's unless its caller supplied one.</param>
/// <param name="fetchTimeout">How long each fetch may take.</param>
/// <param name="clock">For whether a CRL is current and how long one is kept. Not the resolver's clock,
/// which may be set in the past: a CRL is judged as current now.</param>
internal sealed class CrlChecker(HttpClient client, TimeSpan fetchTimeout, TimeProvider clock)
{
    private readonly CrlSource _source = new(client, fetchTimeout, clock);

    /// <summary>
    /// The most locations tried for one certificate: the first four it names. A certificate under an anchor
    /// whose key is public could name hundreds. A check fetches a certificate's locations at once. A
    /// revocation listed only at a later location is not seen.
    /// </summary>
    internal const int MaxUrls = 4;

    /// <summary>How long each fetch may take.</summary>
    internal TimeSpan FetchTimeout => _source.FetchTimeout;

    /// <summary>
    /// The status of <paramref name="certificate"/>, which <paramref name="issuer"/> signed. When it is
    /// unknown, why.
    /// </summary>
    /// <remarks>
    /// CRLs kept from earlier checks answer first, without a fetch. Every one is read: one that lists the
    /// certificate outweighs one that does not. Otherwise the locations not kept are fetched at once. A CRL
    /// that lists the certificate answers as soon as it arrives. The other fetches then stop. Any other
    /// answer waits for every location, so one that does not answer cannot hide one that lists it. When
    /// <paramref name="wait"/> ends the wait, a CRL that did not list the certificate still answers. A fetch
    /// still running then carries on unless <paramref name="caller"/> has ended too.
    /// </remarks>
    internal async Task<(CrlAnswer Answer, string? Why)> CheckAsync(
        X509Certificate2 certificate, X509Certificate2 issuer, CancellationToken wait, CancellationToken caller = default)
    {
        var (all, named) = CrlScope.DistributionPoints(certificate);
        var urls = all.Take(MaxUrls).ToList();
        if (urls.Count == 0)
        {
            return (CrlAnswer.Unknown, named ? "its CRL distribution points name no HTTP location" : "it names no CRL");
        }

        // Every kept CRL is read, so one that lists the certificate is not hidden by another that does not.
        string? why = null;
        var keptClean = false;
        var toFetch = new List<Uri>();
        foreach (var url in urls)
        {
            if (_source.KeptCrl(url, issuer) is not { } kept)
            {
                toFetch.Add(url);
                continue;
            }

            var (answer, outOfScope) = Judge(kept, certificate, url);
            if (answer == CrlAnswer.Revoked)
            {
                return (answer, null);
            }

            if (answer == CrlAnswer.NotRevoked)
            {
                keptClean = true;
            }
            else
            {
                why = outOfScope;
            }
        }

        if (keptClean)
        {
            return (CrlAnswer.NotRevoked, null);
        }

        // Every location is read before the wait is given up, so which of them answered does not depend on
        // the order the certificate names them. An answer before then ends the fetches still running: only
        // a wait that ran out leaves them to finish.
        var early = CancellationTokenSource.CreateLinkedTokenSource(caller);
        var pending = toFetch.ToDictionary(url => _source.CurrentAsync(url, issuer, wait, early.Token), url => url);
        var notRevoked = false;
        var givenUp = false;
        while (pending.Count > 0)
        {
            var done = await Task.WhenAny(pending.Keys).ConfigureAwait(false);
            var url = pending[done];
            pending.Remove(done);
            CrlDocument? crl;
            string? failed;
            try
            {
                (crl, failed) = await done.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                givenUp = true;
                continue;
            }

            if (crl is null)
            {
                why = failed;
                continue;
            }

            var (answer, outOfScope) = Judge(crl, certificate, url);
            if (answer == CrlAnswer.Revoked)
            {
                await early.CancelAsync().ConfigureAwait(false);
                return (answer, null);
            }

            if (answer == CrlAnswer.NotRevoked)
            {
                notRevoked = true;
            }
            else
            {
                why = outOfScope;
            }
        }

        if (notRevoked)
        {
            return (CrlAnswer.NotRevoked, null);
        }

        if (givenUp)
        {
            throw new OperationCanceledException(wait);
        }

        return (CrlAnswer.Unknown, why);
    }

    // What one CRL says about the certificate. Unknown, with why, when the CRL does not cover it.
    private static (CrlAnswer Answer, string? Why) Judge(CrlDocument crl, X509Certificate2 certificate, Uri url)
    {
        string? outOfScope;
        try
        {
            outOfScope = CrlScope.OutOfScope(crl, certificate, url);
        }
        catch (CryptographicException)
        {
            // The certificate's basic constraints do not read; the platform reads them lazily.
            outOfScope = $"the CRL at {url} cannot be scoped to this certificate";
        }

        if (outOfScope is not null)
        {
            return (CrlAnswer.Unknown, outOfScope);
        }

        return crl.RevokedSerials.Contains(Convert.ToHexString(certificate.SerialNumberBytes.Span))
            ? (CrlAnswer.Revoked, null)
            : (CrlAnswer.NotRevoked, null);
    }
}
