// What belongs here: the revocation status of one certificate, from the CRL its issuer publishes,
// fetched through OutboundFetch. The platform's chain builder is never asked to fetch, because it
// reaches whatever address a certificate names.

using System.Collections.Concurrent;
using System.Formats.Asn1;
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
    /// <summary>
    /// How long a verified CRL is reused before it is fetched again, unless its nextUpdate comes first.
    /// A CA may publish before its nextUpdate. A root's CRL can run for a year.
    /// </summary>
    internal static readonly TimeSpan RefetchAfter = TimeSpan.FromHours(1);

    /// <summary>
    /// The most CRLs kept. When it is reached, lapsed CRLs are dropped to make room. With none lapsed,
    /// a verified CRL is used but not kept.
    /// </summary>
    internal const int MaxEntries = 256;

    private readonly ConcurrentDictionary<string, Kept> _kept = new(StringComparer.Ordinal);

    private sealed record Kept(CrlDocument Crl, DateTimeOffset FetchedAt);

    /// <summary>
    /// The status of <paramref name="certificate"/>, which <paramref name="issuer"/> signed. When it is
    /// unknown, why.
    /// </summary>
    internal async Task<(CrlAnswer Answer, string? Why)> CheckAsync(
        X509Certificate2 certificate, X509Certificate2 issuer, CancellationToken ct)
    {
        var (urls, named) = CrlScope.DistributionPoints(certificate);
        if (urls.Count == 0)
        {
            return (CrlAnswer.Unknown, named ? "its CRL distribution points name no HTTP location" : "it names no CRL");
        }

        string? why = null;
        foreach (var url in urls)
        {
            var (crl, failed) = await CurrentCrlAsync(url, issuer, ct).ConfigureAwait(false);
            if (crl is null)
            {
                why = failed;
                continue;
            }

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
                why = outOfScope;
                continue;
            }

            return crl.RevokedSerials.Contains(Convert.ToHexString(certificate.SerialNumberBytes.Span))
                ? (CrlAnswer.Revoked, null)
                : (CrlAnswer.NotRevoked, null);
        }

        return (CrlAnswer.Unknown, why);
    }

    private async Task<(CrlDocument? Crl, string? Why)> CurrentCrlAsync(Uri url, X509Certificate2 issuer, CancellationToken ct)
    {
        // Keyed by the whole issuer certificate too, not only its key: the CRL was verified against its
        // name and key usage as well. A certificate reissued under another name with the same key must be
        // checked again.
        var key = $"{url.AbsoluteUri} {Convert.ToHexString(SHA256.HashData(issuer.RawData))}";
        var now = clock.GetUtcNow();
        _kept.TryGetValue(key, out var kept);
        if (kept is not null && kept.FetchedAt + RefetchAfter > now && CrlVerification.Unexpired(kept.Crl, now))
        {
            return (kept.Crl, null);
        }

        var (fetched, why) = await FetchAsync(url, issuer, ct).ConfigureAwait(false);
        if (fetched is null)
        {
            // A fetch that failed leaves a kept CRL in use until its own nextUpdate.
            return kept is not null && CrlVerification.Unexpired(kept.Crl, now) ? (kept.Crl, null) : (null, why);
        }

        if (!_kept.ContainsKey(key) && _kept.Count >= MaxEntries)
        {
            foreach (var lapsed in _kept.Where(e => !CrlVerification.Unexpired(e.Value.Crl, now)).ToList())
            {
                _kept.TryRemove(lapsed);
            }

            if (_kept.Count >= MaxEntries)
            {
                return (fetched, null);
            }
        }

        // An older CRL never replaces a newer one that is still current. Anyone on a plain-HTTP path can
        // replay a CRL from before a revocation that has not yet lapsed, and time its answer so that a
        // check running alongside keeps the newer one first. So the comparison and the write are one
        // step, against whatever is kept at that moment, and the answer is whichever CRL won.
        var winner = _kept.AddOrUpdate(
            key,
            _ => new Kept(fetched, now),
            (_, existing) => CrlVerification.Unexpired(existing.Crl, now) && fetched.ThisUpdate < existing.Crl.ThisUpdate
                ? existing
                : new Kept(fetched, now));
        return (winner.Crl, null);
    }

    private async Task<(CrlDocument? Crl, string Why)> FetchAsync(Uri url, X509Certificate2 issuer, CancellationToken ct)
    {
        byte[] body;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(fetchTimeout);
        try
        {
            body = await OutboundFetch.GetBoundedAsync(
                client, url, "application/pkix-crl", "CRL", OutboundFetch.MaxCrlBytes, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return (null, $"the CRL at {url} did not arrive within {fetchTimeout.TotalSeconds} seconds");
        }
        catch (HttpRequestException e)
        {
            return (null, $"the CRL at {url} could not be fetched: {e.Message}");
        }

        CrlDocument crl;
        try
        {
            crl = CrlDocument.Read(CrlVerification.Der(body));
        }
        catch (AsnContentException)
        {
            return (null, $"the document at {url} is not a CRL");
        }

        string? refused;
        try
        {
            refused = CrlVerification.Unverified(crl, issuer, clock.GetUtcNow());
        }
        catch (CryptographicException)
        {
            // The issuer's key usage does not read; the platform reads it lazily.
            refused = "cannot be checked against its issuer's certificate";
        }

        return refused is null ? (crl, string.Empty) : (null, $"the CRL at {url} {refused}");
    }
}
