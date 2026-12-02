// What belongs here: getting a CRL that verified against its issuer through OutboundFetch. Also what is
// kept between checks: CRLs that verified and fetches that failed. What a CRL says about one certificate is
// CrlChecker's.

using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust;

/// <summary>
/// The current verified CRL at a URL for an issuer. When there is none, why. One per resolver, through its
/// <see cref="CrlChecker"/>, so what it keeps lives as long as the trust configuration it serves.
/// </summary>
/// <param name="client">Fetches the CRLs.</param>
/// <param name="fetchTimeout">How long each fetch may take.</param>
/// <param name="clock">For whether a CRL is current and how long anything is kept.</param>
internal sealed class CrlSource(HttpClient client, TimeSpan fetchTimeout, TimeProvider clock)
{
    /// <summary>
    /// How long a verified CRL is reused before it is fetched again, unless its nextUpdate comes first.
    /// A CA may publish before its nextUpdate. A root's CRL can run for a year.
    /// </summary>
    internal static readonly TimeSpan RefetchAfter = TimeSpan.FromHours(1);

    /// <summary>
    /// How long a fetch that failed is remembered before the URL is asked again. A host that does not
    /// answer then costs the fetch timeout once a minute rather than on every check. The price is that a CRL
    /// published in that minute is not read until it ends: the status meanwhile is what it was after the
    /// failure, from a kept CRL that has not reached its nextUpdate or unknown.
    /// </summary>
    internal static readonly TimeSpan RetryFailedAfter = TimeSpan.FromMinutes(1);

    /// <summary>
    /// The most CRLs kept. Failures are counted apart, up to the same number. When either is full,
    /// entries that no longer count are dropped to make room. With none to drop, the new one is used but
    /// not kept.
    /// </summary>
    internal const int MaxEntries = 256;

    private readonly ConcurrentDictionary<string, Kept> _kept = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Failed> _failed = new(StringComparer.Ordinal);

    private sealed record Kept(CrlDocument Crl, DateTimeOffset FetchedAt);

    private sealed record Failed(string Why, DateTimeOffset At);

    /// <summary>How long each fetch may take.</summary>
    internal TimeSpan FetchTimeout => fetchTimeout;

    /// <summary>The CRL at <paramref name="url"/> for <paramref name="issuer"/>. When there is none, why.</summary>
    /// <remarks>
    /// <paramref name="wait"/> ends only the wait: a fetch already running carries on to its own timeout, so
    /// what it finds is kept for the next check. <paramref name="caller"/> ends the fetch as well and leaves
    /// nothing remembered. A cancelled caller gets only a CRL kept within the hour. A kept CRL past its hour
    /// answers only after a fetch of it has failed, never because the wait ended first.
    /// </remarks>
    internal async Task<(CrlDocument? Crl, string? Why)> CurrentAsync(
        Uri url, X509Certificate2 issuer, CancellationToken wait, CancellationToken caller)
    {
        var key = Key(url, issuer);
        var now = clock.GetUtcNow();
        _kept.TryGetValue(key, out var kept);
        if (Fresh(kept, now))
        {
            return (kept!.Crl, null);
        }

        string why;
        if (_failed.TryGetValue(key, out var failed) && Recent(failed, now))
        {
            why = failed.Why;
        }
        else
        {
            // A wait that is already over starts nothing.
            wait.ThrowIfCancellationRequested();
            CrlDocument? fetched;
            (fetched, why) = await FetchAndKeepAsync(key, url, issuer, caller).WaitAsync(wait).ConfigureAwait(false);
            if (fetched is not null)
            {
                return (fetched, null);
            }
        }

        // A fetch that failed leaves a kept CRL in use until its own nextUpdate.
        caller.ThrowIfCancellationRequested();
        return kept is not null && CrlVerification.Unexpired(kept.Crl, now) ? (kept.Crl, null) : (null, why);
    }

    /// <summary>
    /// The CRL kept for <paramref name="url"/> and <paramref name="issuer"/> while it may be used without a
    /// fetch. Null when there is none.
    /// </summary>
    internal CrlDocument? KeptCrl(Uri url, X509Certificate2 issuer) =>
        _kept.TryGetValue(Key(url, issuer), out var kept) && Fresh(kept, clock.GetUtcNow()) ? kept.Crl : null;

    // A kept CRL is used without fetching for an hour but never past its own nextUpdate.
    private static bool Fresh(Kept? kept, DateTimeOffset now) =>
        kept is not null && kept.FetchedAt + RefetchAfter > now && CrlVerification.Unexpired(kept.Crl, now);

    // A failure stands in for a fetch for a minute.
    private static bool Recent(Failed failed, DateTimeOffset now) => failed.At + RetryFailedAfter > now;

    // Keyed by the whole issuer certificate too, not only its key: the CRL was verified against its name
    // and key usage as well. A certificate reissued under another name with the same key must be checked
    // again.
    private static string Key(Uri url, X509Certificate2 issuer) =>
        $"{url.AbsoluteUri} {Convert.ToHexString(SHA256.HashData(issuer.RawData))}";

    private async Task<(CrlDocument? Crl, string Why)> FetchAndKeepAsync(
        string key, Uri url, X509Certificate2 issuer, CancellationToken caller)
    {
        CrlDocument? fetched;
        string why;
        try
        {
            (fetched, why) = await FetchAsync(url, issuer, caller).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (caller.IsCancellationRequested)
        {
            // The caller gave up, which says nothing about the CRL.
            return (null, "the check was cancelled");
        }

        var now = clock.GetUtcNow();
        if (fetched is null)
        {
            if (Room(_failed, failed => Recent(failed, now), key))
            {
                _failed[key] = new Failed(why, now);
            }

            return (null, why);
        }

        if (!Room(_kept, kept => CrlVerification.Unexpired(kept.Crl, now), key))
        {
            return (fetched, string.Empty);
        }

        // An older CRL never replaces a newer one that is still current. Anyone on a plain-HTTP path can
        // replay a CRL from before a revocation that has not yet lapsed. Two fetches of one URL can finish in
        // either order. So the comparison and the write are one step, against whatever is kept at that
        // moment. The answer is whichever CRL won.
        var winner = _kept.AddOrUpdate(
            key,
            _ => new Kept(fetched, now),
            (_, existing) => CrlVerification.Unexpired(existing.Crl, now) && fetched.ThisUpdate < existing.Crl.ThisUpdate
                ? existing
                : new Kept(fetched, now));
        return (winner.Crl, string.Empty);
    }

    // Whether there is room for key, after dropping entries that no longer count.
    private static bool Room<T>(ConcurrentDictionary<string, T> entries, Func<T, bool> stillCounts, string key)
    {
        if (entries.ContainsKey(key) || entries.Count < MaxEntries)
        {
            return true;
        }

        foreach (var stale in entries.Where(e => !stillCounts(e.Value)).ToList())
        {
            entries.TryRemove(stale);
        }

        return entries.Count < MaxEntries;
    }

    private async Task<(CrlDocument? Crl, string Why)> FetchAsync(Uri url, X509Certificate2 issuer, CancellationToken caller)
    {
        byte[] body;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(caller);
        deadline.CancelAfter(fetchTimeout);
        try
        {
            body = await OutboundFetch.GetBoundedAsync(
                client, url, "application/pkix-crl", "CRL", OutboundFetch.MaxCrlBytes, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!caller.IsCancellationRequested)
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
