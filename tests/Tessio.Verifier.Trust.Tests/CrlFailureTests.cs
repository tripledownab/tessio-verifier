using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust.Tests;

/// <summary>
/// What a CRL that cannot be had costs: how often it is asked for again and how many checks wait on one
/// host that does not answer.
/// </summary>
public sealed class CrlFailureTests : CrlTestBase
{
    // For a host that does not answer, so a test waits it out quickly.
    private static readonly TimeSpan FetchTimeout = TimeSpan.FromSeconds(1);

    [Fact]
    public async Task A_crl_that_could_not_be_fetched_is_not_asked_for_again_for_a_minute()
    {
        using var subject = Subject(Cdp("ca.crl"));
        var checker = Checker();

        await checker.CheckAsync(subject, _ca, default);
        _clock.Now += TimeSpan.FromSeconds(59);
        var (answer, why) = await checker.CheckAsync(subject, _ca, default);

        Assert.Equal(CrlAnswer.Unknown, answer);
        Assert.Contains("404", why, StringComparison.Ordinal);
        Assert.Single(_server.Requested);

        _clock.Now += TimeSpan.FromSeconds(2);
        _server.Served["ca.crl"] = Crl();

        Assert.Equal(CrlAnswer.NotRevoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        Assert.Equal(2, _server.Requested.Count);
    }

    [Fact]
    public async Task A_host_that_does_not_answer_costs_the_timeout_once()
    {
        using var subject = Subject(Cdp("ca.crl"));
        _server.Delayed["ca.crl"] = Timeout.InfiniteTimeSpan;
        var checker = new CrlChecker(Loopback, FetchTimeout, _clock);
        var (_, first) = await checker.CheckAsync(subject, _ca, default);

        var again = Stopwatch.StartNew();
        var (answer, why) = await checker.CheckAsync(subject, _ca, default);
        again.Stop();

        // The configured timeout ended the fetch. Had only the library's request cap (OutboundFetch.RequestTimeout)
        // ended it, the fetch would have waited the cap out and the reason would read "could not be fetched: The CRL
        // did not arrive within" the cap's seconds, which "did not arrive" alone matches too.
        Assert.Contains($"did not arrive within {FetchTimeout.TotalSeconds} seconds", first, StringComparison.Ordinal);
        Assert.Equal(CrlAnswer.Unknown, answer);
        Assert.Contains("did not arrive", why, StringComparison.Ordinal);
        Assert.True(again.Elapsed < TimeSpan.FromMilliseconds(300), $"the second check took {again.Elapsed}");
        Assert.Single(_server.Requested);
    }

    [Fact]
    public async Task A_caller_that_has_already_given_up_starts_no_fetch()
    {
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl();
        var checker = Checker();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => checker.CheckAsync(subject, _ca, new CancellationToken(canceled: true)));
        await Task.Delay(TimeSpan.FromMilliseconds(500));

        Assert.Empty(_server.Requested);
        Assert.Equal(CrlAnswer.NotRevoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
    }

    [Fact]
    public async Task A_location_that_does_not_answer_does_not_hide_one_that_lists_the_certificate()
    {
        // Tried one after the other, the dead location would use up the whole wait and the revocation at
        // the second would never be read.
        using var subject = Subject(Cdp("dead.crl", also: "ca.crl"));
        _server.Delayed["dead.crl"] = System.Threading.Timeout.InfiniteTimeSpan;
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());
        // The fetch's own limit is well past the wait, so only an answer on arrival is in time.
        var checker = new CrlChecker(Loopback, TimeSpan.FromSeconds(30), _clock);
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(2));

        var (answer, _) = await checker.CheckAsync(subject, _ca, budget.Token);

        Assert.Equal(CrlAnswer.Revoked, answer);
    }

    [Fact]
    public async Task One_location_that_lists_the_certificate_outweighs_another_that_does_not()
    {
        using var subject = Subject(Cdp("clean.crl", also: "listing.crl"));
        _server.Served["clean.crl"] = Crl();
        _server.Served["listing.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());
        _server.Delayed["listing.crl"] = TimeSpan.FromMilliseconds(300);
        var checker = Checker();

        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
    }

    [Fact]
    public async Task A_kept_crl_answers_while_another_location_stays_down()
    {
        using var subject = Subject(Cdp("dead.crl", also: "ca.crl"));
        _server.Delayed["dead.crl"] = System.Threading.Timeout.InfiniteTimeSpan;
        _server.Served["ca.crl"] = Crl();
        var checker = new CrlChecker(Loopback, TimeSpan.FromSeconds(3), _clock);
        Assert.Equal(CrlAnswer.NotRevoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        var asked = _server.Requested.Count;

        // The dead location's failure is no longer remembered, but the CRL kept from the other answers.
        _clock.Now += TimeSpan.FromSeconds(61);
        var again = Stopwatch.StartNew();
        var (answer, _) = await checker.CheckAsync(subject, _ca, default);
        again.Stop();

        Assert.Equal(CrlAnswer.NotRevoked, answer);
        Assert.Equal(asked, _server.Requested.Count);
        Assert.True(again.Elapsed < TimeSpan.FromMilliseconds(300), $"the second check took {again.Elapsed}");
    }

    [Fact]
    public async Task A_crl_that_does_not_list_the_certificate_answers_when_the_wait_ends()
    {
        using var subject = Subject(Cdp("dead.crl", also: "ca.crl"));
        _server.Delayed["dead.crl"] = System.Threading.Timeout.InfiniteTimeSpan;
        _server.Served["ca.crl"] = Crl();
        var checker = new CrlChecker(Loopback, TimeSpan.FromSeconds(30), _clock);
        using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(2));

        Assert.Equal(CrlAnswer.NotRevoked, (await checker.CheckAsync(subject, _ca, wait.Token)).Answer);
    }

    [Fact]
    public async Task No_more_than_four_of_the_locations_a_certificate_names_are_asked()
    {
        var urls = Enumerable.Range(0, 6).Select(i => _server.Url($"ca-{i}.crl")).ToArray();
        using var subject = Subject(System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder
            .BuildCrlDistributionPointExtension(urls));
        var checker = new CrlChecker(Loopback, FetchTimeout, _clock);

        Assert.Equal(CrlAnswer.Unknown, (await checker.CheckAsync(subject, _ca, default)).Answer);
        Assert.Equal(["ca-0.crl", "ca-1.crl", "ca-2.crl", "ca-3.crl"], _server.Requested.Order());
    }

    [Fact]
    public async Task A_revocation_published_while_a_failure_is_remembered_is_read_once_the_minute_is_up()
    {
        // The price of remembering a failure, pinned: for that minute the CRL is not asked for.
        using var subject = Subject(Cdp("ca.crl"));
        var checker = Checker();
        Assert.Equal(CrlAnswer.Unknown, (await checker.CheckAsync(subject, _ca, default)).Answer);
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        _clock.Now += TimeSpan.FromSeconds(30);
        Assert.Equal(CrlAnswer.Unknown, (await checker.CheckAsync(subject, _ca, default)).Answer);

        _clock.Now += TimeSpan.FromSeconds(31);
        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
    }

    [Fact]
    public async Task When_the_wait_has_ended_a_location_that_answered_is_read_whatever_its_place()
    {
        // The second location answers from what it kept. The first, named before it, has nothing to give.
        using var subject = Subject(Cdp("first.crl", also: "second.crl"));
        _server.Served["second.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray(), lifetime: TimeSpan.FromDays(7));
        var checker = Checker();
        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);

        // An hour on, the second fails and is remembered, so its kept CRL is what it gives. The first hangs.
        _clock.Now += TimeSpan.FromMinutes(61);
        _server.Served.TryRemove("second.crl", out _);
        _server.Delayed["first.crl"] = System.Threading.Timeout.InfiniteTimeSpan;
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, budget.Token)).Answer);

        var (answer, _) = await checker.CheckAsync(subject, _ca, new CancellationToken(canceled: true));

        Assert.Equal(CrlAnswer.Revoked, answer);
    }

    [Fact]
    public async Task A_check_whose_wait_is_over_does_not_answer_from_a_crl_past_its_hour()
    {
        // Past the hour a kept CRL must be fetched again. Only a fetch that fails may fall back to it, so an
        // attacker who spends the wait cannot make an old CRL answer for one that has since revoked.
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl(lifetime: TimeSpan.FromDays(7));
        var checker = Checker();
        Assert.Equal(CrlAnswer.NotRevoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        _clock.Now += TimeSpan.FromMinutes(61);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => checker.CheckAsync(subject, _ca, new CancellationToken(canceled: true)));
        Assert.Single(_server.Requested);
    }

    [Fact]
    public async Task A_fetch_its_check_stopped_waiting_for_carries_on_and_is_remembered()
    {
        using var subject = Subject(Cdp("ca.crl"));
        _server.Delayed["ca.crl"] = Timeout.InfiniteTimeSpan;
        var checker = new CrlChecker(Loopback, FetchTimeout, _clock);
        using (var wait = new CancellationTokenSource(TimeSpan.FromMilliseconds(200)))
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => checker.CheckAsync(subject, _ca, wait.Token));
        }

        // The fetch runs to its own timeout and its failure is remembered, so the next check asks nothing. A
        // check whose wait is already over answers from a remembered failure and otherwise starts nothing, so it
        // shows when the failure is in without asking the server. A fixed pause raced a slow runner.
        var remembered = Stopwatch.StartNew();
        while (!await AnswersFromMemory(checker, subject))
        {
            Assert.True(remembered.Elapsed < FetchTimeout + TimeSpan.FromSeconds(10), "the fetch's failure was never remembered");
            await Task.Delay(50);
        }

        Assert.Equal(CrlAnswer.Unknown, (await checker.CheckAsync(subject, _ca, default)).Answer);
        Assert.Single(_server.Requested);
    }

    // Whether a check that cannot wait answers, which it does only from what an earlier fetch left behind.
    private async Task<bool> AnswersFromMemory(CrlChecker checker, X509Certificate2 subject)
    {
        try
        {
            await checker.CheckAsync(subject, _ca, new CancellationToken(canceled: true));
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    [Fact]
    public async Task A_caller_that_cancels_ends_its_fetch_and_nothing_is_remembered()
    {
        using var subject = Subject(Cdp("ca.crl"));
        _server.Delayed["ca.crl"] = Timeout.InfiniteTimeSpan;
        var checker = new CrlChecker(Loopback, FetchTimeout, _clock);
        using (var caller = new CancellationTokenSource(TimeSpan.FromMilliseconds(200)))
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => checker.CheckAsync(subject, _ca, caller.Token, caller.Token));
        }

        // Had the fetch carried on, its timeout would be remembered and the next check would ask nothing.
        await Task.Delay(FetchTimeout + TimeSpan.FromMilliseconds(500));
        await checker.CheckAsync(subject, _ca, default);
        Assert.Equal(2, _server.Requested.Count);
    }

    [Fact]
    public async Task An_answer_on_arrival_ends_the_fetches_of_the_other_locations()
    {
        // Left running, the dead location's fetch would time out and be remembered. The next check naming it
        // would then answer at once from that failure instead of waiting out a fetch of its own.
        using var subject = Subject(Cdp("listing.crl", also: "dead.crl"));
        _server.Served["listing.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());
        _server.Delayed["dead.crl"] = Timeout.InfiniteTimeSpan;
        var checker = new CrlChecker(Loopback, FetchTimeout, _clock);
        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);

        await Task.Delay(FetchTimeout + TimeSpan.FromMilliseconds(500));
        using var other = Subject(Cdp("dead.crl"));
        var next = Stopwatch.StartNew();
        await checker.CheckAsync(other, _ca, default);
        next.Stop();

        Assert.True(next.Elapsed >= FetchTimeout - TimeSpan.FromMilliseconds(100), $"the next check took {next.Elapsed}");
    }

    [Fact]
    public async Task A_caller_that_cancels_gets_no_answer_from_a_crl_past_its_hour()
    {
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl(lifetime: TimeSpan.FromDays(7));
        var checker = Checker();
        Assert.Equal(CrlAnswer.NotRevoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        _clock.Now += TimeSpan.FromMinutes(61);
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => checker.CheckAsync(subject, _ca, default, new CancellationToken(canceled: true)));
    }

    [Fact]
    public async Task A_kept_crl_that_lists_the_certificate_outweighs_a_kept_one_that_does_not()
    {
        // Both are kept from the first check. The second check answers from them without a fetch.
        using var subject = Subject(Cdp("clean.crl", also: "listing.crl"));
        _server.Served["clean.crl"] = Crl();
        _server.Served["listing.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());
        _server.Delayed["listing.crl"] = TimeSpan.FromMilliseconds(300);
        var checker = Checker();
        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);

        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        Assert.Equal(2, _server.Requested.Count);
    }

    [Fact]
    public async Task Failures_past_the_most_kept_are_not_remembered()
    {
        var checker = new CrlChecker(Loopback, FetchTimeout, _clock);
        for (var i = 0; i < CrlSource.MaxEntries; i++)
        {
            using var filler = Subject(Cdp($"missing-{i}.crl"));
            await checker.CheckAsync(filler, _ca, default);
        }

        using var subject = Subject(Cdp("ca.crl"));
        await checker.CheckAsync(subject, _ca, default);
        await checker.CheckAsync(subject, _ca, default);

        Assert.Equal(2, _server.Requested.Count(path => path == "ca.crl"));
    }
}
