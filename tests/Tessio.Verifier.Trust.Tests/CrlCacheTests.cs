using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust.Tests;

/// <summary>
/// How long a CRL is kept and what may replace it, measured on a clock the test moves.
/// </summary>
public sealed class CrlCacheTests : CrlTestBase
{
    [Fact]
    public async Task A_kept_crl_is_not_reused_for_another_certificate_with_the_same_key()
    {
        // The CRL names the first CA. A second CA certificate holds the same key under another name, so
        // a CRL kept by key alone would answer for it without its name ever being compared.
        using var subject = Subject(Cdp("ca.crl"));
        using var renamed = CaRequest("CN=CRL Test CA Renamed", crlSign: true)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        _server.Served["ca.crl"] = Crl();
        var checker = new CrlChecker(Loopback, TimeSpan.FromSeconds(2), _clock);

        Assert.Equal(CrlAnswer.NotRevoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        var (answer, why) = await checker.CheckAsync(subject, renamed, default);

        Assert.Equal(CrlAnswer.Unknown, answer);
        Assert.Contains("another name", why, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_kept_crl_is_fetched_again_after_an_hour()
    {
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl();
        var checker = Checker();
        await checker.CheckAsync(subject, _ca, default);
        _clock.Now += TimeSpan.FromMinutes(30);
        await checker.CheckAsync(subject, _ca, default);
        _clock.Now += TimeSpan.FromMinutes(31);
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());

        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        Assert.Equal(2, _server.Requested.Count);
    }

    [Fact]
    public async Task A_kept_crl_is_not_used_past_its_next_update()
    {
        // Within the hour, but the CRL said when it stops being current. The fetch then fails. The
        // kept one may not stand in for it.
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl(lifetime: TimeSpan.FromMinutes(20));
        var checker = Checker();
        Assert.Equal(CrlAnswer.NotRevoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        _clock.Now += TimeSpan.FromMinutes(30);
        _server.Served.TryRemove("ca.crl", out _);

        var (answer, why) = await checker.CheckAsync(subject, _ca, default);

        Assert.Equal(CrlAnswer.Unknown, answer);
        Assert.Contains("404", why, StringComparison.Ordinal);
        Assert.Equal(2, _server.Requested.Count);
    }

    [Fact]
    public async Task A_kept_crl_stands_in_while_a_fetch_fails_before_its_next_update()
    {
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());
        var checker = Checker();
        await checker.CheckAsync(subject, _ca, default);
        _clock.Now += TimeSpan.FromMinutes(61);
        _server.Served.TryRemove("ca.crl", out _);

        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        Assert.Equal(2, _server.Requested.Count);
    }

    [Fact]
    public async Task An_older_crl_does_not_replace_a_newer_one_that_listed_the_certificate()
    {
        // A replayed CRL from before the revocation, still before its own nextUpdate.
        using var subject = Subject(Cdp("ca.crl"));
        var before = Crl(thisUpdate: _clock.GetUtcNow().AddDays(-3), lifetime: TimeSpan.FromDays(7));
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray());
        var checker = Checker();
        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        _clock.Now += TimeSpan.FromMinutes(61);
        _server.Served["ca.crl"] = before;

        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
    }

    [Fact]
    public async Task An_older_crl_that_arrives_after_a_newer_one_was_kept_by_another_check_loses()
    {
        // Check A is answered with the replay, held until check B has fetched and kept the newer CRL. A
        // must not answer from the replay or replace what B kept.
        using var subject = Subject(Cdp("ca.crl"));
        var replay = Crl(thisUpdate: _clock.GetUtcNow().AddDays(-3), lifetime: TimeSpan.FromDays(7));
        var current = Crl(revoked: subject.SerialNumberBytes.ToArray());
        var bKept = new TaskCompletionSource();
        using var client = new HttpClient(new Scripted(async call =>
        {
            if (call == 1)
            {
                await bKept.Task;
                return replay;
            }

            return current;
        }));
        var checker = new CrlChecker(client, TimeSpan.FromSeconds(5), _clock);

        var a = checker.CheckAsync(subject, _ca, default);
        var b = await checker.CheckAsync(subject, _ca, default);
        bKept.SetResult();

        Assert.Equal(CrlAnswer.Revoked, b.Answer);
        Assert.Equal(CrlAnswer.Revoked, (await a).Answer);
        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
    }

    [Fact]
    public async Task An_older_crl_that_is_current_replaces_a_newer_one_that_has_lapsed()
    {
        // The kept CRL listed the certificate and has passed its nextUpdate. The one fetched now is older
        // but current, so it answers, and a lapsed CRL does not.
        using var subject = Subject(Cdp("ca.crl"));
        _server.Served["ca.crl"] = Crl(revoked: subject.SerialNumberBytes.ToArray(), lifetime: TimeSpan.FromMinutes(20));
        var checker = Checker();
        Assert.Equal(CrlAnswer.Revoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        _clock.Now += TimeSpan.FromMinutes(30);
        _server.Served["ca.crl"] = Crl(thisUpdate: _clock.GetUtcNow().AddDays(-1), lifetime: TimeSpan.FromDays(7));

        Assert.Equal(CrlAnswer.NotRevoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
    }

    [Fact]
    public async Task When_the_cache_is_full_lapsed_crls_make_room()
    {
        // Every filler CRL lapses after twenty minutes; the one fetched afterwards is current.
        var lifetime = TimeSpan.FromMinutes(20);
        var handler = new Scripted(_ => Task.FromResult(Crl(lifetime: lifetime)));
        using var client = new HttpClient(handler);
        var checker = new CrlChecker(client, TimeSpan.FromSeconds(5), _clock);
        for (var i = 0; i < CrlChecker.MaxEntries; i++)
        {
            using var filler = Subject(Cdp($"filler-{i}.crl"));
            await checker.CheckAsync(filler, _ca, default);
        }

        _clock.Now += TimeSpan.FromMinutes(30);
        lifetime = TimeSpan.FromDays(1);
        using var subject = Subject(Cdp("ca.crl"));
        Assert.Equal(CrlAnswer.NotRevoked, (await checker.CheckAsync(subject, _ca, default)).Answer);
        var calls = handler.Calls;

        // Kept, so the second check fetches nothing.
        await checker.CheckAsync(subject, _ca, default);

        Assert.Equal(calls, handler.Calls);
    }

    // Answers every request with what the script returns for that call, numbered from one.
    private sealed class Scripted(Func<int, Task<byte[]>> answer) : HttpMessageHandler
    {
        private int _calls;

        public int Calls => _calls;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            new(System.Net.HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(await answer(Interlocked.Increment(ref _calls))),
            };
    }
}
