using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Tessio.Verifier.Trust.Tests;

/// <summary>
/// Revocation checking of a built chain, against CRLs served from a local listener.
/// </summary>
/// <remarks>
/// What belongs here: what <see cref="CertificateRevocationPolicy"/> changes about a verdict and which
/// URLs it lets the platform fetch.
/// <para>
/// The platform keeps the CRLs it fetches in a cache that outlives the test run, found by the issuer's
/// name and the URL rather than by the key. The listener's port is reused across runs, so with fixed
/// names a test could be answered by a CRL another test cached, signed by another key. Every test
/// therefore names its certificate authorities uniquely.
/// </para>
/// </remarks>
public sealed class CertificateRevocationTests : IDisposable
{
    private const string Issuer = "https://issuer.example";

    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<string, byte[]> _served = new();
    private readonly ConcurrentQueue<string> _requested = new();

    public CertificateRevocationTests()
    {
        _listener.Start();
        _ = Task.Run(ServeAsync);
    }

    private string Url(string path) => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/{path}";

    [Fact]
    public async Task Without_a_policy_a_revoked_leaf_is_trusted_and_nothing_is_fetched()
    {
        using var pki = Pki();
        Serve(pki, revokeLeaf: true);

        var status = await new StaticTrustListResolver([Issuer], trustAnchors: [pki.Root])
            .ResolveAsync(Issuer, pki.Presented);

        Assert.True(status.Trusted, status.Reason);
        Assert.Empty(_requested);
    }

    [Fact]
    public async Task A_clean_chain_is_trusted_after_both_crls_are_read()
    {
        using var pki = Pki();
        Serve(pki);

        var status = await Resolver(pki, required: true).ResolveAsync(Issuer, pki.Presented);

        Assert.True(status.Trusted, status.Reason);
        Assert.Contains("root.crl", _requested);
        Assert.Contains("intermediate.crl", _requested);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_revoked_leaf_is_refused_whether_or_not_its_anchor_requires_status(bool required)
    {
        using var pki = Pki();
        Serve(pki, revokeLeaf: true);

        var status = await Resolver(pki, required).ResolveAsync(Issuer, pki.Presented);

        Assert.False(status.Trusted);
        Assert.Contains($"'{pki.Leaf.Subject}' is revoked", status.Reason, StringComparison.Ordinal);
        Assert.Equal(pki.Root.Subject, status.TrustAnchorSubject);
    }

    [Fact]
    public async Task A_revoked_intermediate_is_refused()
    {
        using var pki = Pki();
        Serve(pki, revokeIntermediate: true);

        var status = await Resolver(pki, required: false).ResolveAsync(Issuer, pki.Presented);

        Assert.False(status.Trusted);
        Assert.Contains($"'{pki.Intermediate.Subject}' is revoked", status.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_unreachable_crl_is_refused_under_an_anchor_that_requires_status()
    {
        using var pki = Pki();

        var status = await Resolver(pki, required: true).ResolveAsync(Issuer, pki.Presented);

        Assert.False(status.Trusted);
        Assert.Contains("could not be established", status.Reason, StringComparison.Ordinal);
        Assert.NotEmpty(_requested);
    }

    [Fact]
    public async Task An_unreachable_crl_is_trusted_under_an_anchor_that_does_not_require_status()
    {
        using var pki = Pki();

        var status = await Resolver(pki, required: false).ResolveAsync(Issuer, pki.Presented);

        Assert.True(status.Trusted, status.Reason);
        Assert.NotEmpty(_requested);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task A_chain_naming_no_crl_has_no_established_status(bool required, bool trusted)
    {
        // A certificate without a CRL Distribution Point gives the platform nothing to check against.
        using var pki = Pki(withCrlUrls: false);

        var status = await Resolver(pki, required).ResolveAsync(Issuer, pki.Presented);

        Assert.Equal(trusted, status.Trusted);
        Assert.Empty(_requested);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task A_lapsed_crl_is_no_established_status(bool required, bool trusted)
    {
        using var pki = Pki();
        Serve(pki, lapsed: true);

        var status = await Resolver(pki, required).ResolveAsync(Issuer, pki.Presented);

        Assert.Equal(trusted, status.Trusted);
        Assert.NotEmpty(_requested);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task A_crl_its_issuer_did_not_sign_is_no_established_status(bool required, bool trusted)
    {
        // Served at the leaf's CRL URL, signed by a key with the intermediate's name. CRLs travel over
        // plain HTTP, so anyone on the path can answer with one. It cannot make a revoked certificate
        // look good, only make its status unknown, which is what dropping the connection does too.
        using var pki = Pki();
        Serve(pki);
        using var impostorKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var impostor = CaRequest(pki.Intermediate.Subject, impostorKey)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-60), DateTimeOffset.UtcNow.AddYears(1));
        _served["intermediate.crl"] = Crl(impostor, null);

        var status = await Resolver(pki, required).ResolveAsync(Issuer, pki.Presented);

        Assert.Equal(trusted, status.Trusted);
    }

    [Fact]
    public async Task A_chain_refused_for_another_reason_makes_no_request()
    {
        // The chain reaches the anchor, but its leaf has expired. A platform build with online revocation
        // fetches CRLs for such a chain, so revocation is checked only on one that has already passed
        // every other check. Until then, its URLs may be whatever its presenter chose.
        using var pki = Pki(leafExpired: true);
        Serve(pki);

        var status = await Resolver(pki, required: true).ResolveAsync(Issuer, pki.Presented);
        await Task.Delay(TimeSpan.FromMilliseconds(500));

        Assert.False(status.Trusted);
        Assert.Empty(_requested);
    }

    [Fact]
    public async Task The_requirement_holds_only_under_the_anchor_it_names()
    {
        // Two anchors, the other one strict. This chain anchors on the lenient one, so its unknown status
        // passes.
        using var pki = Pki();
        using var strictKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var strictRoot = CaRequest($"CN=Strict Root {Guid.NewGuid():N}", strictKey)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var resolver = new StaticTrustListResolver([Issuer], "static", [pki.Root, strictRoot], null,
            new CertificateRevocationPolicy { AnchorsRequiringStatus = [strictRoot], FetchTimeout = TimeSpan.FromSeconds(2) });

        var status = await resolver.ResolveAsync(Issuer, pki.Presented);

        Assert.True(status.Trusted, status.Reason);
    }

    [Fact]
    public async Task The_requirement_names_its_anchor_by_bytes_not_by_object()
    {
        using var pki = Pki();
        using var sameRoot = Copy(pki.Root);
        var resolver = new StaticTrustListResolver([Issuer], "static", [pki.Root], null,
            new CertificateRevocationPolicy { AnchorsRequiringStatus = [sameRoot], FetchTimeout = TimeSpan.FromSeconds(2) });

        var status = await resolver.ResolveAsync(Issuer, pki.Presented);

        Assert.False(status.Trusted);
        Assert.Contains("could not be established", status.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void A_required_certificate_that_is_not_an_anchor_is_refused_when_the_resolver_is_built()
    {
        using var pki = Pki();
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = CaRequest("CN=Not An Anchor", otherKey)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        var ex = Assert.Throws<ArgumentException>(() => new StaticTrustListResolver([Issuer], "static", [pki.Root], null,
            new CertificateRevocationPolicy { AnchorsRequiringStatus = [other] }));

        Assert.Contains("not a configured trust anchor", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_required_intermediate_is_refused_when_the_resolver_is_built()
    {
        // Configured as an anchor, but a chain always ends on its root, so the requirement would never apply.
        using var pki = Pki();

        var ex = Assert.Throws<ArgumentException>(() => new StaticTrustListResolver(
            [Issuer], "static", [pki.Root, pki.Intermediate], null,
            new CertificateRevocationPolicy { AnchorsRequiringStatus = [pki.Intermediate] }));

        Assert.Contains("not self-signed", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(61)]
    public void A_fetch_timeout_outside_what_the_platform_honours_is_refused(int seconds)
    {
        // The platform reads zero as its own default. It caps any value at one minute.
        Assert.Throws<ArgumentOutOfRangeException>(() => new StaticTrustListResolver([Issuer], "static", [], null,
            new CertificateRevocationPolicy { FetchTimeout = TimeSpan.FromSeconds(seconds) }));
    }

    private static X509Certificate2 Copy(X509Certificate2 certificate) =>
#if NET9_0_OR_GREATER
        X509CertificateLoader.LoadCertificate(certificate.RawData);
#else
        new(certificate.RawData);
#endif

    private static StaticTrustListResolver Resolver(TestPki pki, bool required) =>
        new([Issuer], "static", [pki.Root], null, new CertificateRevocationPolicy
        {
            AnchorsRequiringStatus = required ? [pki.Root] : [],
            FetchTimeout = TimeSpan.FromSeconds(2),
        });

    // Serves a CRL for each CA, listing what the test revokes.
    private void Serve(TestPki pki, bool revokeLeaf = false, bool revokeIntermediate = false, bool lapsed = false)
    {
        _served["root.crl"] = Crl(pki.Root, revokeIntermediate ? pki.Intermediate : null, lapsed);
        _served["intermediate.crl"] = Crl(pki.Intermediate, revokeLeaf ? pki.Leaf : null, lapsed);
    }

    private static byte[] Crl(X509Certificate2 issuer, X509Certificate2? revoked, bool lapsed = false)
    {
        var builder = new CertificateRevocationListBuilder();
        if (revoked is not null)
        {
            builder.AddEntry(revoked, DateTimeOffset.UtcNow.AddDays(-3), X509RevocationReason.KeyCompromise);
        }

        var thisUpdate = DateTimeOffset.UtcNow.AddDays(lapsed ? -10 : 0).AddMinutes(-5);
        var nextUpdate = lapsed ? DateTimeOffset.UtcNow.AddDays(-2) : DateTimeOffset.UtcNow.AddDays(1);
        return builder.Build(issuer, BigInteger.One, nextUpdate, HashAlgorithmName.SHA256, thisUpdate: thisUpdate);
    }

    private static CertificateRequest CaRequest(string subject, ECDsa key)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request;
    }

    // Root -> intermediate -> leaf. The intermediate's status is in the root's CRL, the leaf's in the
    // intermediate's, as with any two-level CA, unless the test wants certificates that name no CRL.
    private TestPki Pki(bool withCrlUrls = true, bool leafExpired = false)
    {
        var now = DateTimeOffset.UtcNow;
        var run = Guid.NewGuid().ToString("N");
        var root = CaRequest($"CN=Revocation Test Root {run}", _rootKey).CreateSelfSigned(now.AddDays(-60), now.AddYears(1));

        var intermediateRequest = CaRequest($"CN=Revocation Test Intermediate {run}", _intermediateKey);
        if (withCrlUrls)
        {
            intermediateRequest.CertificateExtensions.Add(
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([Url("root.crl")]));
        }

        using var intermediatePublic = intermediateRequest.Create(
            root, now.AddDays(-60), now.AddMonths(6), RandomNumberGenerator.GetBytes(8));
        var intermediate = intermediatePublic.CopyWithPrivateKey(_intermediateKey);

        var leafRequest = new CertificateRequest($"CN=Revocation Test Leaf {run}", _leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        if (withCrlUrls)
        {
            leafRequest.CertificateExtensions.Add(
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([Url("intermediate.crl")]));
        }

        var leaf = leafExpired
            ? leafRequest.Create(intermediate, now.AddDays(-30), now.AddDays(-1), RandomNumberGenerator.GetBytes(8))
            : leafRequest.Create(intermediate, now.AddMinutes(-5), now.AddMonths(3), RandomNumberGenerator.GetBytes(8));

        return new TestPki(root, intermediate, leaf);
    }

    private async Task ServeAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException)
            {
                return;
            }

            using (client)
            {
                var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                var path = ((await reader.ReadLineAsync())?.Split(' ') is [_, var target, ..] ? target : "/").TrimStart('/');
                _requested.Enqueue(path);
                var body = _served.TryGetValue(path, out var crl) ? crl : null;
                var head = body is null
                    ? "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    : $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(head));
                if (body is not null)
                {
                    await stream.WriteAsync(body);
                }
            }
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        _stop.Dispose();
        _rootKey.Dispose();
        _intermediateKey.Dispose();
        _leafKey.Dispose();
    }

    // Both CAs keep their private keys, because each signs its own CRL.
    private sealed class TestPki(X509Certificate2 root, X509Certificate2 intermediate, X509Certificate2 leaf)
        : IDisposable
    {
        public X509Certificate2 Root { get; } = root;

        public X509Certificate2 Intermediate { get; } = intermediate;

        public X509Certificate2 Leaf { get; } = leaf;

        public ReadOnlyMemory<byte>[] Presented => [Leaf.RawData, Intermediate.RawData];

        public void Dispose()
        {
            Root.Dispose();
            Intermediate.Dispose();
            Leaf.Dispose();
        }
    }
}
