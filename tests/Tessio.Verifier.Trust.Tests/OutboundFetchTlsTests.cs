using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust.Tests;

/// <summary>
/// The TLS handshake of the library's own client. A server's certificate can name URLs (its issuer's,
/// its CRL's, an OCSP responder) that the platform would fetch with its own HTTP, outside the connect
/// check. These tests serve such a certificate on loopback and count what the platform asks for.
/// </summary>
public sealed class OutboundFetchTlsTests : IDisposable
{
    private readonly CrlServer _named = new();
    private readonly TcpListener _tls = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();

    public OutboundFetchTlsTests() => _tls.Start();

    [Fact]
    public async Task The_handshake_fetches_nothing_a_server_certificate_names()
    {
        using var leaf = LeafNamingLoopbackUrls();
        _ = Task.Run(() => ServeTlsAsync(leaf));

        // The connect check is replaced only so the request reaches this loopback server. What the
        // platform would fetch during the handshake never passes through that check anyway.
        using var client = new HttpClient(OutboundFetch.CreateHandler(ConnectToLoopbackAsync));
        var port = ((IPEndPoint)_tls.LocalEndpoint).Port;

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(new Uri($"https://localhost:{port}/")));
        await Task.Delay(TimeSpan.FromMilliseconds(500));

        Assert.Empty(_named.Requested);
    }

    // A leaf for localhost whose issuer is nowhere the client can find it. Its Authority Information
    // Access and CRL Distribution Points name the counting server.
    private X509Certificate2 LeafNamingLoopbackUrls()
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=TLS Test Issuing CA", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
            [_named.Url("ocsp")], [_named.Url("issuer.cer")]));
        request.CertificateExtensions.Add(
            CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([_named.Url("leaf.crl")]));
        using var leaf = request.Create(ca, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMonths(1), [1, 2, 3, 4]);
        using var withKey = leaf.CopyWithPrivateKey(key);

        // Exported and loaded again, because a server certificate's key must be one the platform can use
        // for the handshake, which an ephemeral key on Linux is not.
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null);
#else
        return new X509Certificate2(withKey.Export(X509ContentType.Pfx));
#endif
    }

    private async Task ServeTlsAsync(X509Certificate2 certificate)
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient connection;
            try
            {
                connection = await _tls.AcceptTcpClientAsync(_stop.Token);
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException)
            {
                return;
            }

            using (connection)
            await using (var tls = new SslStream(connection.GetStream()))
            {
                try
                {
                    // Offline, so the counting server hears only the client: a server completes its own
                    // chain for the handshake and would otherwise fetch the issuer the leaf names.
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificateContext = SslStreamCertificateContext.Create(certificate, null, offline: true),
                    });
                }
                catch (Exception e) when (e is IOException or AuthenticationException)
                {
                    // The client refusing the certificate is the expected end.
                }
            }
        }
    }

    private async ValueTask<Stream> ConnectToLoopbackAsync(SocketsHttpConnectionContext context, CancellationToken ct)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(IPAddress.Loopback, context.DnsEndPoint.Port, ct);
        return new NetworkStream(socket, ownsSocket: true);
    }

    public void Dispose()
    {
        _stop.Cancel();
        _tls.Stop();
        _stop.Dispose();
        _named.Dispose();
    }
}
