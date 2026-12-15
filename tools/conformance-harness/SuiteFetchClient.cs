// What belongs here: the one HTTP client the harness's verifiers fetch with. The remarks say why it is not the library's.

using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.ConformanceHarness;

/// <summary>
/// The client the harness's verifiers use for status lists and other fetches a credential causes. It reaches
/// the suite's own host and nothing else.
/// </summary>
/// <remarks>
/// <para>
/// The library's default client refuses every address outside the public internet, which is right for a
/// deployment and wrong here: the local suite runs in Docker, so its host resolves to a private address. With
/// the default client every credential that carries a status list fails as status_unresolvable, the positive
/// modules fail and the revocation modules refuse for the wrong reason. The suite started issuing such
/// credentials in its later releases, so a harness on an older suite never saw it.
/// </para>
/// <para>
/// So this client allows one host, the suite's, named by the issuer the harness trusts. It refuses every other
/// one. The verifiers' documentation says a supplied client gets none of the default's address check,
/// redirect refusal or proxy refusal, so this one applies its own: one host, no redirects, no proxy. The suite
/// serves a self-signed certificate, which is accepted for that host only. The library's own guard is tested by
/// its own tests and is not what these modules are about.
/// </para>
/// </remarks>
internal static class SuiteFetchClient
{
    public static HttpClient For(Uri suiteIssuer)
    {
        var host = suiteIssuer.Host;
        var port = suiteIssuer.Port;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectCallback = async (context, ct) =>
            {
                if (!string.Equals(context.DnsEndPoint.Host, host, StringComparison.OrdinalIgnoreCase)
                    || context.DnsEndPoint.Port != port)
                {
                    throw new HttpRequestException(
                        $"The harness fetches only from the suite at '{host}:{port}', not "
                        + $"'{context.DnsEndPoint.Host}:{context.DnsEndPoint.Port}'.");
                }

                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(context.DnsEndPoint, ct).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
            SslOptions = new SslClientAuthenticationOptions
            {
                // The handshake fetches nothing, as in the library's own client: no intermediate download and no
                // online revocation check, either of which would reach a host the certificate names.
                CertificateChainPolicy = new X509ChainPolicy
                {
                    TrustMode = X509ChainTrustMode.System,
                    DisableCertificateDownloads = true,
                    RevocationMode = X509RevocationMode.NoCheck,
                },

                // The connect callback already refused every other host and port. The suite's nginx serves a
                // certificate it signs itself at build time, for a name other than the suite's host, so a valid
                // chain passes. So does a certificate whose own key verifies its signature.
                RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                    errors == SslPolicyErrors.None
                    || (certificate is X509Certificate2 own && IsSelfSigned(own)),
            },
        };

        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
    }

    // Self-signed in fact, not by name: a chain built with only this certificate trusted ends at itself.
    private static bool IsSelfSigned(X509Certificate2 certificate)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(certificate);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        return chain.Build(certificate) && chain.ChainElements.Count == 1;
    }
}
