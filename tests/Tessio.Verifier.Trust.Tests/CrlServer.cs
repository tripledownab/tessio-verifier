using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Tessio.Verifier.Trust.Tests;

/// <summary>
/// Serves CRLs over plain HTTP on loopback and records every path asked for, so a test can say what was
/// fetched and that nothing was.
/// </summary>
internal sealed class CrlServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();

    /// <summary>
    /// The client every CRL test fetches from this server with. No proxy, as the library's own client: the default
    /// handler consults the system's proxy settings first, which can cost time before loopback is even tried.
    /// </summary>
    public static HttpClient Client { get; } = new(new SocketsHttpHandler { UseProxy = false });

    /// <summary>
    /// The fetch budget for a test that expects its CRL to arrive and measures no time. Loopback answers in
    /// milliseconds, but on a loaded CI runner a test here has run past a two-second budget, and a test about
    /// something else should not fail on that. It is the cap the library puts on every request
    /// (<see cref="OutboundFetch.RequestTimeout"/>), so a larger budget would buy nothing. A test about timing
    /// sets its own budget, and a short one stays sensitive to a slow runner by design.
    /// </summary>
    public static TimeSpan ArrivesInTime => OutboundFetch.RequestTimeout;

    public CrlServer()
    {
        _listener.Start();
        _ = Task.Run(ServeAsync);
    }

    /// <summary>The body served at each path, without its leading slash. Any other path is a 404.</summary>
    public ConcurrentDictionary<string, byte[]> Served { get; } = new();

    /// <summary>Every path asked for, in order.</summary>
    public ConcurrentQueue<string> Requested { get; } = new();

    /// <summary>
    /// Paths answered only after the delay given, as a slow host. <see cref="Timeout.InfiniteTimeSpan"/> never
    /// answers, as a host that has gone dead.
    /// </summary>
    public ConcurrentDictionary<string, TimeSpan> Delayed { get; } = new();

    public string Url(string path) => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/{path}";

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

            // Each connection on its own, so one that hangs does not hold up the next.
            _ = Task.Run(() => AnswerAsync(client));
        }
    }

    private async Task AnswerAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                var path = ((await reader.ReadLineAsync())?.Split(' ') is [_, var target, ..] ? target : "/").TrimStart('/');
                Requested.Enqueue(path);
                if (Delayed.TryGetValue(path, out var delay))
                {
                    await Task.Delay(delay, _stop.Token);
                }

                var body = Served.TryGetValue(path, out var crl) ? crl : null;
                var head = body is null
                    ? "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    : $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(head));
                if (body is not null)
                {
                    await stream.WriteAsync(body);
                }
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or IOException)
            {
                // The server stopped or the client went away.
            }
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        _stop.Dispose();
    }
}
