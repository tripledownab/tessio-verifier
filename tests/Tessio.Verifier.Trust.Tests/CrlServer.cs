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

    public CrlServer()
    {
        _listener.Start();
        _ = Task.Run(ServeAsync);
    }

    /// <summary>The body served at each path, without its leading slash. Any other path is a 404.</summary>
    public ConcurrentDictionary<string, byte[]> Served { get; } = new();

    /// <summary>Every path asked for, in order.</summary>
    public ConcurrentQueue<string> Requested { get; } = new();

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

            using (client)
            {
                var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                var path = ((await reader.ReadLineAsync())?.Split(' ') is [_, var target, ..] ? target : "/").TrimStart('/');
                Requested.Enqueue(path);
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
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        _stop.Dispose();
    }
}
