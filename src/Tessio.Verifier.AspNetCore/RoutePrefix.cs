using System.Diagnostics.CodeAnalysis;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Tessio.Verifier.AspNetCore;

/// <summary>
/// What belongs here: the route prefix the endpoints are mapped under, the one way to map a route under it and the
/// one way to turn it into the path a wallet or a browser is given.
/// </summary>
/// <remarks>
/// <para>
/// The routes are served at more than the prefix. A path base (<c>app.UsePathBase</c> or a reverse proxy that sets one)
/// comes before it and routing never sees it. A route group (<c>app.MapGroup("/t/{tenant}")</c>) comes before it too,
/// as part of every route's pattern. Nothing tells the routes what it is. So what the library does not know is read
/// from the request: its path base, then the part of its path before the prefix and the route's own segments. The
/// prefix itself is appended as configured. Each route records the prefix and how many segments the two add when
/// <see cref="MapGet"/> or <see cref="MapPost"/> maps it, so the count has one owner and a handler cannot pass the
/// wrong one. A route group with parameters is carried with the values the request matched, such as
/// <c>/t/acme/verify</c>.
/// </para>
/// <para>
/// BOTH HALVES CAN COME FROM A REQUEST: a path base where a proxy is set to forward one, the group's part of the path
/// where the group has parameters. So the result is held to plain path segments before it is used: no empty segment, no
/// <c>.</c> or <c>..</c> segment and only characters a path segment may carry unescaped, so no <c>%</c> either. An
/// empty segment would make <c>//host/...</c>, a protocol-relative URL naming another site. A dot segment is collapsed
/// in one URI and kept in another. Escaping, ours or a sequence already in the value, is lost where a URI is written
/// back as a string, so the wallet would be given something that is not a URI or that names another path. A handler
/// refuses such a request as one that makes no URI, as it refuses a host that makes none (<see cref="RequestOrigin"/>).
/// One trailing slash on the path base or the request's path is dropped, not refused: routing answers
/// <c>/verify/start/</c> as <c>/verify/start</c>. The configured prefix, once its
/// surrounding spaces and trailing slashes are trimmed, is held to the same rule when the routes are mapped.
/// </para>
/// </remarks>
internal sealed class RoutePrefix
{
    // RFC 3986 section 3.3: a pchar is unreserved, pct-encoded, a sub-delim, ":" or "@". Letters and digits are
    // checked apart. A pct-encoded triplet is left out on purpose: see the remarks.
    private const string PathPunctuation = "-._~!$&'()*+,;=:@";

    private readonly string _template;

    /// <summary>
    /// Holds the configured prefix to the rule a path base is held to, refusing one that breaks it when the routes are
    /// mapped. It is written into every address as well. A host's own setting fails the same way a header does.
    /// </summary>
    public RoutePrefix(string template)
    {
        if (!TryPlain(new PathString(template), out var plain))
        {
            throw new ArgumentException(
                "The route prefix must be plain path segments: letters, digits and the characters RFC 3986 lets a " +
                "path carry unescaped, with no empty, '.' or '..' segment.",
                nameof(template));
        }

        _template = plain;
    }

    /// <summary>Maps <c>GET {prefix}{suffix}</c>, recording the segments <paramref name="suffix"/> adds.</summary>
    public RouteHandlerBuilder MapGet(IEndpointRouteBuilder endpoints, string suffix, Delegate handler) =>
        Recorded(endpoints.MapGet(_template + suffix, handler), suffix);

    /// <summary>Maps <c>POST {prefix}{suffix}</c>, recording the segments <paramref name="suffix"/> adds.</summary>
    public RouteHandlerBuilder MapPost(IEndpointRouteBuilder endpoints, string suffix, Delegate handler) =>
        Recorded(endpoints.MapPost(_template + suffix, handler), suffix);

    /// <summary>
    /// The path the routes answer at for the request <paramref name="http"/> is handling: its path base, then the part
    /// of its path a route group added, then the configured prefix. False when that is not plain path segments.
    /// </summary>
    /// <exception cref="InvalidOperationException">The matched route was not mapped through this type.</exception>
    public static bool TryFor(HttpContext http, [NotNullWhen(true)] out string? publicPrefix)
    {
        var route = http.GetEndpoint()?.Metadata.GetMetadata<MappedRoute>()
            ?? throw new InvalidOperationException(
                $"The route handling {http.Request.Path} was not mapped through {nameof(RoutePrefix)}, so the path it " +
                "answers at cannot be read from the request.");

        // Only the group's part is read from the path: the prefix is the configured one, written as configured, and
        // the route's own segments, a session id among them, are the store's business and never handed out from here.
        var path = http.Request.Path.Value ?? "";
        publicPrefix = TryPlain(http.Request.PathBase, out var pathBase)
            && TryDrop(path.EndsWith('/') ? path[..^1] : path, route.Segments, out var group)
            && IsPlain(group)
                ? pathBase + group + route.Template
                : null;
        return publicPrefix is not null;
    }

    private RouteHandlerBuilder Recorded(RouteHandlerBuilder route, string suffix) =>
        route.WithMetadata(new MappedRoute(_template, SegmentsOf(_template) + SegmentsOf(suffix)));

    private static int SegmentsOf(string path) => path.Count(c => c == '/');

    /// <summary>
    /// <paramref name="path"/> without its last <paramref name="segments"/> segments. False when it has fewer, which
    /// routing never matches.
    /// </summary>
    private static bool TryDrop(string path, int segments, out string rest)
    {
        var end = path.Length;
        for (var i = 0; i < segments; i++)
        {
            if (end <= 0)
            {
                rest = "";
                return false;
            }

            end = path.LastIndexOf('/', end - 1);
        }

        rest = end > 0 ? path[..end] : "";
        return end >= 0;
    }

    /// <summary>
    /// <paramref name="path"/> without one trailing slash, when it is plain path segments. The slash is dropped rather
    /// than refused: "/x/" means "/x". "/" means no path base: kept, it would give "//" before a segment.
    /// </summary>
    private static bool TryPlain(PathString path, out string plain)
    {
        plain = path.Value ?? "";
        if (plain.EndsWith('/'))
        {
            plain = plain[..^1];
        }

        return IsPlain(plain);
    }

    // A path with a value always starts with '/', so the segments are what follows it. Every character passed is one
    // a URI path carries as itself, so the value is already its own URI form.
    private static bool IsPlain(string path) => path.Length == 0 || (path[0] == '/' && path[1..].Split('/').All(segment =>
        segment.Length > 0 && segment is not "." and not ".." && segment.All(IsPathCharacter)));

    private static bool IsPathCharacter(char c) => char.IsAsciiLetterOrDigit(c) || PathPunctuation.Contains(c);

    /// <summary>
    /// Recorded on each route's endpoint: the prefix it was mapped under and how many path segments the prefix and the
    /// route add after whatever a route group put before them.
    /// </summary>
    internal sealed record MappedRoute(string Template, int Segments);
}
