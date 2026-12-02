using System.Diagnostics.CodeAnalysis;
using Microsoft.AspNetCore.Http;

namespace Tessio.Verifier.AspNetCore;

/// <summary>
/// What belongs here: the route prefix the endpoints are mapped under, with the one way to turn it into the path a
/// wallet or a browser is given.
/// </summary>
/// <remarks>
/// <para>
/// A host mounted under a path base (<c>app.UsePathBase</c> or a reverse proxy that sets one) serves the routes at
/// <c>{PathBase}{prefix}</c>, while routing matches on <c>{prefix}</c> alone. A URL built from the prefix by itself
/// names an address the host does not serve. Handlers get this type rather than the string, so they hold no bare
/// prefix to glue into a URL: <see cref="TryFor"/> builds the one they hand out.
/// </para>
/// <para>
/// A PATH BASE CAN COME FROM A REQUEST HEADER where a proxy is set to forward one, so it is held to plain path
/// segments before it is used: no empty segment, no <c>.</c> or <c>..</c> segment and only characters a path
/// segment may carry unescaped, so no <c>%</c> either. An empty segment would make <c>//host/...</c>, a
/// protocol-relative URL naming another site. A dot segment is collapsed in one URI and kept in another. Escaping,
/// ours or a sequence already in the value, is lost where a URI is written back as a string, so the wallet would be
/// given something that is not a URI or that names another path. A handler refuses such a request as one that makes
/// no URI, as it refuses a host that makes none (<see cref="RequestOrigin"/>). One trailing slash is dropped, not
/// refused. The configured prefix, once its surrounding spaces and trailing slashes are trimmed, is held to the same
/// rule when the routes are mapped.
/// </para>
/// </remarks>
internal sealed class RoutePrefix
{
    // RFC 3986 section 3.3: a pchar is unreserved, pct-encoded, a sub-delim, ":" or "@". Letters and digits are
    // checked apart. A pct-encoded triplet is left out on purpose: see the remarks.
    private const string PathPunctuation = "-._~!$&'()*+,;=:@";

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

        Template = plain;
    }

    /// <summary>
    /// The prefix as the routes are mapped with it, such as <c>/verify</c>. It reaches a URL only through
    /// <see cref="TryFor"/>.
    /// </summary>
    public string Template { get; }

    /// <summary>
    /// The path the routes answer at for <paramref name="request"/>, its path base then the prefix. False when the path
    /// base is not plain path segments.
    /// </summary>
    public bool TryFor(HttpRequest request, [NotNullWhen(true)] out string? publicPrefix)
    {
        publicPrefix = TryPlain(request.PathBase, out var pathBase) ? pathBase + Template : null;
        return publicPrefix is not null;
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

        // A PathString with a value always starts with '/', so the segments are what follows it. Every character
        // passed is one a URI path carries as itself, so the value is already its own URI form.
        return plain.Length == 0 || plain[1..].Split('/').All(segment =>
            segment.Length > 0 && segment is not "." and not ".." && segment.All(IsPathCharacter));
    }

    private static bool IsPathCharacter(char c) => char.IsAsciiLetterOrDigit(c) || PathPunctuation.Contains(c);
}
