using Microsoft.AspNetCore.Http;

namespace Tessio.Verifier.AspNetCore.Tests;

/// <summary>
/// What belongs here: how <see cref="RoutePrefix.TryFor"/> reads the path a route answers at off a matched request,
/// with no host: which part of the path is the group's, which is checked and what is refused.
/// </summary>
public sealed class RoutePrefixTests
{
    /// <summary>
    /// A request at <paramref name="path"/> matched by a route mapped under <paramref name="template"/> that adds
    /// <paramref name="routeSegments"/> of its own, as <see cref="RoutePrefix"/> records it.
    /// </summary>
    private static DefaultHttpContext MatchedAt(string pathBase, string path, string template, int routeSegments)
    {
        var context = new DefaultHttpContext();
        context.Request.PathBase = new PathString(pathBase);
        context.Request.Path = new PathString(path);
        var route = new RoutePrefix.MappedRoute(template, template.Count(c => c == '/') + routeSegments);
        context.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(route), "matched"));
        return context;
    }

    [Theory]
    [InlineData("/", "")]
    [InlineData("/x/", "/x")]
    [InlineData("", "")]
    public void UnderAnEmptyPrefix_ATrailingSlashIsDropped_SoNoAddressStartsWithTwo(string pathBase, string expected)
    {
        Assert.True(RoutePrefix.TryFor(MatchedAt(pathBase, "/start", "", 1), out var publicPrefix));
        Assert.Equal(expected, publicPrefix);
    }

    [Theory]
    [InlineData("/verify/start", 1, "/verify")]
    [InlineData("/verify/start/", 1, "/verify")]
    [InlineData("/verify/s1/return", 2, "/verify")]
    [InlineData("/verify/callback/same-device", 2, "/verify")]
    [InlineData("/t/acme/verify/s1/return", 2, "/t/acme/verify")]
    // Routing matches the prefix in any case; the address keeps it as configured.
    [InlineData("/VERIFY/start", 1, "/verify")]
    [InlineData("/T/Acme/VERIFY/start", 1, "/T/Acme/verify")]
    public void ThePrefixIsTheGroupsPartOfThePath_ThenTheConfiguredPrefix(string path, int routeSegments, string expected)
    {
        Assert.True(RoutePrefix.TryFor(MatchedAt("", path, "/verify", routeSegments), out var publicPrefix));
        Assert.Equal(expected, publicPrefix);
    }

    [Fact]
    public void UnderAnEmptyPrefix_ThePrefixIsTheGroupsPartAlone()
    {
        Assert.True(RoutePrefix.TryFor(MatchedAt("", "/g/start", "", 1), out var publicPrefix));
        Assert.Equal("/g", publicPrefix);
    }

    [Theory]
    // The route's own segments are not checked: a store may mint session ids that are not plain.
    [InlineData("/verify/a%20b/return", 2, "/verify")]
    public void TheRoutesOwnSegments_AreNotHeldToTheRule(string path, int routeSegments, string expected)
    {
        Assert.True(RoutePrefix.TryFor(MatchedAt("", path, "/verify", routeSegments), out var publicPrefix));
        Assert.Equal(expected, publicPrefix);
    }

    [Theory]
    // A group parameter's value comes from the request, so it is held to the rule the path base is.
    [InlineData("/t/a%20b/verify/start", 1)]
    [InlineData("/t/..%2F/verify/start", 1)]
    [InlineData("/t//verify/start", 1)]
    [InlineData("/start", 1)]
    public void AGroupPartThatIsNotPlain_OrAPathTooShort_IsRefused(string path, int routeSegments)
    {
        Assert.False(RoutePrefix.TryFor(MatchedAt("", path, "/verify", routeSegments), out _));
    }

    [Fact]
    public void ARouteNotMappedThroughRoutePrefix_IsAProgrammingError()
    {
        var context = new DefaultHttpContext();
        context.Request.Path = new PathString("/verify/start");
        context.SetEndpoint(new Endpoint(null, EndpointMetadataCollection.Empty, "unrecorded"));

        Assert.Throws<InvalidOperationException>(() => RoutePrefix.TryFor(context, out _));
    }
}
