using System.Text.RegularExpressions;

namespace Tessio.Verifier.AspNetCore.Tests;

/// <summary>
/// What belongs here: assertions that an address the routes hand out sits exactly under a prefix. Exactly: the prefix,
/// one segment (the session id), then the route's own tail. "Starts with the prefix" is not enough, because a prefix
/// that wrongly kept a route segment, such as <c>/verify/start</c>, still starts with <c>/verify</c>.
/// </summary>
internal static class HandedOutAddresses
{
    public static void StreamUrlIsUnder(string prefix, string page) =>
        Assert.Matches($"\"streamUrl\":\"{Regex.Escape(prefix)}/[^/\"]+/stream\"", page);

    public static void RedeemUrlIsUnder(string prefix, string page) =>
        Assert.Matches($"\"redeemUrl\":\"{Regex.Escape(prefix)}/[^/\"]+/redeem\"", page);

    /// <summary>The start page's link to the session's status resource.</summary>
    public static void StatusLinkIsUnder(string prefix, string page) =>
        Assert.Matches($"href=\"{Regex.Escape(prefix)}/[^/\"]+\"", page);

    /// <summary>The path of a <c>redirect_uri</c>, which names the return page.</summary>
    public static void ReturnPathIsUnder(string prefix, string absolutePath) =>
        Assert.Matches($"^{Regex.Escape(prefix)}/[^/]+/return$", absolutePath);
}
