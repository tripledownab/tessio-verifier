namespace Tessio.Verifier.AspNetCore;

/// <summary>
/// Which processed wallet responses the callback answers with a <c>redirect_uri</c> to the session's return page
/// (<see cref="VerifierOptions.ReturnRedirect"/>).
/// </summary>
/// <remarks>
/// SPEC: HAIP 1.0 section 5.1 requires the redirect in the same-device flow, so no value turns it off there.
/// OpenID4VP 1.0 section 8.2 leaves it optional otherwise, which is the only place the values differ.
/// </remarks>
public enum ReturnRedirect
{
    /// <summary>
    /// Every processed response carries one, in both flows, so a wallet cannot tell the flows apart by the answer.
    /// In a cross-device check the wallet then opens the return page on the holder's phone, where it shows the
    /// session's verdict.
    /// </summary>
    Always = 0,

    /// <summary>
    /// Only a same-device session's response carries one. A cross-device response posted where its request said is
    /// answered without it, so the wallet is given no page to open on the holder's phone.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The answer then tells the wallet which flow it is in.</b> Choose this where a second screen in the
    /// holder's hand is unwanted (an attended counter, for example) and that disclosure is acceptable.
    /// </para>
    /// <para>
    /// It keeps the return page off the holder's phone. It does not keep the session id from the wallet: a post to
    /// the same-device callback is always redirected, so a wallet holding the request's <c>state</c> can obtain it. A session
    /// counts as same-device when its stored request says so, when its presentation is held or when the post
    /// arrived on the same-device callback. A host that binds sessions itself
    /// (<see cref="ISameDeviceSessionStore.CreateBoundAsync"/>) should give them that callback as their
    /// <c>response_uri</c>, as the built-in route does. Otherwise a refusal for one whose stored request has lost
    /// its mark is answered without a redirect.
    /// </para>
    /// </remarks>
    SameDeviceOnly = 1,
}
