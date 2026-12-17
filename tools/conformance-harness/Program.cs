using System.Reflection;
using Tessio.Verifier.ConformanceHarness;
using Microsoft.IdentityModel.Tokens;
using Tessio.Verifier.AspNetCore;
using Tessio.Verifier.Core;
using Tessio.Verifier.Core.Mdoc;
using Tessio.Verifier.OpenId4Vp;
using Tessio.Verifier.Trust;

// Harness for the OpenID Foundation conformance suite, verifier side. See README.md.
//
// The suite plays the wallet and we play the verifier, so the traffic runs opposite to normal
// testing: the suite fetches our signed request, mints a credential, and posts a presentation back
// for us to accept or reject. Eight of the twelve modules are negative tests where rejecting is the
// pass, which is why Pages.Evidence reports the failing check rather than a bare "invalid".

var builder = WebApplication.CreateBuilder(args);

// The suite values are per-run and not ours to commit, so they live in an untracked local file rather
// than in appsettings.json. Named rather than environment-based so the error message can point at a
// file that actually gets read.
builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: false);

// Persisted between runs on purpose: this certificate is what you paste into the plan's
// client.request_object_trust_anchor_pem field, so regenerating it would invalidate the suite
// configuration on every restart. See HarnessCertificate.
var signing = HarnessCertificate.LoadOrCreate(
    builder.Configuration["Certificate:LeafPath"] ?? "harness-leaf.pem",
    builder.Configuration["Certificate:KeyPath"] ?? "harness-key.pem",
    builder.Configuration["Certificate:AuthorityPath"] ?? "harness-ca.pem");

// HTTPS, because OpenID4VP 1.0 requires request_uri (JAR-5.2) and response_uri (§8.2) to be https.
// A self-signed chain suffices: the suite installs a trust-all X509TrustManager and a
// NoopHostnameVerifier, so nothing has to be added to the container's truststore.
// LocalPort exists because PublicBaseUri is not always where we listen. Against the OIDF suite the
// two match (host.docker.internal:5099). Behind a tunnel, PublicBaseUri is a public https URL on
// port 443 that forwards to a port here, and binding 443 locally would be wrong.
var localPort = builder.Configuration.GetValue<int?>("LocalPort")
    ?? new Uri(builder.Configuration["PublicBaseUri"]!).Port;

builder.WebHost.ConfigureKestrel(kestrel =>
    kestrel.ListenAnyIP(localPort, listen => listen.UseHttps(signing.TlsCertificate())));

var loaded = HarnessSettings.Load(builder.Configuration);
var settings = loaded with
{
    // The AV Profile names the verifier by redirect_uri followed by the response_uri, which the library's start
    // endpoint mints from the scheme and authority the middleware below sets and the /verify/callback route. A signed request names the
    // certificate the wallet checks the request object against.
    ClientId = loaded.RequestProfile == RequestProfile.Av
        ? $"redirect_uri:{loaded.PublicBaseUri.Scheme}://{loaded.PublicBaseUri.Authority}/verify/callback"
        : ClientIdentifier.X509Hash(signing.Leaf),
    RequestObjectTrustAnchorPem = signing.AuthorityPem,
};

builder.Services.AddSingleton(settings);

builder.Services.AddSingleton<IPresentationRequestBuilder>(settings.RequestProfile == RequestProfile.Av
    ? new AvRequestAdapter(new AvPresentationRequestBuilder(new AvPresentationRequestBuilderOptions
    {
        // As for the signed request: the wallet-facing URI goes to the suite's mock wallet.
        AuthorizationEndpoint = settings.AuthorizationEndpoint,
    }))
    : new SignedPresentationRequestBuilder(
    new PresentationRequestBuilderOptions
    {
        SigningCredentials = new SigningCredentials(
            new ECDsaSecurityKey(signing.Key), SecurityAlgorithms.EcdsaSha256),

        // The wallet has no other way to obtain the certificate whose hash it must check.
        SigningCertificateChain = signing.Chain,

        // HAIP pins request_method to request_uri_signed, so the JAR is fetched rather than inlined.
        // The suite runs in Docker and reaches us over host.docker.internal, hence PublicBaseUri.
        RequestUriBase = new Uri(settings.PublicBaseUri, "verify/request"),

        // Point the wallet-facing URI at the suite's mock wallet instead of the openid4vp:// scheme.
        AuthorizationEndpoint = settings.AuthorizationEndpoint,
    }));

// The suite signs the credentials it issues with its own key, so it is the issuer we have to trust.
// Anchors matter when that key arrives in an x5c or x5chain header: without them StaticTrustListResolver
// rejects every such credential, which would fail the positive modules and, worse, make the negative
// ones look like passes. HarnessSettings refuses to start in the mdoc case, where anchors are mandatory.
builder.Services.AddSingleton<ITrustListResolver>(new StaticTrustListResolver(
    [settings.Issuer], source: "oidf-conformance-suite", trustAnchors: settings.TrustAnchors));

// Registered before AddTessioVerifier, whose own registrations only fill what is missing, so these are the
// verifiers it uses. They differ from the library's in one thing: the client they fetch status lists with,
// which reaches the suite's host and nothing else (SuiteFetchClient says why).
var suiteFetch = SuiteFetchClient.For(new Uri(settings.Issuer));
builder.Services.AddSingleton<ICredentialVerifier>(sp => new SdJwtVcVerifier(
    sp.GetRequiredService<ITrustListResolver>(),
    httpClient: suiteFetch,
    clock: sp.GetRequiredService<TimeProvider>()));
builder.Services.AddSingleton(sp => new MdocVerifier(
    sp.GetRequiredService<ITrustListResolver>(),
    clock: sp.GetRequiredService<TimeProvider>(),
    httpClient: suiteFetch));

builder.Services.AddTessioVerifier(options =>
{
    options.Mode = VerifierMode.Live;
    options.ClientId = settings.ClientId;

    // The suite requires the DCQL query to name exactly one credential.
    options.RequestedClaims = [settings.RequestedClaim];
    options.CredentialFormat = settings.CredentialFormat;
    options.ResponseMode = settings.ResponseMode;

    if (settings.ExpectedVct is { Length: > 0 } vct)
    {
        options.ExpectedVct = vct;
    }

    if (settings.IsMdoc)
    {
        options.ExpectedDocType = settings.ExpectedDocType!;
        options.MdocNamespace = settings.MdocNamespace!;
    }
});

var app = builder.Build();

// Changes on every start, so run-plan.py can tell a restarted harness from the one it checked, even when
// both come from the same build and carry the same stamp. A restart mid-module loses the session.
var instance = Guid.NewGuid().ToString("N");

// A harness stamped as an export must actually be one. MSBuild reads environment variables as
// properties, so a working-tree build run with HarnessExportOf set in the shell carries the export
// stamp without being an export, and run-plan.py would accept it for a recording. An archive has no
// .git above it and a checkout always has one, a directory or, in a worktree, a file, so refuse to
// start rather than report a stamp this process cannot stand behind.
//
// And it must sit in a directory serve-export.sh verified: that script writes .export-verified, holding
// the commit, only after checking every exported file against HEAD. A working-tree build whose output
// was copied out of the checkout has the stamp and no .git above it, and still has no such file.
var exportOf = BuildStamp("ExportOf");
if (exportOf is not null)
{
    if (InsideGitCheckout(AppContext.BaseDirectory))
    {
        throw new InvalidOperationException(
            "This harness carries an export stamp but is running inside or below a git checkout. Either it "
            + "was built from the working tree with HarnessExportOf set in the shell, so unset it and use "
            + "dotnet run, or serve-export.sh exported below a checkout such as a home directory under "
            + "version control, so set TMPDIR to a directory outside any checkout.");
    }

    if (VerifiedExportCommit(AppContext.BaseDirectory) != exportOf)
    {
        throw new InvalidOperationException(
            "This harness carries an export stamp for " + exportOf + " but is not running from an export "
            + "serve-export.sh verified. Start it with serve-export.sh for a recording, or unset "
            + "HarnessExportOf and use dotnet run.");
    }
}

// Present the public authority on every request.
//
// The library derives response_uri from Request.Host, which is right: in production you sit behind a
// proxy and UseForwardedHeaders supplies the public name. Here there is no proxy, so a browser on
// localhost would mint response_uri = http://localhost:5099/verify/callback, and "localhost" inside
// the suite's container is the container itself. The wallet would post the presentation to itself and
// the session would sit pending until it expired, with nothing in either log to say why.
//
// host.docker.internal does not resolve on the host, so we cannot simply browse through it either.
app.Use(async (context, next) =>
{
    // Two audiences, two hostnames. request_uri and response_uri are minted at /verify/start and
    // fetched by the suite's container, so they must say host.docker.internal. redirect_uri is minted
    // at /verify/callback and followed by the BROWSER, which cannot resolve that name at all: only the
    // container can. Rewriting everything to one host sends the user to a dead address after an
    // otherwise successful verification.
    var target = context.Request.Path.StartsWithSegments("/verify/callback")
        ? settings.BrowserBaseUri
        : settings.PublicBaseUri;

    context.Request.Host = new HostString(target.Authority);
    context.Request.Scheme = target.Scheme;
    await next();
});

app.MapTessioVerifier();

app.MapGet("/", (HarnessSettings s) => Results.Content(Pages.Landing(s), "text/html"));

// The settings of THIS running process, for run-plan.py to compare with the plan and the tree before it
// creates anything in the suite, and again before each module. Each one names a way a run can fail, or
// worse pass, for a reason that has nothing to do with the code under test.
//
// srcTree is git's view of src/ on disk when this harness was built, stamped by the StampSrcTree target.
// It catches the stale harnesses that come up in practice: built before a change, in another checkout,
// or from edits reverted through git. It is NOT a hash of what the compiler read. MSBuild compiles files
// git ignores, skips a recompile when a revert keeps old timestamps, and imports build files from outside
// the checkout, and none of those move this value. exportOf is set instead of srcTree when
// serve-export.sh built the harness from `git archive` of that commit, which a recording requires.
// instance changes on every start.
app.MapGet("/config", (HarnessSettings s) => Results.Json(new
{
    credentialFormat = s.CredentialFormat,
    requestedClaim = s.RequestedClaim,
    responseMode = s.ResponseMode.ToString(),
    clientIdPrefix = s.RequestProfile == RequestProfile.Av ? "redirect_uri" : "x509_hash",
    requestMethod = s.RequestProfile == RequestProfile.Av ? "url_query" : "request_uri_signed",
    authorizationEndpoint = s.AuthorizationEndpoint,
    srcTree = BuildStamp("SrcTree"),
    exportOf,
    instance,
}));

app.MapGet("/evidence/{sessionId}", async (
    string sessionId, ISessionStore store, HarnessSettings s, CancellationToken ct) =>
{
    var session = await store.GetAsync(sessionId, ct);
    return session is null
        ? Results.NotFound($"No session '{sessionId}'.")
        : Results.Content(Pages.Evidence(sessionId, session, s), "text/html");
});

app.Lifetime.ApplicationStopped.Register(() =>
{
    foreach (var anchor in settings.TrustAnchors)
    {
        anchor.Dispose();
    }

    signing.Dispose();
});

app.Run();

// Whether any directory at or above this one holds .git, as a directory or as a worktree's file.
static bool InsideGitCheckout(string directory)
{
    for (var d = new DirectoryInfo(directory); d is not null; d = d.Parent)
    {
        var git = Path.Combine(d.FullName, ".git");
        if (Directory.Exists(git) || File.Exists(git))
        {
            return true;
        }
    }

    return false;
}

// The commit in the nearest .export-verified at or above this directory, or null when there is none.
static string? VerifiedExportCommit(string directory)
{
    for (var d = new DirectoryInfo(directory); d is not null; d = d.Parent)
    {
        var marker = Path.Combine(d.FullName, ".export-verified");
        if (File.Exists(marker))
        {
            return File.ReadAllText(marker).Trim();
        }
    }

    return null;
}

// A value the harness build stamped into this assembly, or null when that build did not stamp it.
static string? BuildStamp(string key) => typeof(HarnessSettings).Assembly
    .GetCustomAttributes<AssemblyMetadataAttribute>().FirstOrDefault(a => a.Key == key)?.Value;
