using System.Security.Cryptography.X509Certificates;
using Tessio.Verifier.OpenId4Vp;

namespace Tessio.Verifier.ConformanceHarness;

/// <summary>Which request the harness serves, named by the suite variants it answers.</summary>
internal enum RequestProfile
{
    /// <summary>A signed request object fetched by reference: client_id_prefix x509_hash, request_method request_uri_signed.</summary>
    Signed,

    /// <summary>The EU Age Verification request, plain query parameters: client_id_prefix redirect_uri, request_method url_query.</summary>
    Av,
}

/// <summary>
/// The harness configuration, read once and validated at startup.
/// </summary>
/// <remarks>
/// Validation happens here rather than at first use because every one of these being wrong fails the
/// same way twenty seconds into a flow: a timeout with nothing attached saying which value was at fault.
/// </remarks>
internal sealed record HarnessSettings
{
    /// <summary>Where the suite's container reaches us. Used for request_uri and response_uri.</summary>
    public required Uri PublicBaseUri { get; init; }

    /// <summary>
    /// Where the browser reaches us. Used for redirect_uri, which the wallet hands to the user agent.
    /// </summary>
    public required Uri BrowserBaseUri { get; init; }
    public required string AuthorizationEndpoint { get; init; }
    public required string Issuer { get; init; }
    public required string CredentialFormat { get; init; }
    public required ResponseMode ResponseMode { get; init; }
    public required RequestProfile RequestProfile { get; init; }
    public required string RequestedClaim { get; init; }
    public required IReadOnlyList<X509Certificate2> TrustAnchors { get; init; }

    /// <summary>SD-JWT VC credential type. Null when running the mdoc variant.</summary>
    public string? ExpectedVct { get; init; }

    /// <summary>mdoc document type. Null when running the SD-JWT VC variant.</summary>
    public string? ExpectedDocType { get; init; }

    /// <summary>mdoc claim namespace. Null when running the SD-JWT VC variant.</summary>
    public string? MdocNamespace { get; init; }

    public bool IsMdoc => CredentialFormat == "mso_mdoc";

    public string ClientId { get; init; } = "";

    /// <summary>
    /// Our request-object signing certificate as PEM. This is the plan's one configuration field,
    /// client.request_object_trust_anchor_pem, so the landing page shows it for copying.
    /// </summary>
    public string RequestObjectTrustAnchorPem { get; init; } = "";

    public static HarnessSettings Load(IConfiguration cfg)
    {
        string Required(string key) => cfg[key] is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException(
                $"Missing configuration '{key}'. Create the test plan in the suite first, then copy its "
                + "values into appsettings.Local.json. See README.md.");

        var format = cfg["Request:CredentialFormat"] ?? "dc+sd-jwt";
        if (format is not ("dc+sd-jwt" or "mso_mdoc"))
        {
            throw new InvalidOperationException(
                $"Request:CredentialFormat must be 'dc+sd-jwt' or 'mso_mdoc', not '{format}'.");
        }

        var responseMode = Enum.Parse<ResponseMode>(cfg["Request:ResponseMode"] ?? nameof(ResponseMode.DirectPostJwt));
        var profile = Enum.Parse<RequestProfile>(cfg["Request:Profile"] ?? nameof(RequestProfile.Signed));

        // The AV Profile has no encrypted response. Its builder refuses any other mode on the first request.
        // Refused here instead, where the message names the setting.
        if (profile == RequestProfile.Av && responseMode != ResponseMode.DirectPost)
        {
            throw new InvalidOperationException(
                $"Request:Profile 'Av' needs Request:ResponseMode 'DirectPost', not '{responseMode}'.");
        }

        // And the profile is mdoc only (Annex A, A.6), which its builder also refuses on the first request.
        if (profile == RequestProfile.Av && format != "mso_mdoc")
        {
            throw new InvalidOperationException(
                $"Request:Profile 'Av' needs Request:CredentialFormat 'mso_mdoc', not '{format}'.");
        }

        var anchors = LoadTrustAnchors(cfg);
        var isMdoc = format == "mso_mdoc";

        // mdoc trust is X.509 only: the issuer signature is carried by an x5chain and
        // StaticTrustListResolver rejects every x5c credential when no anchors are configured. Without
        // this check the whole plan would reject: the positive modules would fail, and the negative ones
        // would still reject, looking like passes on a configuration that refuses every good credential.
        if (isMdoc && anchors.Count == 0)
        {
            throw new InvalidOperationException(
                "Request:CredentialFormat is 'mso_mdoc', which needs Suite:TrustAnchors: mdoc trust is "
                + "X.509 only, so an identifier-only trust list rejects every credential. Download the "
                + "suite's IACA root from /mdoc-iaca-root.pem on its host and list its path.");
        }

        return new HarnessSettings
        {
            PublicBaseUri = new Uri(Required("PublicBaseUri")),
            BrowserBaseUri = new Uri(cfg["BrowserBaseUri"] ?? "https://localhost:5099"),
            AuthorizationEndpoint = Required("Suite:AuthorizationEndpoint"),
            Issuer = Required("Suite:Issuer"),
            CredentialFormat = format,
            ResponseMode = responseMode,
            RequestProfile = profile,
            RequestedClaim = cfg["Request:Claim"] ?? "age_over_18",
            TrustAnchors = anchors,

            // Each format uses its own identifiers. Setting the other one is not merely useless, it
            // reads as a configuration the harness honours when it does not.
            ExpectedVct = isMdoc ? null : cfg["Request:ExpectedVct"],
            ExpectedDocType = isMdoc ? cfg["Request:ExpectedDocType"] ?? "org.iso.18013.5.1.mDL" : null,
            MdocNamespace = isMdoc ? cfg["Request:MdocNamespace"] ?? "org.iso.18013.5.1" : null,
        };
    }

    /// <summary>
    /// Loads the certificates an x5c or x5chain must anchor on. Accepts PEM or DER.
    /// </summary>
    private static List<X509Certificate2> LoadTrustAnchors(IConfiguration cfg)
    {
        var paths = cfg.GetSection("Suite:TrustAnchors").Get<string[]>() ?? [];
        var anchors = new List<X509Certificate2>(paths.Length);

        foreach (var path in paths)
        {
            if (!File.Exists(path))
            {
                throw new FileNotFoundException($"Suite:TrustAnchors lists '{path}', which does not exist.", path);
            }

            var bytes = File.ReadAllBytes(path);
            anchors.Add(System.Text.Encoding.ASCII.GetString(bytes).Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal)
                ? X509Certificate2.CreateFromPem(File.ReadAllText(path))
                : X509CertificateLoader.LoadCertificate(bytes));
        }

        return anchors;
    }
}
