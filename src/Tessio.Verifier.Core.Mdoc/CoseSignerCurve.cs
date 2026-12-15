namespace Tessio.Verifier.Core.Mdoc;

/// <summary>
/// The curve each ECDSA COSE algorithm holds a signing key to, for the signed lists this library reads: MSO
/// revocation lists and VICALs. One map, so the two cannot drift.
/// </summary>
/// <remarks>
/// The platform verifies an ES256 signature over a key on any curve, so a reader that checked only the algorithm
/// would accept a P-384 key under ES256. RFC 9053 section 2.1 pairs each algorithm with its curve: ES256 with
/// P-256, ES384 with P-384 and ES512 with P-521. ESP256 (-9, RFC 9864) is "ECDSA using P-256 curve and SHA-256".
/// </remarks>
internal static class CoseSignerCurve
{
    private static readonly Dictionary<int, string> CurveOfAlgorithm = new()
    {
        [CoseAlgorithms.Es256] = "1.2.840.10045.3.1.7", // NIST P-256
        [CoseAlgorithms.Esp256] = "1.2.840.10045.3.1.7", // NIST P-256
        [CoseAlgorithms.Es384] = "1.3.132.0.34", // NIST P-384
        [CoseAlgorithms.Es512] = "1.3.132.0.35", // NIST P-521
    };

    /// <summary>The curve OID <paramref name="algorithm"/> requires; false when it is not one of these.</summary>
    internal static bool TryGet(int algorithm, out string curveOid) =>
        CurveOfAlgorithm.TryGetValue(algorithm, out curveOid!);
}
