// What belongs here: whether a CRL that was fetched may be believed at all, before anyone asks it about
// a certificate. CrlScope decides whether it covers the certificate; CrlChecker fetches and keeps it.

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust;

/// <summary>The checks RFC 5280 section 6.3.3 makes of a CRL itself.</summary>
internal static class CrlVerification
{
    /// <summary>How far ahead of this clock a CRL's thisUpdate may be, for clocks that disagree.</summary>
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    // SPEC: RFC 5280 section 4.2.1.13 says a CRL behind an HTTP URI is DER. Some issuers serve it as PEM,
    // label "X509 CRL" (RFC 7468 section 6), so that is read too, as DER inside. The signature is checked
    // over the DER either way.
    internal static byte[] Der(byte[] body)
    {
        if (body.Length == 0 || body[0] == 0x30)
        {
            return body;
        }

        var text = System.Text.Encoding.ASCII.GetString(body);
        return PemEncoding.TryFind(text, out var pem) && text[pem.Label] == "X509 CRL"
            ? Convert.FromBase64String(text[pem.Base64Data].ToString())
            : throw new AsnContentException("Neither DER nor a PEM CRL.");
    }

    // SPEC: RFC 5280 section 6.3.3: the CRL is current, (a); its issuer is the certificate's issuer,
    // (b)(1); that issuer may sign CRLs, (f); it signed this one, (g). Section 5.2: a critical extension
    // not processed means the CRL is not used.
    internal static string? Unverified(CrlDocument crl, X509Certificate2 issuer, DateTimeOffset now)
    {
        if (!crl.IssuerName.AsSpan().SequenceEqual(issuer.SubjectName.RawData))
        {
            return "was issued by another name";
        }

        // Every key usage copy, read from the DER (KeyPurpose). The issuer may be the configured anchor, which no
        // extension check judges. A parsed view reads one copy and would leave a second one unread.
        if (!KeyPurpose.AllowsCrlSigning(issuer))
        {
            return "was signed by a key not allowed to sign CRLs";
        }

        if (!SignedBy(crl, issuer))
        {
            return "does not verify against its issuer's key";
        }

        if (crl.ThisUpdate > now + ClockSkew || !Unexpired(crl, now))
        {
            return "is not current";
        }

        // A delta CRL lists only changes since a base CRL, so its silence says nothing. A repeated
        // extension would be read once and its other copy ignored, so it is refused whole.
        if (crl.Extensions.Exists(e => e.Oid == CrlDocument.DeltaCrlIndicatorOid
                || (e.Critical && e.Oid != CrlDocument.IssuingDistributionPointOid))
            || crl.Extensions.DistinctBy(e => e.Oid).Count() != crl.Extensions.Count)
        {
            return "carries an extension this verifier does not process";
        }

        return crl.AnEntryHasACriticalExtension ? "has an entry with an extension this verifier does not process" : null;
    }

    // RFC 5280 section 5.1.2.5 leaves a CRL without nextUpdate to the client. This one never counts it
    // as current, since it gives no time it stops being so.
    internal static bool Unexpired(CrlDocument crl, DateTimeOffset now) => crl.NextUpdate is { } next && now < next;

    private static bool SignedBy(CrlDocument crl, X509Certificate2 issuer)
    {
        (HashAlgorithmName Hash, bool Ecdsa)? algorithm = crl.SignatureAlgorithm switch
        {
            "1.2.840.10045.4.3.2" => (HashAlgorithmName.SHA256, true),
            "1.2.840.10045.4.3.3" => (HashAlgorithmName.SHA384, true),
            "1.2.840.10045.4.3.4" => (HashAlgorithmName.SHA512, true),
            "1.2.840.113549.1.1.11" => (HashAlgorithmName.SHA256, false),
            "1.2.840.113549.1.1.12" => (HashAlgorithmName.SHA384, false),
            "1.2.840.113549.1.1.13" => (HashAlgorithmName.SHA512, false),
            _ => null,
        };
        if (algorithm is not { } a)
        {
            return false;
        }

        try
        {
            if (a.Ecdsa)
            {
                using var ec = issuer.GetECDsaPublicKey();
                return ec is not null
                    && ec.VerifyData(crl.SignedPart, crl.Signature, a.Hash, DSASignatureFormat.Rfc3279DerSequence);
            }

            using var rsa = issuer.GetRSAPublicKey();
            return rsa is not null && rsa.VerifyData(crl.SignedPart, crl.Signature, a.Hash, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
