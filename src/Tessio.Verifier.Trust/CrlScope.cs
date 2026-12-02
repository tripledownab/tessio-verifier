// What belongs here: which CRL may answer for a certificate. Where a certificate says its CRL is, and
// whether a CRL that was fetched covers it.

using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust;

/// <summary>The scope rules of RFC 5280 that tie a CRL to a certificate.</summary>
internal static class CrlScope
{
    // SPEC: RFC 5280 section 4.2.1.13. A distribution point limited to some reasons or naming another
    // CRL issuer is not followed: the CRL behind it does not cover every reason or is indirect.
    internal static (List<Uri> Urls, bool Named) DistributionPoints(X509Certificate2 certificate)
    {
        var extension = certificate.Extensions["2.5.29.31"];
        if (extension is null)
        {
            return ([], false);
        }

        var urls = new List<Uri>();
        try
        {
            var outer = new AsnReader(extension.RawData, AsnEncodingRules.DER);
            var points = outer.ReadSequence();
            outer.ThrowIfNotEmpty();
            while (points.HasData)
            {
                var point = points.ReadSequence();
                if (!point.HasData || point.PeekTag().TagValue != 0)
                {
                    continue;
                }

                var names = CrlDocument.ReadDistributionPointName(point);
                if (point.HasData || names is null)
                {
                    continue;
                }

                urls.AddRange(names
                    .Select(n => Uri.TryCreate(n, UriKind.Absolute, out var uri) ? uri : null)
                    .OfType<Uri>()
                    .Where(u => u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps));
            }
        }
        catch (AsnContentException)
        {
            return ([], true);
        }

        return (urls, true);
    }

    // SPEC: RFC 5280 section 6.3.3. A CRL whose issuing distribution point names another distribution
    // point or leaves this kind of certificate out, (b)(2); covers only some reasons, (d); or is
    // indirect, (b)(1), gives no answer about it.
    internal static string? OutOfScope(CrlDocument crl, X509Certificate2 certificate, Uri url)
    {
        var idp = crl.Extensions.FindIndex(e => e.Oid == CrlDocument.IssuingDistributionPointOid);
        if (idp < 0)
        {
            return null;
        }

        try
        {
            var outer = new AsnReader(crl.Extensions[idp].Value, AsnEncodingRules.DER);
            var point = outer.ReadSequence();
            outer.ThrowIfNotEmpty();
            List<string>? names = [url.OriginalString];
            if (point.HasData && point.PeekTag().TagValue == 0 && point.PeekTag().TagClass == TagClass.ContextSpecific)
            {
                names = CrlDocument.ReadDistributionPointName(point);
            }

            bool Flag(int tag) => point.HasData && point.PeekTag().TagValue == tag
                && point.ReadBoolean(new Asn1Tag(TagClass.ContextSpecific, tag));
            var userOnly = Flag(1);
            var caOnly = Flag(2);
            if (point.HasData && point.PeekTag().TagValue == 3)
            {
                return $"the CRL at {url} covers only some revocation reasons";
            }

            var indirect = Flag(4);
            var attributeOnly = Flag(5);
            point.ThrowIfNotEmpty();

            var isCa = certificate.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault()?.CertificateAuthority == true;
            if (indirect || attributeOnly || (userOnly && isCa) || (caOnly && !isCa))
            {
                return $"the CRL at {url} does not cover this certificate";
            }

            return names is not null && names.Contains(url.OriginalString, StringComparer.Ordinal)
                ? null
                : $"the CRL at {url} names another distribution point";
        }
        catch (AsnContentException)
        {
            return $"the CRL at {url} has an issuing distribution point that does not read";
        }
    }
}
