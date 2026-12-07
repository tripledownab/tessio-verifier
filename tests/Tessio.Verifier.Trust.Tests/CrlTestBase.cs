using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust.Tests;

/// <summary>A CA, a CRL server, a clock and builders for certificates and CRLs written by hand.</summary>
public abstract class CrlTestBase : IDisposable
{
    private protected static HttpClient Loopback => CrlServer.Client;
    private protected static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0, isConstructed: true);

    private protected readonly CrlServer _server = new();
    private protected readonly Clock _clock = new();
    private protected readonly ECDsa _caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private protected readonly ECDsa _subjectKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private protected readonly X509Certificate2 _ca;

    protected CrlTestBase()
    {
        _ca = CaRequest("CN=CRL Test CA", crlSign: true).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private protected Task<(CrlAnswer Answer, string? Why)> Check(X509Certificate2 subject) => Checker().CheckAsync(subject, _ca, default);

    private protected CrlChecker Checker() => new(Loopback, CrlServer.ArrivesInTime, _clock);

    private protected static (string, bool, byte[]) Trailing((string Oid, bool Critical, byte[] Value) extension) =>
        (extension.Oid, extension.Critical, [.. extension.Value, 5, 0]);

    private protected static byte[] Tampered(byte[] crl)
    {
        // The last byte is inside the signature; changing it leaves the CRL readable and unsigned.
        crl[^1] ^= 1;
        return crl;
    }

    private protected CertificateRequest CaRequest(string subject, bool crlSign)
    {
        var request = new CertificateRequest(subject, _caKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | (crlSign ? X509KeyUsageFlags.CrlSign : X509KeyUsageFlags.None), true));
        return request;
    }

    private protected X509Certificate2 Subject(
        X509Extension cdp, X509Certificate2? issuer = null, bool isCa = false, byte[]? serial = null, X509Extension? extra = null,
        X509SignatureGenerator? signer = null)
    {
        var request = new CertificateRequest("CN=CRL Test Subject", _subjectKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(extra ?? new X509BasicConstraintsExtension(isCa, false, 0, true));
        request.CertificateExtensions.Add(cdp);
        // Signed through a generator rather than the issuer certificate, so an issuer whose own extensions
        // do not read can still issue one.
        return request.Create(
            (issuer ?? _ca).SubjectName, signer ?? X509SignatureGenerator.CreateForECDsa(_caKey),
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMonths(1), serial ?? RandomNumberGenerator.GetBytes(8));
    }

    // CRLDistributionPoints with one point per URL; reasons adds [1] to the first.
    private protected X509Extension Cdp(string path, string? also = null, bool reasons = false)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            foreach (var (url, i) in new[] { path, also }.OfType<string>().Select((p, i) => (_server.Url(p), i)))
            {
                using (w.PushSequence())
                {
                    WriteName(w, url);
                    if (reasons && i == 0)
                    {
                        w.WriteBitString([0x40], 1, new Asn1Tag(TagClass.ContextSpecific, 1));
                    }
                }
            }
        }

        return new X509Extension("2.5.29.31", w.Encode(), false);
    }

    private protected static (string, bool, byte[]) Idp(
        string url, bool userOnly = false, bool caOnly = false, bool someReasons = false, bool indirect = false,
        bool attributeOnly = false, bool unknownField = false)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            WriteName(w, url);
            if (userOnly)
            {
                w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 1));
            }

            if (caOnly)
            {
                w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 2));
            }

            if (someReasons)
            {
                w.WriteBitString([0x40], 1, new Asn1Tag(TagClass.ContextSpecific, 3));
            }

            if (indirect)
            {
                w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 4));
            }

            if (attributeOnly)
            {
                w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 5));
            }

            // A field RFC 5280 section 5.2.5 does not define, which a reader must not skip over.
            if (unknownField)
            {
                w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 9));
            }
        }

        return (CrlDocument.IssuingDistributionPointOid, true, w.Encode());
    }

    // [0] DistributionPointName { [0] fullName { [6] uri } }
    private protected static void WriteName(AsnWriter w, string url)
    {
        using (w.PushSequence(Context0))
        using (w.PushSequence(Context0))
        {
            w.WriteCharacterString(UniversalTagNumber.IA5String, url, new Asn1Tag(TagClass.ContextSpecific, 6));
        }
    }

    private protected byte[] Crl(
        byte[]? revoked = null,
        DateTimeOffset? thisUpdate = null,
        bool noNextUpdate = false,
        byte[]? issuerName = null,
        (string Oid, bool Critical, byte[] Value)[]? extensions = null,
        bool criticalEntryExtension = false,
        bool version1 = false,
        TimeSpan? lifetime = null,
        string? innerAlgorithm = null)
    {
        var algorithm = new AsnWriter(AsnEncodingRules.DER);
        using (algorithm.PushSequence())
        {
            algorithm.WriteObjectIdentifier("1.2.840.10045.4.3.2");
        }

        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            if (!version1)
            {
                tbs.WriteInteger(1);
            }

            if (innerAlgorithm is null)
            {
                tbs.WriteEncodedValue(algorithm.Encode());
            }
            else
            {
                using (tbs.PushSequence())
                {
                    tbs.WriteObjectIdentifier(innerAlgorithm);
                }
            }

            tbs.WriteEncodedValue(issuerName ?? _ca.SubjectName.RawData);
            tbs.WriteUtcTime(thisUpdate ?? _clock.GetUtcNow().AddMinutes(-5));
            if (!noNextUpdate)
            {
                tbs.WriteUtcTime((thisUpdate ?? _clock.GetUtcNow()) + (lifetime ?? TimeSpan.FromDays(1)));
            }

            if (revoked is not null)
            {
                using (tbs.PushSequence())
                using (tbs.PushSequence())
                {
                    tbs.WriteIntegerUnsigned(revoked);
                    tbs.WriteUtcTime(DateTimeOffset.UtcNow.AddDays(-1));
                    if (criticalEntryExtension)
                    {
                        WriteExtensions(tbs, [("1.2.3.4", true, [5, 0])]);
                    }
                }
            }

            if (!version1 && extensions is { Length: > 0 })
            {
                using (tbs.PushSequence(Context0))
                {
                    WriteExtensions(tbs, extensions);
                }
            }
        }

        var signed = tbs.Encode();
        var crl = new AsnWriter(AsnEncodingRules.DER);
        using (crl.PushSequence())
        {
            crl.WriteEncodedValue(signed);
            crl.WriteEncodedValue(algorithm.Encode());
            crl.WriteBitString(_caKey.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }

        return crl.Encode();
    }

    private protected static void WriteExtensions(AsnWriter w, (string Oid, bool Critical, byte[] Value)[] extensions)
    {
        using (w.PushSequence())
        {
            foreach (var (oid, critical, value) in extensions)
            {
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(oid);
                    if (critical)
                    {
                        w.WriteBoolean(true);
                    }

                    w.WriteOctetString(value);
                }
            }
        }
    }

    private protected sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;

        public override DateTimeOffset GetUtcNow() => Now;
    }

    public void Dispose()
    {
        _server.Dispose();
        _ca.Dispose();
        _caKey.Dispose();
        _subjectKey.Dispose();
        GC.SuppressFinalize(this);
    }
}
