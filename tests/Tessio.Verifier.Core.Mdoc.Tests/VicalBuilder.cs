using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.Cose;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Core.Mdoc.Tests;

/// <summary>
/// Mints VICALs in the shape a provider publishes them: an untagged COSE_Sign1 with alg alone in the protected
/// header and the x5chain (signer, issuing CA, root) in the unprotected one, dates as tag 0, serial numbers as tag 2
/// bignums and a capitalised proprietary key the reader must skip. Every property is a knob a negative test turns.
/// </summary>
internal sealed class VicalBuilder : IDisposable
{
    public const string Mdl = "org.iso.18013.5.1.mDL";

    private readonly List<IDisposable> _owned = [];

    public VicalBuilder()
    {
        (Root, RootKey) = Ca("CN=Test VICAL Root", issuer: null, issuerKey: null);
        (IssuingCa, IssuingKey) = Ca("CN=Test VICAL Issuing CA", Root, RootKey);
        (Signer, SignerKey) = Leaf(new X500DistinguishedName("CN=Test VICAL Signer"), IssuingCa, IssuingKey, [SignerPurpose]);
        (Iaca, _) = Ca("CN=Test IACA, C=US, ST=US-TS", issuer: null, issuerKey: null);
    }

    /// <summary>The VICAL signer extended key usage of ISO/IEC 18013-5:2021 Annex C, Table C.1.</summary>
    public const string SignerPurpose = "1.0.18013.5.1.8";

    public X509Certificate2 Root { get; }

    public ECDsa RootKey { get; }

    public X509Certificate2 IssuingCa { get; }

    public ECDsa IssuingKey { get; }

    public X509Certificate2 Signer { get; set; }

    public ECDsa SignerKey { get; set; }

    /// <summary>The issuer CA listed in the one entry.</summary>
    public X509Certificate2 Iaca { get; }

    public string Version { get; set; } = "1.0";

    public bool OmitDate { get; set; }

    public DateTimeOffset Date { get; set; } = DateTimeOffset.UtcNow.AddHours(-1);

    public DateTimeOffset? NextUpdate { get; set; } = DateTimeOffset.UtcNow.AddHours(23);

    public DateTimeOffset? NotAfter { get; set; }

    public IReadOnlyList<string> DocTypes { get; set; } = [Mdl];

    /// <summary>The entry's serial number; the IACA's own when null.</summary>
    public byte[]? Serial { get; set; }

    /// <summary>The entry's ski; the IACA's own when null.</summary>
    public byte[]? Ski { get; set; }

    public bool Tagged { get; set; }

    /// <summary>Write vicalIssueID as text instead of an unsigned integer.</summary>
    public bool IssueIdAsText { get; set; }

    /// <summary>Write notAfter as this text, under tag 0, in place of <see cref="NotAfter"/>.</summary>
    public string? NotAfterText { get; set; }

    /// <summary>Write the dates without tag 0.</summary>
    public bool UntaggedDates { get; set; }

    /// <summary>Append a byte after the payload map.</summary>
    public bool TrailingByte { get; set; }

    /// <summary>The entry's certificateProfile; omitted when null.</summary>
    public IReadOnlyList<string>? CertificateProfiles { get; set; }

    public bool ChainInProtectedHeader { get; set; }

    public HashAlgorithmName Hash { get; set; } = HashAlgorithmName.SHA256;

    /// <summary>
    /// A signer, under the issuing CA, carrying exactly these extended key usages (none when empty), named
    /// <paramref name="commonName"/>.
    /// </summary>
    public (X509Certificate2 Certificate, ECDsa Key) IssueSigner(
        IReadOnlyList<string> purposes, X509KeyUsageFlags? usage = X509KeyUsageFlags.NonRepudiation, ECCurve? curve = null,
        string commonName = "Test VICAL Signer")
    {
        var name = new X500DistinguishedNameBuilder();
        name.AddCommonName(commonName);
        return Leaf(name.Build(), IssuingCa, IssuingKey, [.. purposes], usage, curve);
    }

    public byte[] Build()
    {
        var protectedHeaders = new CoseHeaderMap();
        var unprotectedHeaders = new CoseHeaderMap();
        var chain = CoseHeaderValue.FromEncodedValue(EncodeChain([Signer, IssuingCa, Root]));
        (ChainInProtectedHeader ? protectedHeaders : unprotectedHeaders).Add(new CoseHeaderLabel(33), chain);

        var signer = new CoseSigner(SignerKey, Hash, protectedHeaders, unprotectedHeaders);
        var tagged = CoseSign1Message.SignEmbedded(Payload(), signer);
        if (Tagged)
        {
            return tagged;
        }

        // The platform writes tag 18 (0xD2); a provider's list is untagged.
        return tagged[0] == 0xD2 ? tagged[1..] : tagged;
    }

    private byte[] Payload()
    {
        var writer = new CborWriter(CborConformanceMode.Lax);
        writer.WriteStartMap(null);
        writer.WriteTextString("version");
        writer.WriteTextString(Version);
        writer.WriteTextString("vicalProvider");
        writer.WriteTextString("Test Provider");
        if (!OmitDate)
        {
            WriteDate(writer, "date", Date);
        }

        if (NotAfterText is { } notAfterText)
        {
            writer.WriteTextString("notAfter");
            writer.WriteTag(CborTag.DateTimeString);
            writer.WriteTextString(notAfterText);
        }

        writer.WriteTextString("vicalIssueID");
        if (IssueIdAsText)
        {
            writer.WriteTextString("7");
        }
        else
        {
            writer.WriteUInt64(7);
        }

        WriteDate(writer, "nextUpdate", NextUpdate);
        WriteDate(writer, "notAfter", NotAfter);
        writer.WriteTextString("certificateInfos");
        writer.WriteStartArray(1);
        WriteEntry(writer);
        writer.WriteEndArray();
        writer.WriteTextString("vicalURL");
        writer.WriteTextString("https://vical.example/vical/vc");
        writer.WriteEndMap();
        var encoded = writer.Encode();
        return TrailingByte ? [.. encoded, 0x00] : encoded;
    }

    private void WriteEntry(CborWriter writer)
    {
        writer.WriteStartMap(null);
        writer.WriteTextString("certificate");
        writer.WriteByteString(Iaca.RawData);
        writer.WriteTextString("serialNumber");
        writer.WriteTag(CborTag.UnsignedBigNum);
        writer.WriteByteString(Serial ?? Iaca.SerialNumberBytes.ToArray());
        writer.WriteTextString("ski");
        writer.WriteByteString(Ski ?? Iaca.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single().SubjectKeyIdentifierBytes.ToArray());
        writer.WriteTextString("docType");
        writer.WriteStartArray(DocTypes.Count);
        foreach (var docType in DocTypes)
        {
            writer.WriteTextString(docType);
        }

        writer.WriteEndArray();
        if (CertificateProfiles is { } profiles)
        {
            writer.WriteTextString("certificateProfile");
            writer.WriteStartArray(profiles.Count);
            foreach (var profile in profiles)
            {
                writer.WriteTextString(profile);
            }

            writer.WriteEndArray();
        }

        writer.WriteTextString("issuingAuthority");
        writer.WriteTextString("c=US,st=US-TS,cn=Test IACA");
        writer.WriteTextString("issuingCountry");
        writer.WriteTextString("US");
        writer.WriteTextString("stateOrProvinceName");
        writer.WriteTextString("US-TS");
        writer.WriteTextString("Extensions");
        writer.WriteStartMap(0);
        writer.WriteEndMap();
        writer.WriteEndMap();
    }

    private void WriteDate(CborWriter writer, string key, DateTimeOffset? value)
    {
        if (value is not { } date)
        {
            return;
        }

        writer.WriteTextString(key);
        if (UntaggedDates)
        {
            writer.WriteTextString(date.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture));
        }
        else
        {
            writer.WriteDateTimeOffset(date);
        }
    }

    private static byte[] EncodeChain(IEnumerable<X509Certificate2> chain)
    {
        var writer = new CborWriter();
        var certificates = chain.ToList();
        writer.WriteStartArray(certificates.Count);
        foreach (var certificate in certificates)
        {
            writer.WriteByteString(certificate.RawData);
        }

        writer.WriteEndArray();
        return writer.Encode();
    }

    private (X509Certificate2, ECDsa) Ca(string subject, X509Certificate2? issuer, ECDsa? issuerKey)
    {
        var key = Own(ECDsa.Create(ECCurve.NamedCurves.nistP256));
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var certificate = issuer is null
            ? request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5))
            : Issue(request, issuer, issuerKey!);
        return (Own(certificate), key);
    }

    private (X509Certificate2, ECDsa) Leaf(
        X500DistinguishedName subject, X509Certificate2 issuer, ECDsa issuerKey, string[] purposes,
        X509KeyUsageFlags? usage = X509KeyUsageFlags.NonRepudiation, ECCurve? curve = null)
    {
        var key = Own(ECDsa.Create(curve ?? ECCurve.NamedCurves.nistP256));
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        if (usage is { } flags)
        {
            request.CertificateExtensions.Add(new X509KeyUsageExtension(flags, true));
        }
        if (purposes.Length > 0)
        {
            var oids = new OidCollection();
            foreach (var purpose in purposes)
            {
                oids.Add(new Oid(purpose));
            }

            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, true));
        }

        return (Own(Issue(request, issuer, issuerKey)), key);
    }

    private static X509Certificate2 Issue(CertificateRequest request, X509Certificate2 issuer, ECDsa issuerKey)
    {
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        return request.Create(
            issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey),
            DateTimeOffset.UtcNow.AddHours(-12), DateTimeOffset.UtcNow.AddYears(3), Guid.NewGuid().ToByteArray());
    }

    private T Own<T>(T item)
        where T : IDisposable
    {
        _owned.Add(item);
        return item;
    }

    public void Dispose()
    {
        foreach (var item in _owned)
        {
            item.Dispose();
        }
    }
}
