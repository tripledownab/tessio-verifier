using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust.Tests;

/// <summary>
/// What belongs here: making a correctly signed certificate that carries one extension twice, which RFC 5280
/// section 4.2 forbids and the platform will not build. The certificate is issued with a placeholder extension.
/// The placeholder's identifier is then rewritten to the repeated one and the result is signed again.
/// </summary>
internal static class RepeatedExtension
{
    /// <summary>
    /// The placeholder's object identifier. It encodes to as many bytes as any 2.5.29.x below 128, so swapping it
    /// changes no length in the certificate.
    /// </summary>
    public const string Placeholder = "2.5.29.99";

    /// <summary>
    /// <paramref name="certificate"/> with its <see cref="Placeholder"/> extension renamed to <paramref name="oid"/>,
    /// signed again with <paramref name="issuerKey"/> (ECDSA with SHA-256, as the original was).
    /// </summary>
    public static X509Certificate2 Rename(X509Certificate2 certificate, string oid, ECDsa issuerKey)
    {
        var from = Encoded(Placeholder);
        var to = Encoded(oid);
        Assert.Equal(from.Length, to.Length);

        var outer = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
        var tbs = outer.ReadEncodedValue().ToArray();
        var algorithm = outer.ReadEncodedValue().ToArray();

        var at = tbs.AsSpan().IndexOf(from);
        Assert.True(at >= 0, "the certificate carries no placeholder extension");
        Assert.Equal(-1, tbs.AsSpan(at + 1).IndexOf(from));
        to.CopyTo(tbs, at);

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(tbs);
            writer.WriteEncodedValue(algorithm);
            writer.WriteBitString(issuerKey.SignData(tbs, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }

        return DerCertificate.Load(writer.Encode());
    }

    /// <summary>A placeholder extension carrying <paramref name="value"/>, to be renamed by <see cref="Rename"/>.</summary>
    public static X509Extension Placeheld(X509Extension value) => new(Placeholder, value.RawData, value.Critical);

    private static byte[] Encoded(string oid)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteObjectIdentifier(oid);
        return writer.Encode();
    }
}
