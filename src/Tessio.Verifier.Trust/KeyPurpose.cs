// What belongs here: whether a certificate's key usage allows the purpose a caller relies on it for. The caller knows
// the purpose (it is the verifier of a format); the trust resolver does not, which is why CriticalExtensions only
// decodes key usage and leaves the purpose to this class's callers.

using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

namespace Tessio.Verifier.Trust;

/// <summary>
/// Whether a certificate's key may be relied on to verify a signature over data or over a CRL, read from its key usage.
/// The one reader of key usage for those purposes, so every check reads it the same way.
/// </summary>
/// <remarks>
/// <para>
/// SPEC: RFC 5280 section 4.2.1.3, key usage "defines the purpose (e.g., encipherment, signature, certificate signing)
/// of the key contained in the certificate". Two bits are for verifying signatures other than on certificates and
/// CRLs. digitalSignature is for such signatures "used in an entity authentication service, a data origin
/// authentication service, and/or an integrity service". nonRepudiation is for those "used to provide a
/// non-repudiation service". An issuer's signature over a credential is the first kind, so digitalSignature is the
/// bit that fits, and ISO/IEC 18013-5 Annex B.1.4 asks a document signer for it alone. THIS CHECK IS DELIBERATELY MORE
/// LENIENT and accepts either bit, because a signer on the EU age verification acceptance list asserts nonRepudiation
/// alone. A certificate with no key usage does not restrict its key.
/// </para>
/// <para>
/// EXTENDED KEY USAGE IS NOT CHECKED, WHICH DEPARTS FROM RFC 5280. Section 4.2.1.12 says that when the extension is
/// present "the certificate MUST only be used for one of the purposes indicated". ISO/IEC 18013-5 Annex B gives a
/// document signer its own purpose. No signer's extended key usage is checked, whatever the format. Real signers
/// trusted for age verification carry other purposes, among them code signing and TLS, so holding them to the
/// document signer's would refuse genuine credentials. A certificate whose only purpose is TLS is therefore accepted
/// as a signer.
/// </para>
/// <para>
/// READ BY OBJECT IDENTIFIER, FROM THE DER, NOT FROM THE PLATFORM'S PARSED VIEW, so the answer is the same on every
/// operating system. BER encoding rules are accepted, as <see cref="CriticalExtensions"/> accepts them, so a key usage
/// ending in zero bits is still read. A key usage that does not decode is refused whether or not it is critical:
/// section 4.2 has a recognised extension processed. An undecodable one cannot be. EVERY COPY IS READ: section 4.2
/// forbids a certificate to carry two. Where one does anyway, each must allow the purpose. The platform's
/// parsed view reads only the first.
/// </para>
/// </remarks>
internal static class KeyPurpose
{
    // RFC 5280 section 4.2.1.3.
    private const string KeyUsageOid = "2.5.29.15";

    // digitalSignature (bit 0) and nonRepudiation (bit 1) of the KeyUsage BIT STRING, the two most significant bits of
    // its first octet.
    private const byte SignatureBits = 0x80 | 0x40;

    // cRLSign (bit 6), "for verifying signatures on certificate revocation lists", the second least significant bit
    // of the first octet.
    private const byte CrlSignBit = 0x02;

    /// <summary>
    /// Why <paramref name="certificate"/>'s key may not be relied on to verify a signature over data; null when it may.
    /// </summary>
    /// <param name="certificate">The certificate whose key verified the signature.</param>
    /// <param name="role">What the certificate is, for the refusal text, such as "Document Signer certificate".</param>
    internal static string? SignatureRefusal(X509Certificate2 certificate, string role) =>
        Allows(certificate, SignatureBits)
            ? null
            : $"The {role} '{certificate.Subject}' has a key usage that allows neither digitalSignature nor "
                + "nonRepudiation, so its key may not be relied on for this signature.";

    /// <summary>Whether <paramref name="certificate"/>'s key may be relied on to verify a CRL's signature.</summary>
    internal static bool AllowsCrlSigning(X509Certificate2 certificate) => Allows(certificate, CrlSignBit);

    // True unless some key usage copy sets none of the bits in mask or does not decode.
    private static bool Allows(X509Certificate2 certificate, byte mask)
    {
        foreach (var extension in certificate.Extensions)
        {
            if (string.Equals(extension.Oid?.Value, KeyUsageOid, StringComparison.Ordinal) && !Allows(extension, mask))
            {
                return false;
            }
        }

        return true;
    }

    private static bool Allows(X509Extension extension, byte mask)
    {
        try
        {
            var reader = new AsnReader(extension.RawData, AsnEncodingRules.BER);
            var bits = reader.ReadBitString(out _);
            reader.ThrowIfNotEmpty();
            return bits.Length > 0 && (bits[0] & mask) != 0;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }
}
