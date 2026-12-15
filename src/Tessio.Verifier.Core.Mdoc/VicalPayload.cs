using System.Formats.Cbor;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core.Mdoc;

/// <summary>
/// The VICAL structure inside a verified COSE_Sign1. Reached only after the signature verified and the signer was
/// trusted, so what it refuses is a provider's mistake, not an attack: a refusal still refuses the whole list,
/// because a list read in part would be trusted in part.
/// </summary>
// SPEC: ISO/IEC 18013-5 Annex C.1.7.1, the CDDL of VICAL and CertificateInfo, as the 2025-09-14 working draft
// prints it. Keys it does not name ("* tstr => RFU" and the proprietary "extensions") are skipped.
internal static class VicalPayload
{
    // The structure version this reader knows: C.1.7.1, "VICAL structure version, currently "1.0"".
    private const string KnownVersion = "1.0";

    // RFC 8949 section 3.4.3: tag 2 is an unsigned bignum over a byte string.
    private const CborTag UnsignedBigNum = CborTag.UnsignedBigNum;

    internal static (Vical? Vical, string? Problem) Read(byte[] payload, string signerSubject)
    {
        try
        {
            return (ReadCore(payload, signerSubject), null);
        }
        catch (VicalReader.InvalidVicalException e)
        {
            return (null, e.Message);
        }
        catch (Exception e) when (CborFailure.IsMalformed(e) || e is FormatException or CryptographicException)
        {
            return (null, $"The VICAL's payload is not a well-formed VICAL: {e.Message}");
        }
    }

    private static Vical ReadCore(byte[] payload, string signerSubject)
    {
        var reader = MdocCbor.Reader(payload);
        string? version = null, provider = null;
        ulong? issueId = null;
        DateTimeOffset? date = null, nextUpdate = null, notAfter = null;
        List<VicalEntry>? entries = null;

        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            switch (MdocCbor.ReadText(reader))
            {
                case "version": version = MdocCbor.ReadText(reader); break;
                case "vicalProvider": provider = MdocCbor.ReadText(reader); break;
                case "vicalIssueID": issueId = reader.ReadUInt64(); break;
                case "date": date = MdocCbor.ReadTDate(reader, strict: true); break;
                case "nextUpdate": nextUpdate = MdocCbor.ReadTDate(reader, strict: true); break;
                case "notAfter": notAfter = MdocCbor.ReadTDate(reader, strict: true); break;
                case "certificateInfos": entries = ReadEntries(reader); break;
                default: reader.SkipValue(); break;
            }
        }

        reader.ReadEndMap();
        if (reader.BytesRemaining != 0)
        {
            throw new VicalReader.InvalidVicalException("The VICAL's payload carries bytes after its map.");
        }

        if (version is null || provider is null || date is null || entries is null)
        {
            throw new VicalReader.InvalidVicalException(
                "The VICAL lacks one of version, vicalProvider, date or certificateInfos.");
        }

        if (version != KnownVersion)
        {
            throw new VicalReader.InvalidVicalException($"The VICAL's version is '{version}', not {KnownVersion}.");
        }

        return new Vical
        {
            Version = version, Provider = provider, IssueId = issueId, IssuedAt = date.Value,
            NextUpdate = nextUpdate, NotAfter = notAfter, SignerSubject = signerSubject, Entries = entries,
        };
    }

    private static List<VicalEntry> ReadEntries(CborReader reader)
    {
        List<VicalEntry> entries = [];
        reader.ReadStartArray();
        while (reader.PeekState() != CborReaderState.EndArray)
        {
            entries.Add(ReadEntry(reader, entries.Count));
        }

        reader.ReadEndArray();
        return entries;
    }

    private static VicalEntry ReadEntry(CborReader reader, int index)
    {
        byte[]? certificate = null, serial = null, ski = null;
        List<string>? docTypes = null, profiles = null;
        string? authority = null, country = null, state = null;

        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            switch (MdocCbor.ReadText(reader))
            {
                case "certificate": certificate = reader.ReadByteString(); break;
                case "serialNumber": serial = ReadBigUint(reader); break;
                case "ski": ski = reader.ReadByteString(); break;
                case "docType": docTypes = ReadTexts(reader); break;
                case "certificateProfile": profiles = ReadTexts(reader); break;
                case "issuingAuthority": authority = MdocCbor.ReadText(reader); break;
                case "issuingCountry": country = MdocCbor.ReadText(reader); break;
                case "stateOrProvinceName": state = MdocCbor.ReadText(reader); break;
                default: reader.SkipValue(); break;
            }
        }

        reader.ReadEndMap();

        if (certificate is null || serial is null || ski is null || docTypes is not { Count: > 0 })
        {
            throw new VicalReader.InvalidVicalException(
                $"The VICAL's entry {index} lacks one of certificate, serialNumber, ski or a docType.");
        }

        RequireMatches(certificate, serial, ski, index);
        return new VicalEntry
        {
            Certificate = certificate, DocTypes = docTypes, CertificateProfiles = profiles, IssuingAuthority = authority,
            IssuingCountry = country, StateOrProvinceName = state,
        };
    }

    // The entry's serialNumber and ski describe its certificate (C.1.7.1: "value of the serial number field of the
    // certificate", "value of the Subject Key Identifier field"). An entry that disagrees with its own certificate
    // is refused, so the entry's description is never trusted over the certificate.
    private static void RequireMatches(byte[] der, byte[] serial, byte[] ski, int index)
    {
        using var certificate = DerCertificate.Load(der);
        // SerialNumberBytes is big-endian, as the certificate encodes it.
        if (!Magnitude(certificate.SerialNumberBytes.ToArray()).SequenceEqual(Magnitude(serial)))
        {
            throw new VicalReader.InvalidVicalException($"The VICAL's entry {index} gives a serialNumber its certificate does not have.");
        }

        var keyIds = certificate.Extensions.OfType<X509SubjectKeyIdentifierExtension>()
            .Select(e => e.SubjectKeyIdentifierBytes.ToArray()).ToList();
        if (!keyIds.Exists(id => id.AsSpan().SequenceEqual(ski)))
        {
            throw new VicalReader.InvalidVicalException($"The VICAL's entry {index} gives an ski its certificate does not have.");
        }
    }

    // A big-endian unsigned integer without leading zero octets, so 0x00FF and 0xFF compare equal.
    private static byte[] Magnitude(byte[] bigEndian) => [.. bigEndian.SkipWhile(b => b == 0)];

    // biguint: an unsigned integer or tag 2 over its big-endian bytes (RFC 8949 section 3.4.3).
    private static byte[] ReadBigUint(CborReader reader)
    {
        if (reader.PeekState() == CborReaderState.UnsignedInteger)
        {
            return new BigInteger(reader.ReadUInt64()).ToByteArray(isUnsigned: true, isBigEndian: true);
        }

        if (reader.PeekState() != CborReaderState.Tag || reader.ReadTag() != UnsignedBigNum)
        {
            throw new VicalReader.InvalidVicalException("A VICAL serialNumber is not an unsigned integer.");
        }

        return reader.ReadByteString();
    }

    private static List<string> ReadTexts(CborReader reader)
    {
        List<string> texts = [];
        reader.ReadStartArray();
        while (reader.PeekState() != CborReaderState.EndArray)
        {
            texts.Add(MdocCbor.ReadText(reader));
        }

        reader.ReadEndArray();
        return texts;
    }
}
