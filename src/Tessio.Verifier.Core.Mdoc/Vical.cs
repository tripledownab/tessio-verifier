using System.Diagnostics.CodeAnalysis;

namespace Tessio.Verifier.Core.Mdoc;

/// <summary>
/// A verified issuer certificate authority list (VICAL) whose signature verified and whose signer the caller's
/// trust resolver trusted. Read with <see cref="VicalReader.ReadAsync"/>.
/// </summary>
/// <remarks>
/// The entries are the issuer CAs the provider vouches for. Whether to trust one for a credential is the
/// caller's decision: install <see cref="AnchorsFor"/> as trust anchors for that document type, so a chain still
/// has to verify to one of them. <see cref="NextUpdate"/> is reported and not judged here, because how long past
/// it a list may still be used is the caller's policy.
/// </remarks>
public sealed record Vical
{
    /// <summary>The structure version, such as "1.0".</summary>
    public required string Version { get; init; }

    /// <summary>The provider that issued the list (<c>vicalProvider</c>).</summary>
    public required string Provider { get; init; }

    /// <summary>The issue number (<c>vicalIssueID</c>), which increases with each issue; null when absent.</summary>
    public ulong? IssueId { get; init; }

    /// <summary>When the list was issued (<c>date</c>).</summary>
    public required DateTimeOffset IssuedAt { get; init; }

    /// <summary>When the next issue is expected (<c>nextUpdate</c>); null when absent.</summary>
    public DateTimeOffset? NextUpdate { get; init; }

    /// <summary>When the list stops being valid (<c>notAfter</c>); null when absent. A list past it is refused.</summary>
    public DateTimeOffset? NotAfter { get; init; }

    /// <summary>The subject of the certificate that signed the list.</summary>
    public required string SignerSubject { get; init; }

    /// <summary>The listed issuer CAs, in the list's order.</summary>
    public required IReadOnlyList<VicalEntry> Entries { get; init; }

    /// <summary>
    /// The DER issuer CA certificates listed for <paramref name="docType"/>, such as <c>org.iso.18013.5.1.mDL</c>,
    /// to install as trust anchors for that document type.
    /// </summary>
    /// <remarks>
    /// SPEC: C.1.7.1 says a relying party "should not attempt to use the certificate as a trust point for an
    /// ecosystem whose document type is not listed". It also says "certificateProfile" gives a certificate's
    /// intended use, the IACA OID of B.1.1 for an IACA root. An entry naming profiles is returned only when one of them is the
    /// IACA's: another root listed for the same document type, such as one for reader authentication, is not an issuer
    /// anchor. An entry naming none is returned, because the profile is optional and its document type already says
    /// what it is for.
    /// </remarks>
    public IReadOnlyList<ReadOnlyMemory<byte>> AnchorsFor(string docType)
    {
        ArgumentNullException.ThrowIfNull(docType);
        return [.. Entries
            .Where(e => e.DocTypes.Contains(docType, StringComparer.Ordinal))
            .Where(e => e.CertificateProfiles is null || e.CertificateProfiles.Any(IsIacaProfile))
            .Select(e => e.Certificate)];
    }

    // id-mdl-kp-mdlIACA { iso(1) standard(0) 18013 5 1 7 } and id-mdoc-kp-mdocIACA { iso(1) standard(0) 23220 4 1 7 }
    // (B.1.1). The field is a URN (RFC 8141), so the OID's URN form (RFC 3061) is read as well as the bare OID.
    private static readonly string[] IacaProfiles =
        ["urn:oid:1.0.18013.5.1.7", "urn:oid:1.0.23220.4.1.7", "1.0.18013.5.1.7", "1.0.23220.4.1.7"];

    private static bool IsIacaProfile(string profile) => IacaProfiles.Contains(profile, StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// One issuer CA listed in a <see cref="Vical"/> (a <c>CertificateInfo</c>). Its texts are as the provider wrote them:
/// clean them before writing them to a log or a page.
/// </summary>
public sealed record VicalEntry
{
    /// <summary>The DER certificate. Its serial number and subject key identifier matched the entry's.</summary>
    public required ReadOnlyMemory<byte> Certificate { get; init; }

    /// <summary>The document types the certificate may be a trust point for; never empty.</summary>
    public required IReadOnlyList<string> DocTypes { get; init; }

    /// <summary>The certificate's intended uses (<c>certificateProfile</c>), as URNs; null when absent.</summary>
    public IReadOnlyList<string>? CertificateProfiles { get; init; }

    /// <summary>The issuing authority's name (<c>issuingAuthority</c>); null when absent.</summary>
    public string? IssuingAuthority { get; init; }

    /// <summary>The issuing country or subdivision code (<c>issuingCountry</c>); null when absent.</summary>
    public string? IssuingCountry { get; init; }

    /// <summary>The state or province (<c>stateOrProvinceName</c>); null when absent.</summary>
    public string? StateOrProvinceName { get; init; }
}

/// <summary>The outcome of <see cref="VicalReader.ReadAsync"/>: the list or the reason it is refused.</summary>
public sealed record VicalReadResult
{
    /// <summary>The list when it verified; null when refused.</summary>
    public Vical? Vical { get; init; }

    /// <summary>Why the list is refused; null when it verified.</summary>
    public string? Problem { get; init; }

    /// <summary>Whether the list verified.</summary>
    [MemberNotNullWhen(true, nameof(Vical))]
    [MemberNotNullWhen(false, nameof(Problem))]
    public bool Verified => Vical is not null;
}
