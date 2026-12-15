using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.Cose;
using System.Security.Cryptography.X509Certificates;
using Tessio.Verifier.Trust;

namespace Tessio.Verifier.Core.Mdoc;

/// <summary>
/// Reads a signed VICAL: checks its signature and asks a trust resolver whether its signer is trusted. What it
/// returns is the listed issuer CAs.
/// </summary>
/// <remarks>
/// <para>
/// SPEC: ISO/IEC 18013-5 Annex C. Read from the 2025-09-14 working draft of the second edition (C.1.7.1, C.1.7.2
/// and C.1.8), whose Annex C pages carry the 2021 edition's footer. The list is "signed by the untagged COSE_Sign1
/// structure", alg "shall be included ... in the protected header". The signer's certificate "shall be included
/// as an x5chain element ... as an unprotected header element". A tagged message and an x5chain in the protected
/// header are accepted too: neither weakens the check, because the chain is held to the resolver either way.
/// </para>
/// <para>
/// C.1.8 has a reader validate the signer's chain, verify the signature, then "validate that the nextUpdate date is
/// in the future". The first two are done here, the chain through <c>signerTrust</c>, so the library's one set of
/// chain rules applies. The third is left to the caller (<see cref="Vical.NextUpdate"/>), because how long past it a
/// list may still be used is a deployment's policy. A list past its own <c>notAfter</c> is refused here: the
/// structure calls that the "date after which the VICAL is not valid".
/// </para>
/// <para>
/// THREE THINGS ARE THE CALLER'S. Revocation: C.1.8 validates the chain "according to 12.8.3", which has a reader
/// use certificate revocation information. The resolver checks it only when it is given a
/// <see cref="CertificateRevocationPolicy"/>, so give it one that requires status for the provider's root. Rollback:
/// <c>vicalIssueID</c> "shall be unique and monotonically increasing", so refuse a list whose
/// <see cref="Vical.IssueId"/> is lower than the last one accepted. Otherwise a cache or mirror could serve an
/// older list that still names a withdrawn CA. Time: give the resolver the same clock, because it judges the signer's
/// validity on its own.
/// </para>
/// </remarks>
public static class VicalReader
{
    // SPEC: C.1.7.2, Table C.1: "Mandatory: 1.0.18013.5.1.8 (mdlVICAL) Recommended: 1.0.23220.4.1.8 (mdocVICAL)",
    // and B.1.1, of the generic OIDs, "it is still mandatory for the mDL specific OIDs to also be present". So the
    // mandatory one is required. A signer carrying only the generic one is refused, because the root that signs a
    // VICAL signer may sign other things.
    private static readonly string[] VicalSignerPurposes = ["1.0.18013.5.1.8"];

    // The protected header labels this reader processes: alg (1) and x5chain (33).
    private static readonly int[] UnderstoodLabels = [1, CoseX509.X5Chain];

    private static readonly CoseHeaderLabel X5ChainLabel = new(CoseX509.X5Chain);

    /// <summary>Reads and verifies <paramref name="signedVical"/>. Never throws for anything about the bytes.</summary>
    /// <param name="signedVical">The COSE_Sign1 as downloaded.</param>
    /// <param name="signerTrust">
    /// Decides whether the signer's x5chain is trusted: for a provider's list, a resolver whose only anchor is that
    /// provider's root, with a revocation policy that requires status for it. It is asked with the signer's subject
    /// as the issuer, which comes from the list and proves nothing; a resolver that trusts by name instead of by
    /// chain must not be used here.
    /// </param>
    /// <param name="clock">
    /// Time for the list's own notAfter; the system clock when null. Give the resolver the same one.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<VicalReadResult> ReadAsync(
        byte[] signedVical, ITrustListResolver signerTrust, TimeProvider? clock = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(signedVical);
        ArgumentNullException.ThrowIfNull(signerTrust);

        ReadOnlyMemory<byte>[] chain;
        byte[] payload;
        string signerSubject;
        try
        {
            (chain, payload, signerSubject) = VerifySignature(signedVical);
        }
        catch (InvalidVicalException e)
        {
            return Refused(e.Message);
        }
        catch (Exception e) when (CborFailure.IsMalformed(e) || e is CryptographicException or ArgumentException)
        {
            return Refused($"The VICAL is not a well-formed COSE_Sign1: {e.Message}");
        }

        var trust = await signerTrust.ResolveAsync(signerSubject, chain, ct).ConfigureAwait(false);
        if (!trust.Trusted)
        {
            // The subject comes last: a long one would otherwise push the reason out of the bounded line.
            return Refused($"The VICAL's signer is not trusted: {trust.Reason} Signer: '{signerSubject}'.");
        }

        var (vical, problem) = VicalPayload.Read(payload, signerSubject);
        if (vical is null)
        {
            return Refused(problem!);
        }

        if (vical.NotAfter is { } notAfter && (clock ?? TimeProvider.System).GetUtcNow() > notAfter)
        {
            return Refused($"The VICAL's notAfter, {notAfter:O}, has passed.");
        }

        return new VicalReadResult { Vical = vical };
    }

    // A reason carries the signer's subject and other text from the downloaded list, so it leaves as one bounded line.
    private static VicalReadResult Refused(string problem) => new() { Problem = MessageText.OneLine(problem) };

    private static (ReadOnlyMemory<byte>[] Chain, byte[] Payload, string SignerSubject) VerifySignature(byte[] signedVical)
    {
        var message = CoseSign1Verification.Decode(signedVical, out var problem)
            ?? throw new InvalidVicalException($"The VICAL is not a well-formed COSE_Sign1: {problem}");

        if (CoseSign1Verification.Algorithm(message) is not { } alg || !CoseSignerCurve.TryGet(alg, out var curve))
        {
            throw new InvalidVicalException("The VICAL's algorithm is not one of ES256, ES384, ES512 or ESP256.");
        }

        if (!CoseSign1Verification.CriticalHeadersUnderstood(message, UnderstoodLabels))
        {
            throw new InvalidVicalException("The VICAL marks a header critical that this reader does not process.");
        }

        // The platform's decoder refuses a label given in both buckets, so at most one of these holds it.
        if (!message.ProtectedHeaders.TryGetValue(X5ChainLabel, out var x5chain)
            && !message.UnprotectedHeaders.TryGetValue(X5ChainLabel, out x5chain))
        {
            throw new InvalidVicalException("The VICAL carries no x5chain.");
        }

        if (message.Content is not { } content)
        {
            throw new InvalidVicalException("The VICAL carries no embedded payload.");
        }

        var chain = CoseX509.ReadValue(x5chain.EncodedValue, CborConformanceMode.Strict);
        using var signer = DerCertificate.Load(chain[0].ToArray());
        // SPEC: C.1.7.2, Table C.1 makes key usage mandatory ("M") for a VICAL signer, so one without it is refused.
        if (KeyPurpose.SignatureRefusal(signer, "VICAL signer certificate", keyUsageRequired: true) is { } refusal)
        {
            throw new InvalidVicalException(refusal);
        }

        if (KeyPurpose.PurposeRefusal(signer, "VICAL signer certificate", VicalSignerPurposes) is { } purpose)
        {
            throw new InvalidVicalException(purpose);
        }

        using var key = signer.GetECDsaPublicKey()
            ?? throw new InvalidVicalException("The VICAL's signer certificate carries no EC key.");
        // A key on an explicit, unnamed curve has no OID at all and is not on the named curve either.
        if (key.ExportParameters(false).Curve.Oid?.Value != curve)
        {
            throw new InvalidVicalException("The VICAL's signing key is not on the curve its algorithm names.");
        }

        if (!CoseSign1Verification.VerifyEmbedded(message, key, UnderstoodLabels))
        {
            throw new InvalidVicalException("The VICAL's signature does not verify.");
        }

        return (chain, content.ToArray(), signer.Subject);
    }

    /// <summary>Why the bytes are not a usable VICAL; becomes the <see cref="VicalReadResult.Problem"/>.</summary>
    internal sealed class InvalidVicalException(string message) : Exception(message);
}
