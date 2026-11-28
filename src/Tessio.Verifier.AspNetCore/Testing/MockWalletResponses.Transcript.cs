// What belongs in this file: mdoc answers over a session transcript the caller built, for a transport this library
// does not run itself, such as an ISO/IEC 18013-5 in-person session read by the caller's own reader. Answers to the
// sessions this library runs (OpenID4VP, the Digital Credentials API, Annex C) build their transcript themselves.
using System.Security.Cryptography;

namespace Tessio.Verifier.AspNetCore.Testing;

public sealed partial class MockWalletResponses
{
    /// <summary>
    /// An ISO/IEC 18013-5 DeviceResponse whose <c>deviceSignature</c> covers <paramref name="sessionTranscript"/>, as
    /// the mock issuer's mdoc presented to a reader in person would answer. Returned base64url.
    /// </summary>
    /// <remarks>
    /// The caller builds the transcript, because the transport that agreed it is the caller's. For an in-person read
    /// it is the ISO/IEC 18013-5 <c>SessionTranscript</c> array, which carries the reader's ephemeral key. Pass that
    /// array itself, not <c>SessionTranscriptBytes</c>: the mock and the verifier both use the bytes as given, so an
    /// already wrapped transcript is consistent here and wrong against a real mdoc. Verify the answer with the same bytes
    /// in <see cref="Core.Mdoc.MdocVerificationContext"/>. Trust: register <see cref="MdocIacaCertificate"/> as the
    /// trust anchor, as for <see cref="CreateMdocResponse"/>.
    /// </remarks>
    /// <param name="sessionTranscript">The SessionTranscript array's CBOR encoding, not wrapped in tag 24.</param>
    /// <param name="claimNames">Elements to disclose; defaults as for <see cref="CreateMdocResponse"/>.</param>
    /// <param name="docType">mdoc docType. Defaults to the EU age-verification attestation.</param>
    /// <param name="mdocNamespace">Namespace holding the elements. Defaults to <paramref name="docType"/>.</param>
    /// <param name="claimValues">Values to disclose, by claim name, overriding the sample persona.</param>
    public string CreateMdocResponseOverTranscript(
        byte[] sessionTranscript,
        IEnumerable<string>? claimNames = null,
        string? docType = null,
        string? mdocNamespace = null,
        IReadOnlyDictionary<string, object>? claimValues = null)
    {
        ArgumentNullException.ThrowIfNull(sessionTranscript);

        var type = docType ?? EuAgeVerificationDocType;
        return _mdocIssuer.IssueDeviceResponseOverTranscript(
            NamesToDisclose(claimNames, claimValues), type, mdocNamespace ?? type, sessionTranscript, claimValues);
    }

    /// <summary>
    /// The same answer authenticated with <c>deviceMac</c> instead of a signature: the MAC key is agreed between the
    /// mdoc's device key and <paramref name="readerKey"/>, the derivation <see cref="Core.Mdoc.MdocMacKeySource"/>
    /// cites and checks. Returned base64url.
    /// </summary>
    /// <remarks>
    /// A verifier checks it with the reader's private key (<see cref="Core.Mdoc.MdocMacKeySource.FromPrivateKey"/>)
    /// and only when it accepts deviceMac at all (<see cref="Core.Mdoc.MdocVerifierOptions.AcceptDeviceMac"/>). One
    /// that does not refuses it, which is the other thing a test of an in-person route may need to show.
    /// </remarks>
    /// <param name="sessionTranscript">The SessionTranscript array's CBOR encoding, not wrapped in tag 24.</param>
    /// <param name="readerKey">
    /// The reader's ephemeral public key on P-256, in an in-person read the one the transcript carries. A key with its
    /// private part is refused, as a wallet never holds it.
    /// </param>
    /// <param name="claimNames">Elements to disclose; defaults as for <see cref="CreateMdocResponse"/>.</param>
    /// <param name="docType">mdoc docType. Defaults to the EU age-verification attestation.</param>
    /// <param name="mdocNamespace">Namespace holding the elements. Defaults to <paramref name="docType"/>.</param>
    /// <param name="claimValues">Values to disclose, by claim name, overriding the sample persona.</param>
    /// <exception cref="ArgumentException">
    /// <paramref name="readerKey"/> is not on P-256, has no public point or carries its private part.
    /// </exception>
    public string CreateMdocMacResponseOverTranscript(
        byte[] sessionTranscript,
        ECParameters readerKey,
        IEnumerable<string>? claimNames = null,
        string? docType = null,
        string? mdocNamespace = null,
        IReadOnlyDictionary<string, object>? claimValues = null)
    {
        ArgumentNullException.ThrowIfNull(sessionTranscript);

        var type = docType ?? EuAgeVerificationDocType;
        return _mdocIssuer.IssueDeviceResponseOverTranscript(
            NamesToDisclose(claimNames, claimValues), type, mdocNamespace ?? type, sessionTranscript, claimValues,
            macReaderKey: ReaderPublicKey(readerKey, nameof(readerKey)));
    }
}
