namespace Tessio.Verifier.Core;

/// <summary>
/// The one way to build a <see cref="ErrorCodes.StatusInvalid"/> or <see cref="ErrorCodes.StatusUnresolvable"/>
/// failure, so that every one carries its <see cref="VerificationError.Reason"/>. StatusRefusalGuardTests refuses
/// either code anywhere else in the source.
/// </summary>
internal static class StatusRefusal
{
    public static VerificationError Invalid(string reason, string message) => Of(ErrorCodes.StatusInvalid, reason, message);

    public static VerificationError Unresolvable(string reason, string message) => Of(ErrorCodes.StatusUnresolvable, reason, message);

    /// <summary>For a code chosen elsewhere, such as the trust seam's refusal code.</summary>
    public static VerificationError Of(string code, string reason, string message) =>
        new() { Code = code, Message = message, Reason = reason };

    /// <summary>
    /// Why a status reference or list could not be used, before it becomes a <see cref="VerificationError"/>:
    /// the readers that find it do not decide the code.
    /// </summary>
    internal sealed record Problem(string Reason, string Message);
}
