namespace Tessio.Verifier.Core;

/// <summary>
/// A single verification failure.
/// </summary>
/// <remarks>FROZEN contract (contracts-v0). Extended additively with the optional <see cref="Reason"/>; no
/// existing member changed.</remarks>
public sealed record VerificationError
{
    /// <summary>Machine-readable failure code (stable identifier used for log/metric grouping).</summary>
    public required string Code { get; init; }

    /// <summary>Human-readable failure message.</summary>
    public required string Message { get; init; }

    /// <summary>
    /// Which of the code's several causes this is, as one of the stable values in <see cref="ErrorReasons"/>. Null
    /// where the code has no finer reason.
    /// </summary>
    /// <remarks>
    /// <see cref="Message"/> names what was found, so it can carry a URI, a certificate subject or a value from the
    /// presentation. It is meant for a log. A reason is one fixed value, built from nothing presented, so it can be
    /// kept wherever the code is kept: on a stored record, in a metric. Set today for
    /// <see cref="ErrorCodes.StatusInvalid"/> and <see cref="ErrorCodes.StatusUnresolvable"/>, which have the most
    /// causes and the least that a code alone can tell apart.
    /// </remarks>
    public string? Reason { get; init; }
}
