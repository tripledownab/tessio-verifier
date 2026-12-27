using System.Text.RegularExpressions;
using Tessio.Verifier.Core;

namespace Tessio.Verifier.Core.Tests;

public class StatusRefusalGuardTests
{
    /// <summary>
    /// Every status_invalid and status_unresolvable failure carries a reason only if each is built through
    /// StatusRefusal. This reads the source rather than a running path, because a new failure path that built one
    /// itself would carry no reason without any test of that path noticing.
    /// </summary>
    [Fact]
    public void NoLibrarySource_NamesAStatusCode_OutsideStatusRefusal()
    {
        var src = Path.Combine(RepositoryPaths.Root(), "src");
        // By path, not file name, so a new file that happens to share a name is not exempt.
        string[] allowed =
        [
            Path.Combine("Tessio.Verifier.Core", "ErrorCodes.cs"),
            Path.Combine("Tessio.Verifier.Core", "StatusRefusal.cs"),
        ];
        // Documentation may name the codes. A refusal whose code the trust seam chooses is built through
        // StatusRefusal.Of, which takes the status code as the seam's default, so that one form is removed first.
        var documentation = new Regex(@"///[^\n]*");
        var throughStatusRefusal = new Regex(
            @"StatusRefusal\.Of\(\s*TrustSeam\.RefusalCode\(\s*\w+\s*,\s*ErrorCodes\.Status(Invalid|Unresolvable)\s*\)");
        // By the constant's own name wherever it appears (ErrorCodes., a using static, an alias) and by its value,
        // so neither a literal nor an import slips past.
        var statusCode = new Regex(@"\bStatus(Invalid|Unresolvable)\b|""status_(invalid|unresolvable)""");

        var offenders = Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories)
            .Where(f => !allowed.Contains(Path.GetRelativePath(src, f)))
            .SelectMany(f =>
            {
                var text = throughStatusRefusal.Replace(documentation.Replace(File.ReadAllText(f), ""), "");
                return statusCode.Matches(text).Select(m => $"{Path.GetRelativePath(src, f)}:{text[..m.Index].Count(c => c == '\n') + 1}");
            })
            .ToList();

        Assert.True(offenders.Count == 0,
            "These name a status code outside StatusRefusal, so the failure they build may carry no reason. "
            + "Use StatusRefusal.Invalid, StatusRefusal.Unresolvable or StatusRefusal.Of instead: " + string.Join(", ", offenders));
    }

    [Fact]
    public void A_status_refusal_carries_its_code_reason_and_message()
    {
        var invalid = StatusRefusal.Invalid(ErrorReasons.ListClaimMissing, "m1");
        var unresolvable = StatusRefusal.Unresolvable(ErrorReasons.ListExpired, "m2");

        Assert.Equal(new VerificationError { Code = ErrorCodes.StatusInvalid, Message = "m1", Reason = ErrorReasons.ListClaimMissing }, invalid);
        Assert.Equal(new VerificationError { Code = ErrorCodes.StatusUnresolvable, Message = "m2", Reason = ErrorReasons.ListExpired }, unresolvable);
    }
}

public class ErrorReasonsTests
{
    [Fact]
    public void Every_reason_constant_is_published_and_nothing_else_is()
    {
        var constants = typeof(ErrorReasons).GetFields()
            .Where(f => f.IsLiteral)
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToList();

        Assert.NotEmpty(constants);
        Assert.All(constants, c => Assert.True(ErrorReasons.IsPublished(c), c));
        Assert.False(ErrorReasons.IsPublished(null));
        Assert.False(ErrorReasons.IsPublished("subject CN=Erika Mustermann"));
        Assert.False(ErrorReasons.IsPublished(ErrorReasons.ListExpired.ToUpperInvariant()));
    }
}
