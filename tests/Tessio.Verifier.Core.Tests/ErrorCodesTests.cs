using System.Text.RegularExpressions;
using Tessio.Verifier.Core;

namespace Tessio.Verifier.Core.Tests;

public class ErrorCodesTests
{
    [Fact]
    public void Every_code_constant_is_published_and_arbitrary_text_is_not()
    {
        var constants = typeof(ErrorCodes).GetFields()
            .Where(f => f.IsLiteral)
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToList();

        Assert.NotEmpty(constants);
        Assert.All(constants, c => Assert.True(ErrorCodes.IsPublished(c), c));
        Assert.False(ErrorCodes.IsPublished(null));
        Assert.False(ErrorCodes.IsPublished(""));
        Assert.False(ErrorCodes.IsPublished("subject CN=Erika Mustermann"));
        Assert.False(ErrorCodes.IsPublished("Issuer_Untrusted"));
    }

    [Fact]
    public void The_wallet_response_codes_keep_the_values_they_were_emitted_with()
    {
        // Emitted as bare strings before they were constants. A caller that stored or branched on them must not see
        // them change.
        Assert.Equal("response_invalid", ErrorCodes.ResponseInvalid);
        Assert.Equal("no_credentials", ErrorCodes.NoCredentials);
    }

    /// <summary>
    /// A code is published only if it is a constant of a codes class, so no library source may set one from a string
    /// literal. This reads the source, because a literal on a path no test drives would publish nothing and be caught
    /// by nothing else. It catches a literal anywhere in a <c>Code =</c> assignment and as the code argument of every
    /// helper here that takes one. It cannot see a literal first stored in a variable or a constant of another class.
    /// </summary>
    [Fact]
    public void NoLibrarySource_SetsACode_FromAStringLiteral()
    {
        var src = Path.Combine(RepositoryPaths.Root(), "src");
        var documentation = new Regex(@"///[^\n]*");
        // A literal anywhere in a Code assignment (plain, verbatim, interpolated or in a conditional), a literal code
        // argument to a helper that takes a code and a message, and a literal fallback to the trust seam.
        var literalCode = new Regex(
            @"\bCode\s*=[^;,}\n]*"""
            + @"|\b(Error|Failure|Invalid|Of|MdocProcessingException|SdJwtProcessingException)\s*\(\s*(code\s*:\s*)?[@$]*""[^""\n]*""\s*,"
            + @"|\bRefusalCode\s*\([^,]*,\s*[@$]*""");

        var offenders = Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories)
            .SelectMany(f =>
            {
                var text = documentation.Replace(File.ReadAllText(f), "");
                return literalCode.Matches(text).Select(m => $"{Path.GetRelativePath(src, f)}:{text[..m.Index].Count(c => c == '\n') + 1}");
            })
            .ToList();

        Assert.True(offenders.Count == 0,
            "These set a code from a string literal, so it is not published and a caller that keeps only published "
            + "codes drops it. Add a constant to ErrorCodes or MdocErrorCodes and use that: " + string.Join(", ", offenders));
    }
}
