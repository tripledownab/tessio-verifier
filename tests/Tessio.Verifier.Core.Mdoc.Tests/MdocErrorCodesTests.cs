using Tessio.Verifier.Core;
using Tessio.Verifier.Core.Mdoc;

namespace Tessio.Verifier.Core.Mdoc.Tests;

public class MdocErrorCodesTests
{
    [Fact]
    public void Every_mdoc_code_constant_is_published_and_arbitrary_text_is_not()
    {
        var constants = typeof(MdocErrorCodes).GetFields()
            .Where(f => f.IsLiteral)
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToList();

        Assert.NotEmpty(constants);
        Assert.All(constants, c => Assert.True(MdocErrorCodes.IsPublished(c), c));
        Assert.True(MdocErrorCodes.IsPublished(ErrorCodes.StructureInvalid)); // a shared code it repeats
        // Shared codes the mdoc verifier emits without repeating them: a caller checking mdoc results here alone keeps them.
        Assert.True(MdocErrorCodes.IsPublished(ErrorCodes.CredentialRevoked));
        Assert.True(MdocErrorCodes.IsPublished(ErrorCodes.StatusInvalid));
        Assert.True(MdocErrorCodes.IsPublished(ErrorCodes.StatusUnresolvable));
        Assert.False(MdocErrorCodes.IsPublished(MdocErrorCodes.ZkProofInvalid + " "));
        Assert.False(MdocErrorCodes.IsPublished(null));
    }
}
