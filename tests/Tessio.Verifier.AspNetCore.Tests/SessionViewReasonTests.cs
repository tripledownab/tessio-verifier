using Tessio.Verifier.AspNetCore;
using Tessio.Verifier.Core;
using Tessio.Verifier.OpenId4Vp;

namespace Tessio.Verifier.AspNetCore.Tests;

public class SessionViewReasonTests
{
    [Fact]
    public void The_session_view_replaces_a_failures_message_and_keeps_its_code_and_reason()
    {
        var now = DateTimeOffset.UtcNow;
        var failure = VerificationResult.Invalid(new VerificationError
        {
            Code = ErrorCodes.StatusInvalid,
            Message = "The MSO revocation list at 'https://lists.example/1' lacks the required exp claim.",
            Reason = ErrorReasons.ListClaimMissing,
        });
        var session = new VerificationSession
        {
            SessionId = "sess-1",
            Request = new PresentationRequest.ByValue
            {
                ClientId = "https://verifier.example",
                Nonce = "n-0S6_WzA2Mj",
                AuthorizationRequestUri = new Uri("openid4vp://?request=eyJ..."),
                SignedRequestObject = "eyJ.signed.req",
                ExpiresAt = now.AddMinutes(2),
            },
            Status = VerificationSessionStatus.Completed,
            CreatedAt = now,
            ExpiresAt = now.AddMinutes(2),
            Result = failure,
            LastFailure = failure,
        };

        var view = SessionView.From(session, new HashSet<string>());

        foreach (var shown in new[] { view.Result!, view.LastFailure! })
        {
            var error = Assert.Single(shown.Errors);
            Assert.Equal(ErrorCodes.StatusInvalid, error.Code);
            Assert.Equal(ErrorReasons.ListClaimMissing, error.Reason);
            Assert.Equal(VerifierOptions.UndisclosedErrorMessage, error.Message);
        }
    }

    [Fact]
    public void A_reason_the_library_does_not_publish_is_not_shown()
    {
        var now = DateTimeOffset.UtcNow;
        var session = new VerificationSession
        {
            SessionId = "sess-2",
            Request = new PresentationRequest.ByValue
            {
                ClientId = "https://verifier.example",
                Nonce = "n-0S6_WzA2Mj",
                AuthorizationRequestUri = new Uri("openid4vp://?request=eyJ..."),
                SignedRequestObject = "eyJ.signed.req",
                ExpiresAt = now.AddMinutes(2),
            },
            Status = VerificationSessionStatus.Completed,
            CreatedAt = now,
            ExpiresAt = now.AddMinutes(2),
            Result = VerificationResult.Invalid(new VerificationError
            {
                Code = ErrorCodes.StatusInvalid,
                Message = "m",
                Reason = "subject CN=Erika Mustermann",
            }),
        };

        var error = Assert.Single(SessionView.From(session, new HashSet<string>()).Result!.Errors);

        Assert.Equal(ErrorCodes.StatusInvalid, error.Code);
        Assert.Null(error.Reason);
    }
}
