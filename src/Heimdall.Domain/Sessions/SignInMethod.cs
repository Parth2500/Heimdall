namespace Heimdall.Domain.Sessions;

/// <summary>How the user proved who they are (D89). The ID token reports it as <c>amr</c>.</summary>
public enum SignInMethod
{
    Password,
    Passkey,
}
