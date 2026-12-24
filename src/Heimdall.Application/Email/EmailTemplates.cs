namespace Heimdall.Application.Email;

/// <summary>The emails that Heimdall sends (registration design note, R3 and R10).</summary>
public enum EmailTemplate
{
    SignUpCode = 1,
    SignUpAccountExists = 2,
    ResetCode = 3,
    ResetNoAccount = 4,
    PasswordChanged = 5,
    PasskeyAdded = 6,
    PasskeyRemoved = 7,
    PasswordChangedByUser = 8,
    EmailChangeCode = 9,
    EmailChangeAddressInUse = 10,
    EmailChanged = 11,
}

/// <summary>The values that fill a template. <see cref="Code"/> is set only for the code templates.</summary>
public sealed record EmailValues(string TenantName, string? Code = null);

/// <summary>One email, ready for a sender.</summary>
public sealed record EmailMessage(string To, string Subject, string Body);

/// <summary>
/// Plain-text emails. A code never goes into a subject, because a lock screen shows it. Only the code templates
/// have a code. The other templates give the reader no code to pass on (D59).
/// </summary>
public static class EmailTemplates
{
    public static EmailMessage Render(EmailTemplate template, string to, EmailValues values)
    {
        ArgumentNullException.ThrowIfNull(values);
        var tenant = values.TenantName;
        switch (template)
        {
            case EmailTemplate.SignUpCode:
                return new EmailMessage(to, "Your sign-up code", CodeBody($"Someone asked to create an account at {tenant}.", values));
            case EmailTemplate.ResetCode:
                return new EmailMessage(to, "Your password reset code", CodeBody($"Someone asked to reset the password of your account at {tenant}.", values));
            case EmailTemplate.SignUpAccountExists:
                return new EmailMessage(
                    to,
                    "You already have an account",
                    $"Someone asked to create an account at {tenant} with this address.\nThis address already has an account, so Heimdall made no new one.\nTo sign in, use your password. If you forgot it, use \"Forgot password\" on the sign-in page.\nIf this was not you, you can ignore this email.");
            case EmailTemplate.ResetNoAccount:
                return new EmailMessage(
                    to,
                    "No account to reset",
                    $"Someone asked to reset a password at {tenant} with this address.\nNo account at {tenant} uses this address, so Heimdall changed nothing.\nIf this was you, check that you used the right address, or create an account.\nIf this was not you, you can ignore this email.");
            case EmailTemplate.PasswordChanged:
                return new EmailMessage(
                    to,
                    "Your password was changed",
                    $"The password of your account at {tenant} changed.\nHeimdall ended every session of the account and removed every passkey.\nIf this was not you, reset your password now. Someone else may control your email.");
            case EmailTemplate.PasskeyAdded:
                return new EmailMessage(
                    to,
                    "A passkey was added to your account",
                    $"Someone added a passkey to your account at {tenant}. A passkey signs in without your password.\nIf this was not you, reset your password now. The reset removes every passkey.");
            case EmailTemplate.PasskeyRemoved:
                return new EmailMessage(
                    to,
                    "A passkey was removed from your account",
                    $"Someone removed a passkey from your account at {tenant}.\nIf this was not you, reset your password now.");
            case EmailTemplate.PasswordChangedByUser:
                return new EmailMessage(
                    to,
                    "Your password was changed",
                    $"Someone who knew the password of your account at {tenant} changed it.\nHeimdall ended every other session of the account. The passkeys of the account still work.\nIf this was not you, reset your password now. The reset also removes every passkey.");
            case EmailTemplate.EmailChangeCode:
                return new EmailMessage(to, "Your code to confirm this address", CodeBody($"Someone asked to use this address for an account at {tenant}.", values));
            case EmailTemplate.EmailChangeAddressInUse:
                return new EmailMessage(
                    to,
                    "This address already has an account",
                    $"Someone asked to use this address for another account at {tenant}.\nThis address already has an account, so Heimdall changed nothing.\nIf this was you, sign in with this address, or use a different one.\nIf this was not you, you can ignore this email.");
            case EmailTemplate.EmailChanged:
                return new EmailMessage(
                    to,
                    "Your account has a new email address",
                    $"Someone who knew the password of your account at {tenant} changed its email address.\nThis address can no longer sign in to the account or reset its password.\nIf this was not you, contact the people who run {tenant} now.");
            default:
                throw new ArgumentOutOfRangeException(nameof(template), template, "Unknown email template.");
        }
    }

    private static string CodeBody(string reason, EmailValues values)
    {
        if (string.IsNullOrEmpty(values.Code))
        {
            throw new ArgumentException("A code template needs a code.", nameof(values));
        }

        return $"{reason}\nYour code is {values.Code}.\nThe code works once, for 10 minutes.\nHeimdall never asks you for this code. Do not give it to anyone.\nIf this was not you, ignore this email.";
    }
}
