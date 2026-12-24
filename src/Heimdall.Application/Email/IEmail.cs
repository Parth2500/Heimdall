namespace Heimdall.Application.Email;

/// <summary>
/// Puts an email into the outbox (D60). It adds a row to the caller's unit of work and sends nothing, so the row commits
/// or fails with the caller's own change, such as the challenge row. A background job sends it later.
/// </summary>
public interface IEmailOutbox
{
    void Enqueue(Guid tenantId, string recipient, EmailTemplate kind, EmailValues values);
}

/// <summary>
/// Whether this deployment can send email. False when the operator set no SMTP server. Then a flow that needs a code is
/// not available, and a security notice is not queued, because it could never arrive (D108).
/// </summary>
public sealed record EmailAvailability(bool CanSend);

/// <summary>Delivers one email. A failure throws. The delivery job retries.</summary>
public interface IEmailSender
{
    Task SendAsync(EmailMessage message, CancellationToken cancellationToken);
}

/// <summary>Encrypts the values of an outbox row, which can hold a code. The Api provides it with Data Protection.</summary>
public interface IEmailProtector
{
    string Protect(string plain);

    /// <summary>Returns null when the value does not open: a changed value, or a key ring from another server (#68).</summary>
    string? Unprotect(string protectedValue);
}
