namespace Heimdall.Infrastructure.Persistence;

/// <summary>
/// A row in <c>email_outbox</c>: one email that waits for delivery (D60). The request that needs the email inserts it.
/// The delivery job deletes it after a success, or after the last retry.
/// </summary>
public sealed class EmailOutboxRecord
{
    public Guid Id { get; set; }

    public Guid TenantId { get; set; }

    public string Recipient { get; set; } = string.Empty;

    /// <summary>The <see cref="Heimdall.Application.Email.EmailTemplate"/> value.</summary>
    public int Template { get; set; }

    /// <summary>The values as JSON, encrypted with <see cref="Heimdall.Application.Email.IEmailProtector"/>. They can hold a code.</summary>
    public string ProtectedValues { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>The deliveries that a job started. A start counts before the send, so a crash during the send counts too.</summary>
    public int Attempts { get; set; }

    /// <summary>When the next delivery may start. A job that takes the row moves it forward, as a lease.</summary>
    public DateTimeOffset NextAttemptAt { get; set; }
}
