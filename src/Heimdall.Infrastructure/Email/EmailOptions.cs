using MimeKit;

namespace Heimdall.Infrastructure.Email;

/// <summary>SMTP settings. The password comes from a secret store, never from a file in the repository.</summary>
public sealed class SmtpOptions
{
    /// <summary>Empty means no SMTP server. In Development, the file sink takes over. Elsewhere, a send fails and logs it.</summary>
    public string Host { get; set; } = string.Empty;

    public int Port { get; set; } = 587;

    /// <summary>True: start TLS, port 587. False: implicit TLS, usually port 465. Heimdall never sends mail in plain text.</summary>
    public bool StartTls { get; set; } = true;

    public string Username { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;
}

/// <summary>Email delivery (D60). The values come from configuration.</summary>
public sealed class EmailOptions
{
    public const string SectionName = "Heimdall:Email";

    /// <summary>The address and display name of the sender.</summary>
    public string FromAddress { get; set; } = "no-reply@localhost";

    public string FromName { get; set; } = "Heimdall";

    public SmtpOptions Smtp { get; set; } = new();

    /// <summary>Development only: the directory where the sink writes one file for each email. It can hold codes.</summary>
    public string SinkDirectory { get; set; } = ".local/mail";

    /// <summary>How often the job looks for due rows.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>The time limit of one send.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>The retries after the first send. After the last one fails, the row is dropped.</summary>
    public int MaxRetries { get; set; } = 5;

    /// <summary>The wait before the first retry. Each later wait is twice the one before.</summary>
    public TimeSpan FirstRetryDelay { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>The most rows that one pass takes.</summary>
    public int BatchSize { get; set; } = 16;

    /// <summary>
    /// How long a taken row stays with its server. It is longer than one pass of a full batch, so no other server sends
    /// the row twice, and short, so the rows of a crashed server come back soon.
    /// </summary>
    public TimeSpan Lease => Timeout * (BatchSize + 1);

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (Interval <= TimeSpan.Zero)
        {
            errors.Add($"{nameof(Interval)}: the value must be greater than zero.");
        }

        if (Timeout < TimeSpan.FromSeconds(1) || Timeout > TimeSpan.FromMinutes(2))
        {
            errors.Add($"{nameof(Timeout)}: the value must be from 1 second to 2 minutes.");
        }

        if (MaxRetries is < 0 or > 20)
        {
            errors.Add($"{nameof(MaxRetries)}: the value must be from 0 to 20.");
        }

        if (FirstRetryDelay <= TimeSpan.Zero)
        {
            errors.Add($"{nameof(FirstRetryDelay)}: the value must be greater than zero.");
        }

        if (BatchSize is < 1 or > 100)
        {
            errors.Add($"{nameof(BatchSize)}: the value must be from 1 to 100.");
        }

        if (!MailboxAddress.TryParse(FromAddress, out _))
        {
            errors.Add($"{nameof(FromAddress)}: the value is not an email address.");
        }

        if (Smtp.Port is < 1 or > 65535)
        {
            errors.Add($"{nameof(Smtp)}.{nameof(SmtpOptions.Port)}: the value must be a port number.");
        }

        return errors;
    }
}
