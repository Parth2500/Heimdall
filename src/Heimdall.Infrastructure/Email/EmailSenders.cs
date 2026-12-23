using System.Globalization;
using Heimdall.Application.Email;
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Heimdall.Infrastructure.Email;

/// <summary>Sends through an SMTP server with MailKit. TLS is always on (<see cref="SmtpOptions.StartTls"/>).</summary>
public sealed class SmtpEmailSender : IEmailSender
{
    private readonly EmailOptions _options;

    public SmtpEmailSender(IOptions<EmailOptions> options)
    {
        _options = options.Value;
    }

    public async Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(message);
        var smtp = _options.Smtp;
        if (string.IsNullOrEmpty(smtp.Host))
        {
            throw new InvalidOperationException($"{EmailOptions.SectionName}:Smtp:Host is not set, so Heimdall cannot send email.");
        }

        using var mime = Build(_options, message);
        using var client = new SmtpClient { Timeout = (int)_options.Timeout.TotalMilliseconds };

        // No plain-text fallback: a downgrade would send a code in the clear.
        await client.ConnectAsync(smtp.Host, smtp.Port, smtp.StartTls ? SecureSocketOptions.StartTls : SecureSocketOptions.SslOnConnect, cancellationToken).ConfigureAwait(false);
        if (smtp.Username.Length > 0)
        {
            await client.AuthenticateAsync(smtp.Username, smtp.Password, cancellationToken).ConfigureAwait(false);
        }

        await client.SendAsync(new SendRequest(mime), cancellationToken).ConfigureAwait(false);
        await client.DisconnectAsync(true, cancellationToken).ConfigureAwait(false);
    }

    internal static MimeMessage Build(EmailOptions options, EmailMessage message)
    {
        var mime = new MimeMessage();
        mime.From.Add(new MailboxAddress(options.FromName, options.FromAddress));

        // The recipient must be exactly the stored address: no display name, no group, no second recipient (D57).
        var recipient = MailboxAddress.Parse(message.To);
        if (!string.Equals(recipient.Address, message.To, StringComparison.Ordinal) || !string.IsNullOrEmpty(recipient.Name))
        {
            throw new FormatException("The recipient is not a plain address.");
        }

        mime.To.Add(recipient);
        mime.Subject = message.Subject;
        mime.Body = new TextPart("plain") { Text = message.Body };
        return mime;
    }
}

/// <summary>
/// Development only: writes each email as a file in <see cref="EmailOptions.SinkDirectory"/>, so a developer reads the
/// code without a mail server. The file holds the code, so this sender never runs outside Development.
/// </summary>
public sealed class FileEmailSink : IEmailSender
{
    private readonly EmailOptions _options;
    private readonly TimeProvider _time;

    public FileEmailSink(IOptions<EmailOptions> options, TimeProvider time)
    {
        _options = options.Value;
        _time = time;
    }

    public async Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(message);
        Directory.CreateDirectory(_options.SinkDirectory);

        // A new GUID in the name: two emails in one millisecond must not overwrite each other, and a recipient never
        // goes into a file name.
        var name = $"{_time.GetUtcNow().ToString("yyyyMMddHHmmssfff", CultureInfo.InvariantCulture)}-{Guid.NewGuid():N}.eml";
        using var mime = SmtpEmailSender.Build(_options, message);
        await using var stream = File.Create(Path.Combine(_options.SinkDirectory, name));
        await mime.WriteToAsync(stream, cancellationToken).ConfigureAwait(false);
    }
}
