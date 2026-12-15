using System.Text.Json;
using Heimdall.Application.Email;
using Heimdall.Infrastructure.Persistence;
using Heimdall.Infrastructure.Telemetry;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Heimdall.Infrastructure.Email;

/// <summary>The sends of one pass, by outcome.</summary>
public sealed record EmailPassResult(int Sent, int Failed, int Dropped);

/// <summary>
/// Sends the queued emails (D60). It is a platform operation across all tenants, so it uses SQL statements and the
/// platform role, as <c>BackchannelLogoutDelivery</c> does.
/// </summary>
/// <remarks>
/// A pass takes the due rows with one statement: it counts the attempt and moves <c>next_attempt_at</c> by the lease.
/// <c>SKIP LOCKED</c> lets every server run the job: each row goes to one server. A server that stops during a send
/// leaves the row, and the lease brings it back, so a person can get one email twice. The log and the metrics name no
/// recipient and no code (D58).
/// </remarks>
public sealed partial class EmailDelivery
{
    private readonly PlatformDbContextFactory _platform;
    private readonly IEmailSender _sender;
    private readonly IEmailProtector _protector;
    private readonly HeimdallMetrics _metrics;
    private readonly EmailOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<EmailDelivery> _logger;

    public EmailDelivery(
        PlatformDbContextFactory platform,
        IEmailSender sender,
        IEmailProtector protector,
        HeimdallMetrics metrics,
        IOptions<EmailOptions> options,
        TimeProvider time,
        ILogger<EmailDelivery> logger)
    {
        _platform = platform;
        _sender = sender;
        _protector = protector;
        _metrics = metrics;
        _options = options.Value;
        _time = time;
        _logger = logger;
    }

    public async Task<EmailPassResult> RunOnceAsync(CancellationToken cancellationToken)
    {
        var db = _platform.Create();
        await using var dispose = db.ConfigureAwait(false);
        var now = _time.GetUtcNow();
        var leaseUntil = now + _options.Lease;
        var batch = _options.BatchSize;

        // The attempt counts before the send, so a server that stops during the send still uses up an attempt, and a row
        // cannot come back forever.
        var rows = await db.EmailOutbox
            .FromSql($"""
                UPDATE email_outbox
                SET    attempts = attempts + 1, next_attempt_at = {leaseUntil}
                WHERE  id IN (
                    SELECT id FROM email_outbox
                    WHERE  next_attempt_at <= {now}
                    ORDER  BY next_attempt_at
                    LIMIT  {batch}
                    FOR UPDATE SKIP LOCKED)
                RETURNING *
                """)
            .IgnoreQueryFilters() // A platform pass has no tenant. The statement names no tenant on purpose.
            .AsNoTracking()
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        int sent = 0, failed = 0, dropped = 0;
        foreach (var row in rows)
        {
            var outcome = await DeliverAsync(row, cancellationToken).ConfigureAwait(false);
            if (outcome == Outcome.Sent)
            {
                await DeleteAsync(db, row, cancellationToken).ConfigureAwait(false);
                _metrics.EmailDelivery("sent");
                sent++;
            }
            else if (outcome == Outcome.Unreadable || row.Attempts > _options.MaxRetries)
            {
                // An unreadable row cannot work on any later try, so it goes at once.
                await DeleteAsync(db, row, cancellationToken).ConfigureAwait(false);
                LogDropped(_logger, row.Id, row.Template, row.Attempts);
                _metrics.EmailDelivery("dropped");
                dropped++;
            }
            else
            {
                // The waits double: 30 s, 1 min, 2 min, 4 min, 8 min with the default settings.
                var retryAt = now + (_options.FirstRetryDelay * Math.Pow(2, row.Attempts - 1));
                await db.Database.ExecuteSqlAsync(
                    $"UPDATE email_outbox SET next_attempt_at = {retryAt} WHERE id = {row.Id}",
                    cancellationToken).ConfigureAwait(false);
                _metrics.EmailDelivery("failed");
                failed++;
            }
        }

        return new EmailPassResult(sent, failed, dropped);
    }

    private async Task<Outcome> DeliverAsync(EmailOutboxRecord row, CancellationToken cancellationToken)
    {
        EmailMessage message;
        try
        {
            var json = _protector.Unprotect(row.ProtectedValues);
            var values = json is null ? null : JsonSerializer.Deserialize<EmailValues>(json);
            if (values is null)
            {
                LogUnreadable(_logger, row.Id);
                return Outcome.Unreadable;
            }

            message = EmailTemplates.Render((EmailTemplate)row.Template, row.Recipient, values);
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException)
        {
            LogUnreadable(_logger, row.Id);
            return Outcome.Unreadable;
        }

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_options.Timeout);
            await _sender.SendAsync(message, timeout.Token).ConfigureAwait(false);
            return Outcome.Sent;
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // The exception type only: a server message can hold the recipient.
            LogFailed(_logger, row.Id, row.Template, row.Attempts, exception.GetType().Name);
            return Outcome.Failed;
        }
    }

    private static Task<int> DeleteAsync(HeimdallDbContext db, EmailOutboxRecord row, CancellationToken cancellationToken) =>
        db.Database.ExecuteSqlAsync($"DELETE FROM email_outbox WHERE id = {row.Id}", cancellationToken);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Email {RowId} (template {Template}) failed on attempt {Attempt}: {Reason}.")]
    private static partial void LogFailed(ILogger logger, Guid rowId, int template, int attempt, string reason);

    [LoggerMessage(Level = LogLevel.Error, Message = "Email {RowId} (template {Template}) dropped after {Attempts} attempts.")]
    private static partial void LogDropped(ILogger logger, Guid rowId, int template, int attempts);

    [LoggerMessage(Level = LogLevel.Error, Message = "Email {RowId} dropped: its values do not open. Check that every server shares one Data Protection key ring (#68).")]
    private static partial void LogUnreadable(ILogger logger, Guid rowId);

    private enum Outcome
    {
        Sent,
        Failed,
        Unreadable,
    }
}
