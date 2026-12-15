using Heimdall.Infrastructure.Email;
using Microsoft.Extensions.Options;

namespace Heimdall.Api.Jobs;

/// <summary>
/// Runs <see cref="EmailDelivery"/> on each <see cref="EmailOptions.Interval"/> (D60). Every server runs it.
/// <c>SKIP LOCKED</c> gives each row to one server, and a request never waits for a mail server.
/// </summary>
internal sealed partial class EmailJob : BackgroundService
{
    private readonly EmailDelivery _delivery;
    private readonly EmailOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<EmailJob> _logger;
    private readonly bool _loopEnabled;

    public EmailJob(
        EmailDelivery delivery,
        IOptions<EmailOptions> options,
        TimeProvider time,
        ILogger<EmailJob> logger,
        IOptions<BackgroundJobOptions> jobs)
    {
        _loopEnabled = jobs.Value.Enabled;
        _delivery = delivery;
        _options = options.Value;
        _time = time;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_loopEnabled)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_options.Interval, _time, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            try
            {
                var result = await _delivery.RunOnceAsync(stoppingToken).ConfigureAwait(false);
                if (result.Sent + result.Failed + result.Dropped > 0)
                {
                    LogPass(_logger, result.Sent, result.Failed, result.Dropped);
                }
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                // A failed pass must not stop the job. The leases bring the rows back for the next pass.
                LogFailed(_logger, exception);
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Email pass: {Sent} sent, {Failed} failed, {Dropped} dropped.")]
    private static partial void LogPass(ILogger logger, int sent, int failed, int dropped);

    [LoggerMessage(Level = LogLevel.Error, Message = "The email pass failed.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
