using Heimdall.Application.Email;
using Heimdall.Infrastructure.Email;
using Heimdall.Infrastructure.Persistence;
using Heimdall.Infrastructure.Telemetry;
using Heimdall.IntegrationTests.Api;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Heimdall.IntegrationTests;

/// <summary>The outbox and its delivery job (D60): rows are encrypted, sent once, and retried with a limit.</summary>
[Collection(PostgresGroup.Name)]
public sealed class EmailDeliveryTests
{
    private readonly PostgresFixture _postgres;

    public EmailDeliveryTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    private sealed class RecordingSender : IEmailSender
    {
        public List<EmailMessage> Sent { get; } = [];

        public int Failures { get; set; }

        public Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
        {
            if (Failures > 0)
            {
                Failures--;
                throw new InvalidOperationException("The mail server is down for " + message.To);
            }

            Sent.Add(message);
            return Task.CompletedTask;
        }
    }

    private static EmailDelivery Delivery(HeimdallApiFactory api, RecordingSender sender, EmailOptions? options = null) => new(
        api.Services.GetRequiredService<PlatformDbContextFactory>(),
        sender,
        api.Services.GetRequiredService<IEmailProtector>(),
        api.Services.GetRequiredService<HeimdallMetrics>(),
        Options.Create(options ?? new EmailOptions()),
        api.Time,
        NullLogger<EmailDelivery>.Instance);

    private static async Task EnqueueAsync(HeimdallApiFactory api, TestTenant tenant, string to, EmailTemplate template, EmailValues values)
    {
        // A pass covers every tenant. The tests of this collection run one at a time, so rows that other tests left are
        // removed here, and each pass sees only this test's rows.
        await using (var db = api.Services.GetRequiredService<PlatformDbContextFactory>().Create())
        {
            await db.Database.ExecuteSqlAsync($"DELETE FROM email_outbox WHERE tenant_id <> {tenant.Tenant.Id}");
        }

        await using var scope = api.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenant.Tenant.Id);
        scope.ServiceProvider.GetRequiredService<IEmailOutbox>().Enqueue(tenant.Tenant.Id, to, template, values);
        await scope.ServiceProvider.GetRequiredService<HeimdallDbContext>().SaveChangesAsync();
    }

    private static async Task<List<EmailOutboxRecord>> RowsAsync(HeimdallApiFactory api, TestTenant tenant)
    {
        await using var db = api.Services.GetRequiredService<PlatformDbContextFactory>().Create();
        return await db.EmailOutbox.IgnoreQueryFilters().AsNoTracking().Where(r => r.TenantId == tenant.Tenant.Id).ToListAsync();
    }

    [DockerFact]
    public async Task A_queued_email_is_encrypted_at_rest_then_sent_once_and_deleted()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await EnqueueAsync(api, tenant, "alice@example.com", EmailTemplate.SignUpCode, new EmailValues("Acme", "482913"));

        var queued = Assert.Single(await RowsAsync(api, tenant));
        Assert.DoesNotContain("482913", queued.ProtectedValues, StringComparison.Ordinal);
        Assert.Equal((int)EmailTemplate.SignUpCode, queued.Template);

        var sender = new RecordingSender();
        var first = await Delivery(api, sender).RunOnceAsync(CancellationToken.None);
        var second = await Delivery(api, sender).RunOnceAsync(CancellationToken.None);

        Assert.Equal(new EmailPassResult(1, 0, 0), first);
        Assert.Equal(new EmailPassResult(0, 0, 0), second);
        var message = Assert.Single(sender.Sent);
        Assert.Equal("alice@example.com", message.To);
        Assert.Contains("482913", message.Body, StringComparison.Ordinal);
        Assert.Empty(await RowsAsync(api, tenant));
    }

    [DockerFact]
    public async Task A_failed_send_waits_and_comes_back_and_the_last_failure_drops_the_row()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await EnqueueAsync(api, tenant, "alice@example.com", EmailTemplate.PasswordChanged, new EmailValues("Acme"));
        var options = new EmailOptions { MaxRetries = 1, FirstRetryDelay = TimeSpan.FromMinutes(1) };
        var sender = new RecordingSender { Failures = 2 };

        var failed = await Delivery(api, sender, options).RunOnceAsync(CancellationToken.None);
        var tooEarly = await Delivery(api, sender, options).RunOnceAsync(CancellationToken.None);
        api.Time.Advance(TimeSpan.FromMinutes(1));
        var dropped = await Delivery(api, sender, options).RunOnceAsync(CancellationToken.None);

        Assert.Equal(new EmailPassResult(0, 1, 0), failed);
        Assert.Equal(new EmailPassResult(0, 0, 0), tooEarly);
        Assert.Equal(new EmailPassResult(0, 0, 1), dropped);
        Assert.Empty(sender.Sent);
        Assert.Empty(await RowsAsync(api, tenant));
    }

    [DockerFact]
    public async Task A_row_that_does_not_open_is_dropped_at_once()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await EnqueueAsync(api, tenant, "alice@example.com", EmailTemplate.ResetCode, new EmailValues("Acme", "111111"));
        await using (var db = api.Services.GetRequiredService<PlatformDbContextFactory>().Create())
        {
            // A value from another key ring (#68).
            await db.Database.ExecuteSqlAsync($"UPDATE email_outbox SET protected_values = 'not-a-protected-value' WHERE tenant_id = {tenant.Tenant.Id}");
        }

        var sender = new RecordingSender();
        var result = await Delivery(api, sender).RunOnceAsync(CancellationToken.None);

        Assert.Equal(new EmailPassResult(0, 0, 1), result);
        Assert.Empty(sender.Sent);
        Assert.Empty(await RowsAsync(api, tenant));
    }

    [DockerFact]
    public async Task A_tenant_sees_only_its_own_outbox_rows()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var first = await api.AddTenantAsync();
        var second = await api.AddTenantAsync();
        await EnqueueAsync(api, first, "alice@example.com", EmailTemplate.SignUpCode, new EmailValues("Acme", "222222"));

        await using var scope = api.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(second.Tenant.Id);
        var visible = await scope.ServiceProvider.GetRequiredService<HeimdallDbContext>().EmailOutbox.CountAsync();

        Assert.Equal(0, visible);
    }
}
