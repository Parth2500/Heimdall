using System.Text.Json;
using Heimdall.Application.Email;
using Heimdall.Infrastructure.Persistence;

namespace Heimdall.Infrastructure.Email;

/// <summary>
/// Adds an outbox row to the request's database context (D60). The caller saves it with its own change, in one
/// transaction. The values are encrypted, because they can hold a code (D58).
/// </summary>
public sealed class EfEmailOutbox : IEmailOutbox
{
    private readonly HeimdallDbContext _db;
    private readonly IEmailProtector _protector;
    private readonly TimeProvider _time;

    public EfEmailOutbox(HeimdallDbContext db, IEmailProtector protector, TimeProvider time)
    {
        _db = db;
        _protector = protector;
        _time = time;
    }

    public void Enqueue(Guid tenantId, string recipient, EmailTemplate kind, EmailValues values)
    {
        var now = _time.GetUtcNow();
        _db.EmailOutbox.Add(new EmailOutboxRecord
        {
            Id = Guid.CreateVersion7(),
            TenantId = tenantId,
            Recipient = recipient,
            Template = (int)kind,
            ProtectedValues = _protector.Protect(JsonSerializer.Serialize(values)),
            CreatedAt = now,
            Attempts = 0,
            NextAttemptAt = now,
        });
    }
}
