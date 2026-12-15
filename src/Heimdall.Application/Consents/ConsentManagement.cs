using Heimdall.Application.Audit;
using Heimdall.Application.Common;
using Heimdall.Domain.Audit;

namespace Heimdall.Application.Consents;

/// <summary>A user removes the access of one client (D71, D75). The caller has already found the signed-in user.</summary>
public sealed class ConsentManagement
{
    private readonly IConsentStore _consents;
    private readonly IAuditLog _audit;
    private readonly TimeProvider _time;

    public ConsentManagement(IConsentStore consents, IAuditLog audit, TimeProvider time)
    {
        _consents = consents;
        _audit = audit;
        _time = time;
    }

    /// <summary>
    /// Revokes the consent, the families, and the unredeemed codes in one transaction. Returns false when no consent was
    /// active, and then nothing changes and nothing goes to the audit log.
    /// </summary>
    public async Task<bool> RevokeAsync(
        RequestContext context,
        Guid userId,
        Guid clientPk,
        string clientId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var now = _time.GetUtcNow();
        var result = await _consents.RevokeAsync(context.Tenant.Id, userId, clientPk, now, cancellationToken).ConfigureAwait(false);
        if (!result.Revoked)
        {
            return false;
        }

        // D75: the audit record names the client and the number of families, so the user can see what ended.
        await _audit.WriteAsync(
            AuditEvent.Record(
                Guid.CreateVersion7(),
                context.Tenant.Id,
                AuditEventTypes.ConsentRevoked,
                context.CorrelationId,
                now,
                context.SourceIp,
                actorUserId: userId,
                subjectUserId: userId,
                clientPk: clientPk,
                data: new Dictionary<string, string>
                {
                    ["client_id"] = clientId,
                    ["families_revoked"] = result.Families.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["codes_deleted"] = result.Codes.ToString(System.Globalization.CultureInfo.InvariantCulture),
                }),
            cancellationToken).ConfigureAwait(false);
        return true;
    }
}
