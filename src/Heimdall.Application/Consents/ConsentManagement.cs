using Heimdall.Application.Audit;
using Heimdall.Application.Clients;
using Heimdall.Application.Common;
using Heimdall.Application.Sessions;
using Heimdall.Domain.Audit;

namespace Heimdall.Application.Consents;

/// <summary>One app that a user allowed, for the page /account/apps (D74).</summary>
public sealed record AllowedApp(string ClientId, string ClientName, IReadOnlyList<string> Scopes, DateTimeOffset GrantedAt);

/// <summary>The apps of one signed-in account of the browser.</summary>
public sealed record AccountApps(string Sid, string Email, IReadOnlyList<AllowedApp> Apps);

/// <summary>A user lists and removes the access of apps (D71, D73, D74, D75).</summary>
public sealed class ConsentManagement
{
    private readonly IConsentStore _consents;
    private readonly IClientStore _clients;
    private readonly SessionService _sessions;
    private readonly IAuditLog _audit;
    private readonly TimeProvider _time;

    public ConsentManagement(IConsentStore consents, IClientStore clients, SessionService sessions, IAuditLog audit, TimeProvider time)
    {
        _consents = consents;
        _clients = clients;
        _sessions = sessions;
        _audit = audit;
        _time = time;
    }

    /// <summary>
    /// The apps of each signed-in account of this browser (D73). An ended account is not listed: a user who is signed out
    /// must sign in before the user changes anything. One query for the sessions and one for the consents.
    /// </summary>
    public async Task<IReadOnlyList<AccountApps>> ListAsync(RequestContext context, string? cookie, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var live = (await _sessions.ListAsync(context, cookie, cancellationToken).ConfigureAwait(false)).Where(l => l.Live).ToList();
        if (live.Count == 0)
        {
            return [];
        }

        var consents = await _consents.ListActiveAsync(context.Tenant.Id, [.. live.Select(l => l.User.Id)], cancellationToken).ConfigureAwait(false);
        var accounts = new List<AccountApps>(live.Count);
        foreach (var listed in live)
        {
            var apps = new List<AllowedApp>();
            foreach (var consent in consents.Where(c => c.UserId == listed.User.Id))
            {
                // The client cache answers. A client that no longer exists has no name to show, so it is left out.
                if (await _clients.FindByPkAsync(context.Tenant.Id, consent.ClientPk, cancellationToken).ConfigureAwait(false) is { } client)
                {
                    apps.Add(new AllowedApp(client.ClientId, client.Name, [.. consent.Scopes.Order(StringComparer.Ordinal)], consent.GrantedAt));
                }
            }

            accounts.Add(new AccountApps(listed.Session.Sid, listed.User.Email, apps));
        }

        return accounts;
    }

    /// <summary>
    /// Removes the access of a client for one live account of this browser (D73). The user is the user of the session
    /// with this <c>sid</c>, never a value from the request. Returns false when the browser has no live session with
    /// this <c>sid</c> or the tenant has no such client. A client with no active consent returns true and changes nothing.
    /// </summary>
    public async Task<bool> RevokeAsync(
        RequestContext context,
        string? cookie,
        string? sid,
        string? clientId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var listed = (await _sessions.ListAsync(context, cookie, cancellationToken).ConfigureAwait(false))
            .FirstOrDefault(l => l.Live && string.Equals(l.Session.Sid, sid, StringComparison.Ordinal));
        if (listed is null || string.IsNullOrEmpty(clientId))
        {
            return false;
        }

        if (await _clients.FindAsync(context.Tenant.Id, clientId, cancellationToken).ConfigureAwait(false) is not { } client)
        {
            return false;
        }

        await RevokeForUserAsync(context, listed.User.Id, client.Id, client.ClientId, cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// Revokes the consent, the families, and the unredeemed codes in one transaction. Returns false when no consent was
    /// active, and then nothing changes and nothing goes to the audit log.
    /// </summary>
    public async Task<bool> RevokeForUserAsync(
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
