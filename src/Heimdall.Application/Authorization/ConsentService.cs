using Heimdall.Application.Audit;
using Heimdall.Application.Clients;
using Heimdall.Application.Common;
using Heimdall.Application.Consents;
using Heimdall.Application.Sessions;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Clients;
using Heimdall.Domain.Consents;
using Heimdall.Domain.Tokens;

namespace Heimdall.Application.Authorization;

/// <summary>What the consent page shows. Every value comes from the stored request and the client registration.</summary>
/// <param name="Scopes">The scopes that the user decides on now.</param>
/// <param name="RedirectHost">The host of the registered redirect URI, so the user sees where the browser goes next.</param>
/// <param name="AlreadyAllowed">The requested scopes that an earlier approval covers (D69). Empty when nothing is covered.</param>
public sealed record ConsentPrompt(string ClientId, string ClientName, IReadOnlyList<string> Scopes, string RedirectHost, IReadOnlyList<string> AlreadyAllowed);

/// <summary>
/// The consent page API for a client that requires consent. The user decides for one stored request. The page sends the
/// request ID and the decision only, so the browser cannot change the client or the scope (threat model, consent page,
/// Tampering). After a decision, the page sends the browser to <c>/authorize/resume</c>, which issues the code or the
/// <c>access_denied</c> error.
/// </summary>
/// <remarks>An approval is stored for the user and the client (D68), so a later request that it covers shows no page (D69).</remarks>
public sealed class ConsentService
{
    /// <summary>The page has no usable session for the request. It sends the user to the login page.</summary>
    public const string LoginRequiredCode = "login_required";

    private readonly IClientStore _clients;
    private readonly IAuthorizationStore _store;
    private readonly IConsentStore _consents;
    private readonly SessionService _sessions;
    private readonly IAuditLog _audit;
    private readonly TimeProvider _time;

    public ConsentService(IClientStore clients, IAuthorizationStore store, IConsentStore consents, SessionService sessions, IAuditLog audit, TimeProvider time)
    {
        _clients = clients;
        _store = store;
        _consents = consents;
        _sessions = sessions;
        _audit = audit;
        _time = time;
    }

    public async Task<Result<ConsentPrompt>> GetPromptAsync(
        RequestContext context,
        string? requestId,
        string? sessionId,
        CancellationToken cancellationToken)
    {
        var loaded = await LoadAsync(context, requestId, sessionId, cancellationToken).ConfigureAwait(false);
        if (!loaded.IsSuccess)
        {
            return Result.Failure<ConsentPrompt>(loaded.Error);
        }

        var (request, client, userId) = loaded.Value;
        var requested = request.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);

        // D69: the page shows the new scopes, and lists what an active consent already has. prompt=consent asks again for
        // everything, so it shows all scopes as new.
        var allowed = request.ForceConsent
            ? null
            : await _consents.FindAsync(context.Tenant.Id, userId, client.Id, cancellationToken).ConfigureAwait(false);
        var already = allowed is { RevokedAt: null } ? requested.Where(s => allowed.Scopes.Contains(s, StringComparer.Ordinal)).ToList() : [];
        return Result.Success(new ConsentPrompt(
            client.ClientId,
            client.Name,
            [.. requested.Except(already, StringComparer.Ordinal)],
            new Uri(request.RedirectUri).Host,
            already));
    }

    /// <summary>Records the decision of the signed-in user. The page then sends the browser to the resume path.</summary>
    public async Task<Result<bool>> DecideAsync(
        RequestContext context,
        string? requestId,
        string? sessionId,
        bool approve,
        CancellationToken cancellationToken)
    {
        // D76: two approvals at the same time for one user and client end with one row. The loser reads the row that the
        // winner saved, adds its scopes, and saves again. A request that is really used fails the second load.
        for (var attempt = 0; attempt < 2; attempt++)
        {
            if (await TryDecideAsync(context, requestId, sessionId, approve, cancellationToken).ConfigureAwait(false) is { } result)
            {
                return result;
            }
        }

        return Result.Failure<bool>(OAuthError.InvalidRequest("request already used"));
    }

    /// <summary>Null when a save met a conflict. The caller tries again once.</summary>
    private async Task<Result<bool>?> TryDecideAsync(
        RequestContext context,
        string? requestId,
        string? sessionId,
        bool approve,
        CancellationToken cancellationToken)
    {
        var loaded = await LoadAsync(context, requestId, sessionId, cancellationToken).ConfigureAwait(false);
        if (!loaded.IsSuccess)
        {
            return Result.Failure<bool>(loaded.Error);
        }

        var (request, client, userId) = loaded.Value;
        request.DecideConsent(userId, approve);
        if (approve)
        {
            // D68: the approval and the decision save together.
            var now = _time.GetUtcNow();
            var scopes = request.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (await _consents.FindAsync(context.Tenant.Id, userId, client.Id, cancellationToken).ConfigureAwait(false) is { } existing)
            {
                existing.Approve(scopes, now);
            }
            else
            {
                _consents.Add(Consent.Grant(Guid.CreateVersion7(), context.Tenant.Id, userId, client.Id, scopes, now));
            }
        }

        try
        {
            await _store.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await _consents.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ConcurrentUpdateException)
        {
            return null;
        }

        // Threat model, consent page, Repudiation: each decision is audited, a denial too.
        await _audit.WriteAsync(
            AuditEvent.Record(
                Guid.CreateVersion7(),
                context.Tenant.Id,
                approve ? AuditEventTypes.ConsentGranted : AuditEventTypes.ConsentDenied,
                context.CorrelationId,
                _time.GetUtcNow(),
                context.SourceIp,
                actorUserId: userId,
                subjectUserId: userId,
                clientPk: client.Id,
                data: new Dictionary<string, string> { ["client_id"] = client.ClientId, ["scope"] = request.Scope }),
            cancellationToken).ConfigureAwait(false);

        return Result.Success(approve);
    }

    private async Task<Result<(AuthorizationRequest Request, Client Client, Guid UserId)>> LoadAsync(
        RequestContext context,
        string? requestId,
        string? sessionId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!Guid.TryParse(requestId, out var id))
        {
            return Fail(OAuthError.InvalidRequest("request_id malformed"));
        }

        var now = _time.GetUtcNow();
        var request = await _store.FindRequestAsync(context.Tenant.Id, id, cancellationToken).ConfigureAwait(false);
        // A pushed request that /authorize has not taken has no consent page yet (D42).
        if (request is null || request.RequestUriHash is not null || request.IsExpired(now))
        {
            return Fail(OAuthError.InvalidRequest(request is { RequestUriHash: null } ? "request expired" : "request unknown or used"));
        }

        // The same choice as the resume step (D51): the account of the request decides, and prompt=login and max_age
        // apply to the consent page too. So the consent is always the consent of the account that gets the code.
        var choice = await _sessions.ChooseAsync(context, request, sessionId, cancellationToken).ConfigureAwait(false);
        if (choice.Session is not { } session)
        {
            return Fail(new OAuthError(LoginRequiredCode, "no session that satisfies the request"));
        }

        var client = await _clients.FindByPkAsync(context.Tenant.Id, request.ClientPk, cancellationToken).ConfigureAwait(false);
        // prompt=consent asks for the page also when the client does not require it.
        if (client is not { Status: ClientStatus.Active } || !(client.RequireConsent || request.ForceConsent))
        {
            return Fail(OAuthError.InvalidRequest("client inactive or needs no consent"));
        }

        return Result.Success((request, client, session.User.Id));
    }

    private static Result<(AuthorizationRequest, Client, Guid)> Fail(OAuthError error) =>
        Result.Failure<(AuthorizationRequest, Client, Guid)>(error);
}
