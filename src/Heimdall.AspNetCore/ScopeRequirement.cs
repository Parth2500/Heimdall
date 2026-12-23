using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

namespace Heimdall.AspNetCore;

/// <summary>The token has every one of these scopes. A refusal answers <c>insufficient_scope</c> (RFC 6750, section 3).</summary>
public sealed class ScopeRequirement : AuthorizationHandler<ScopeRequirement>, IAuthorizationRequirement
{
    public ScopeRequirement(params string[] scopes)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        if (scopes.Length == 0 || scopes.Any(string.IsNullOrWhiteSpace))
        {
            // An empty list would let every token pass.
            throw new ArgumentException("Name at least one scope.", nameof(scopes));
        }

        Scopes = [.. scopes];
    }

    public IReadOnlyList<string> Scopes { get; }

    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, ScopeRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(requirement);
        var granted = context.User.FindFirst("scope")?.Value.Split(' ') ?? [];
        if (requirement.Scopes.All(scope => granted.Contains(scope, StringComparer.Ordinal)))
        {
            context.Succeed(requirement);
        }
        else if (context.Resource is HttpContext http)
        {
            http.Response.OnStarting(() =>
            {
                if (http.Response.StatusCode == StatusCodes.Status403Forbidden)
                {
                    var scheme = http.Request.Headers.Authorization.ToString().StartsWith(DpopCheck.Scheme, StringComparison.OrdinalIgnoreCase) ? "DPoP" : "Bearer";
                    http.Response.Headers.WWWAuthenticate = scheme + " error=\"insufficient_scope\"";
                }

                return Task.CompletedTask;
            });
        }

        return Task.CompletedTask;
    }
}

public static class ScopePolicyExtensions
{
    /// <summary>An authenticated request whose token has every one of these scopes.</summary>
    public static AuthorizationPolicyBuilder RequireScope(this AuthorizationPolicyBuilder policy, params string[] scopes)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.RequireAuthenticatedUser().AddRequirements(new ScopeRequirement(scopes));
    }
}
