using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.AspNetCore;

/// <summary>
/// Refuses a cookie whose Heimdall session ended. It wraps the app's own events, so the app cannot drop the check by
/// accident: <c>EventsType</c>, a subclass, and a delegate all stay in use behind it.
/// </summary>
internal sealed class EndedSessionCookieEvents(EndedSessions ended, CookieAuthenticationEvents? events, Type? eventsType) : CookieAuthenticationEvents
{
    private readonly CookieAuthenticationEvents _events = events ?? new CookieAuthenticationEvents();

    public override async Task ValidatePrincipal(CookieValidatePrincipalContext context)
    {
        // First, on the ticket as it came. The app's event can replace the principal.
        if (await IsOverAsync(context).ConfigureAwait(false))
        {
            context.RejectPrincipal();
            if (!context.Response.HasStarted)
            {
                await context.HttpContext.SignOutAsync(context.Scheme.Name).ConfigureAwait(false);
            }

            return;
        }

        await App(context.HttpContext).ValidatePrincipal(context).ConfigureAwait(false);
    }

    private async Task<bool> IsOverAsync(CookieValidatePrincipalContext context)
    {
        // A cookie with no sid is not from Heimdall. An app can have other ways to sign in.
        var sids = context.Principal?.FindAll("sid").Select(claim => claim.Value).ToArray() ?? [];
        if (sids.Length == 0)
        {
            return false;
        }

        // The cache keeps a sign-out for one cookie lifetime. A sign-in can set a later ExpiresUtc, and that cookie would
        // work again when the cache forgets.
        var now = (context.Options.TimeProvider ?? TimeProvider.System).GetUtcNow();
        if (context.Properties.IssuedUtc is not { } issued || issued + context.Options.ExpireTimeSpan < now)
        {
            return true;
        }

        foreach (var sid in sids)
        {
            if (await ended.HasEndedAsync(sid, context.HttpContext.RequestAborted).ConfigureAwait(false))
            {
                return true;
            }
        }

        return false;
    }

    private CookieAuthenticationEvents App(HttpContext http) =>
        eventsType is null ? _events : (CookieAuthenticationEvents)http.RequestServices.GetRequiredService(eventsType);

    public override Task CheckSlidingExpiration(CookieSlidingExpirationContext context) => App(context.HttpContext).CheckSlidingExpiration(context);

    public override Task SigningIn(CookieSigningInContext context) => App(context.HttpContext).SigningIn(context);

    public override Task SignedIn(CookieSignedInContext context) => App(context.HttpContext).SignedIn(context);

    public override Task SigningOut(CookieSigningOutContext context) => App(context.HttpContext).SigningOut(context);

    public override Task RedirectToLogin(RedirectContext<CookieAuthenticationOptions> context) => App(context.HttpContext).RedirectToLogin(context);

    public override Task RedirectToLogout(RedirectContext<CookieAuthenticationOptions> context) => App(context.HttpContext).RedirectToLogout(context);

    public override Task RedirectToAccessDenied(RedirectContext<CookieAuthenticationOptions> context) => App(context.HttpContext).RedirectToAccessDenied(context);

    public override Task RedirectToReturnUrl(RedirectContext<CookieAuthenticationOptions> context) => App(context.HttpContext).RedirectToReturnUrl(context);
}
