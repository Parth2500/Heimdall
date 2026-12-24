using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Heimdall.AspNetCore;

/// <summary>Ends the sessions of a web app when the user signs out of Heimdall (Back-Channel Logout 1.0).</summary>
public static class HeimdallBackchannelLogoutExtensions
{
    /// <summary>
    /// Makes the app's cookie scheme refuse a session that Heimdall ended. Use it with
    /// <see cref="HeimdallOpenIdConnectExtensions.AddHeimdallOpenIdConnect"/>, and map the endpoint with
    /// <see cref="MapHeimdallBackchannelLogout"/>.
    /// </summary>
    /// <remarks>
    /// The ended sessions are in the app's <see cref="IDistributedCache"/>. When the app registers none, they are in the
    /// memory of one server, and a restart forgets them. The check reads the <c>sid</c> claim, so the app must keep that
    /// claim. A session lives at most <see cref="CookieAuthenticationOptions.ExpireTimeSpan"/> after its last renewal,
    /// also when a sign-in asks for longer, because the cache forgets the sign-out after that time.
    /// </remarks>
    /// <param name="builder">The authentication builder.</param>
    /// <param name="cookieScheme">The cookie scheme that keeps the user signed in to the app.</param>
    public static AuthenticationBuilder AddHeimdallBackchannelLogout(
        this AuthenticationBuilder builder, string cookieScheme = CookieAuthenticationDefaults.AuthenticationScheme)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(cookieScheme);

        // Adds nothing when the app has a cache. A cache that the app registers later wins.
        builder.Services.AddDistributedMemoryCache();
        builder.Services.TryAddSingleton<EndedSessions>();
        builder.Services.AddSingleton(new BackchannelLogoutCookie(cookieScheme));

        // Runs after the app's settings.
        builder.Services.AddOptions<CookieAuthenticationOptions>(cookieScheme).PostConfigure<EndedSessions>((options, ended) =>
        {
            options.Events = new EndedSessionCookieEvents(ended, options.Events, options.EventsType);
            options.EventsType = null; // The handler would use this type in place of the events above.
        });
        return builder;
    }

    /// <summary>
    /// Maps the endpoint that receives the <c>logout_token</c>. Register its public address as the
    /// <c>backchannel_logout_uri</c> of the client.
    /// </summary>
    /// <param name="endpoints">The endpoints of the app.</param>
    /// <param name="pattern">The path of the endpoint.</param>
    /// <exception cref="InvalidOperationException">A scheme that the endpoint needs is missing.</exception>
    public static IEndpointConventionBuilder MapHeimdallBackchannelLogout(
        this IEndpointRouteBuilder endpoints, string pattern = "/backchannel-logout")
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        // A wrong scheme name would leave the cookie without the check, and nobody would see it. So the app does not start.
        var services = endpoints.ServiceProvider;
        var cookies = services.GetServices<BackchannelLogoutCookie>().Select(c => c.Scheme).Distinct(StringComparer.Ordinal).ToArray();
        if (cookies.Length == 0)
        {
            throw new InvalidOperationException("Call AddHeimdallBackchannelLogout on the authentication builder first.");
        }

        var schemes = services.GetRequiredService<IOptions<AuthenticationOptions>>().Value.SchemeMap;
        foreach (var cookie in cookies)
        {
            if (!schemes.TryGetValue(cookie, out var scheme) || !typeof(CookieAuthenticationHandler).IsAssignableFrom(scheme.HandlerType))
            {
                throw new InvalidOperationException($"AddHeimdallBackchannelLogout names the cookie scheme '{cookie}', and the app has no such cookie scheme.");
            }
        }

        if (!schemes.ContainsKey(OpenIdConnectDefaults.AuthenticationScheme))
        {
            throw new InvalidOperationException("Call AddHeimdallOpenIdConnect on the authentication builder first.");
        }

        var receiver = ActivatorUtilities.CreateInstance<LogoutTokenReceiver>(services, [cookies]);

        // The caller is Heimdall's server. It has no cookie, and the token is its proof.
        return endpoints.MapPost(pattern, receiver.ReceiveAsync).AllowAnonymous();
    }

    /// <summary>A cookie scheme that has the check.</summary>
    private sealed record BackchannelLogoutCookie(string Scheme);
}
