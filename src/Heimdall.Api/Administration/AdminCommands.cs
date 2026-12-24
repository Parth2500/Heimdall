using System.Globalization;
using Heimdall.Application.Administration;
using Heimdall.Application.Common;
using Heimdall.Application.Keys;
using Heimdall.Domain.Clients;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tenants;
using Heimdall.Infrastructure.Persistence;

namespace Heimdall.Api.Administration;

/// <summary>
/// The admin command line (#186, D92): the operator's tool until the admin portal exists. It runs in the server image
/// with the application login, so row-level security applies to it too.
/// </summary>
internal static class AdminCommands
{
    public const string Usage = """
        Commands:
          create-tenant <host> <name> [--close-registration]
          set-registration <tenant host> open|closed
          register-client <tenant host> <client_id> --name <name> --type public|confidential --grant <grant>...
              [--scope <scope>]... [--redirect-uri <uri>]... [--audience <uri>]...
              [--post-logout-redirect-uri <uri>]... [--backchannel-logout-uri <uri>]
              [--resource-audience <uri>]... [--jwks-file <path>]
              [--no-consent] [--require-dpop] [--require-par]
              <grant> is authorization_code, client_credentials, or refresh_token.
          rotate-secret <tenant host> <client_id> [--overlap <d.hh:mm:ss>]
          create-user <tenant host> <email>
              It reads the password from standard input, never from an argument.
          disable-user <tenant host> <email or user ID>
          enable-user <tenant host> <email or user ID>
          remove-key <tenant host> <kid>
          seed-dev (Development only)
        """;

    private const int Done = 0;
    private const int Failed = 1;
    private const int BadUsage = 2;

    private static readonly TimeSpan DefaultOverlap = TimeSpan.FromDays(1);

    private static readonly Dictionary<string, Func<Context, Task<int>>> Commands = new(StringComparer.Ordinal)
    {
        ["create-tenant"] = CreateTenantAsync,
        ["set-registration"] = SetRegistrationAsync,
        ["register-client"] = RegisterClientAsync,
        ["rotate-secret"] = RotateSecretAsync,
        ["create-user"] = CreateUserAsync,
        ["disable-user"] = DisableUserAsync,
        ["enable-user"] = EnableUserAsync,
    };

    private sealed record Context(IServiceProvider Services, string[] Args, string CorrelationId, Func<string?> ReadPassword, TextWriter Out, TextWriter Error, CancellationToken Cancellation)
    {
        public AdministrationService Administration => Services.GetRequiredService<AdministrationService>();

        public TimeSpan CacheLifetime => Services.GetRequiredService<SigningKeyOptions>().ServerCacheLifetime;
    }

    public static bool IsAdminCommand(string name) => Commands.ContainsKey(name);

    /// <summary>A first argument that is no command and no configuration setting (<c>--key value</c>, <c>/key value</c>, <c>key=value</c>).</summary>
    public static bool IsUnknownCommand(string name) =>
        !IsAdminCommand(name)
        && name is not ("seed-dev" or "remove-key")
        && !name.StartsWith('-')
        && !name.StartsWith('/')
        && !name.Contains('=', StringComparison.Ordinal);

    /// <param name="readPassword">Gives the new password of a user, or null when there is none.</param>
    /// <returns>The exit code: 0 done, 1 refused and nothing changed, 2 wrong arguments.</returns>
    public static async Task<int> RunAsync(IServiceProvider services, string[] args, Func<string?> readPassword, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        var scope = services.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            var context = new Context(scope.ServiceProvider, args, $"cli-{args[0]}-{Guid.NewGuid():N}", readPassword, output, error, cancellationToken);
            try
            {
                return await Commands[args[0]](context);
            }
            catch (UsageException exception)
            {
                await error.WriteLineAsync(exception.Message);
                await error.WriteLineAsync(Usage);
                return BadUsage;
            }
            catch (Exception exception) when (exception is DomainException or ConcurrentUpdateException)
            {
                await error.WriteLineAsync(exception.Message);
                return Failed;
            }
        }
    }

    private static async Task<int> CreateTenantAsync(Context context)
    {
        var arguments = CommandArguments.Parse(context.Args, 2, [], ["--close-registration"]);
        var tenant = await context.Administration.CreateTenantAsync(
            arguments[0], arguments[1], !arguments.Has("--close-registration"), context.CorrelationId, context.Cancellation);

        var keys = context.Services.GetRequiredService<SigningKeyOptions>();
        await context.Out.WriteLineAsync($"Tenant created. A running server creates its first signing key. Token issuance starts about {Text(keys.PublishWait + keys.ServerCacheLifetime)} later.");
        await context.Out.WriteLineAsync($"  tenant host: {tenant.Host}");
        await context.Out.WriteLineAsync($"  tenant id:   {tenant.Id}");
        await context.Out.WriteLineAsync($"  sign-up:     {(tenant.RegistrationOpen ? "open" : "closed")}");
        return Done;
    }

    private static async Task<int> SetRegistrationAsync(Context context)
    {
        var arguments = CommandArguments.Parse(context.Args, 2, [], []);
        var open = arguments[1] switch
        {
            "open" => true,
            "closed" => false,
            _ => throw new UsageException("The registration is open or closed."),
        };
        if (await SelectTenantAsync(context, arguments[0]) is not { } tenant)
        {
            return Failed;
        }

        var changed = await context.Administration.SetRegistrationAsync(tenant.Id, open, context.CorrelationId, context.Cancellation);
        await context.Out.WriteLineAsync(changed
            ? $"Sign-up is {arguments[1]}. Running servers follow within {Text(context.CacheLifetime)}."
            : $"Sign-up is already {arguments[1]}. Nothing changed.");
        return Done;
    }

    private static async Task<int> RegisterClientAsync(Context context)
    {
        var arguments = CommandArguments.Parse(
            context.Args,
            2,
            [
                "--name", "--type", "--grant", "--scope", "--redirect-uri", "--audience", "--post-logout-redirect-uri",
                "--backchannel-logout-uri", "--resource-audience", "--jwks-file",
            ],
            ["--no-consent", "--require-dpop", "--require-par"]);

        var registration = new ClientRegistration(
            arguments[1],
            arguments.Required("--name"),
            ParseType(arguments.Required("--type")),
            [.. arguments.All("--grant").Select(ParseGrant)])
        {
            Scopes = arguments.All("--scope"),
            RedirectUris = arguments.All("--redirect-uri"),
            Audiences = arguments.All("--audience"),
            PostLogoutRedirectUris = arguments.All("--post-logout-redirect-uri"),
            BackchannelLogoutUri = arguments.Single("--backchannel-logout-uri"),
            ResourceAudiences = arguments.All("--resource-audience"),
            Jwks = arguments.Single("--jwks-file") is { } path ? await ReadFileAsync(path, context.Cancellation) : null,
            RequireConsent = !arguments.Has("--no-consent"),
            RequireDpop = arguments.Has("--require-dpop"),
            RequirePushedAuthorizationRequests = arguments.Has("--require-par"),
        };

        if (await SelectTenantAsync(context, arguments[0]) is not { } tenant)
        {
            return Failed;
        }

        var (client, secret) = await context.Administration.RegisterClientAsync(tenant.Id, registration, context.CorrelationId, context.Cancellation);
        await context.Out.WriteLineAsync($"Client registered. Running servers accept it within {Text(context.CacheLifetime)}.");
        await context.Out.WriteLineAsync($"  client_id:     {client.ClientId}");
        if (secret is not null)
        {
            await WriteSecretAsync(context, secret);
        }

        return Done;
    }

    private static async Task<int> RotateSecretAsync(Context context)
    {
        var arguments = CommandArguments.Parse(context.Args, 2, ["--overlap"], []);
        var overlap = DefaultOverlap;
        if (arguments.Single("--overlap") is { } text && !TimeSpan.TryParseExact(text, "c", CultureInfo.InvariantCulture, out overlap))
        {
            throw new UsageException("The overlap has the form d.hh:mm:ss, for example 1.00:00:00 for one day.");
        }

        if (await SelectTenantAsync(context, arguments[0]) is not { } tenant)
        {
            return Failed;
        }

        var result = await context.Administration.RotateSecretAsync(tenant.Id, arguments[1], overlap, context.CorrelationId, context.Cancellation);
        switch (result.Outcome)
        {
            case RotationOutcome.UnknownClient:
                await context.Error.WriteLineAsync($"Tenant '{tenant.Host}' has no client '{arguments[1]}'.");
                return Failed;
            case RotationOutcome.ClientHasNoSecret:
                await context.Error.WriteLineAsync($"Client '{arguments[1]}' does not authenticate with a secret.");
                return Failed;
            case RotationOutcome.TooManySecrets:
                await context.Error.WriteLineAsync(
                    $"Client '{arguments[1]}' already has two valid secrets. Wait until the older one ends, or use --overlap 00:00:00 to end both at once.");
                return Failed;
        }

        await context.Out.WriteLineAsync($"Secret rotated. Running servers accept the new secret within {Text(context.CacheLifetime)}.");
        await WriteSecretAsync(context, result.Secret!);
        await context.Out.WriteLineAsync(result.OldValidUntil is { } until
            ? string.Create(CultureInfo.InvariantCulture, $"  old secret:    valid until {until:u}")
            : $"  old secret:    ended. Running servers refuse it within {Text(context.CacheLifetime)}.");
        return Done;
    }

    private static async Task<int> CreateUserAsync(Context context)
    {
        var arguments = CommandArguments.Parse(context.Args, 2, [], []);
        if (await SelectTenantAsync(context, arguments[0]) is not { } tenant)
        {
            return Failed;
        }

        // D104: an argument stays in the shell history and in the process list, so the password never is one.
        if (context.ReadPassword() is not { Length: > 0 } password)
        {
            await context.Error.WriteLineAsync("No password, or the two entries differ. Nothing changed.");
            return Failed;
        }

        var user = await context.Administration.CreateUserAsync(tenant.Id, arguments[1], password, context.CorrelationId, context.Cancellation);
        await context.Out.WriteLineAsync("User created.");
        await context.Out.WriteLineAsync($"  email:   {user.Email}");
        await context.Out.WriteLineAsync($"  user id: {user.Id}");
        return Done;
    }

    private static async Task<int> DisableUserAsync(Context context)
    {
        var arguments = CommandArguments.Parse(context.Args, 2, [], []);
        if (await SelectTenantAsync(context, arguments[0]) is not { } tenant)
        {
            return Failed;
        }

        if (await context.Administration.DisableUserAsync(tenant.Id, arguments[1], context.CorrelationId, context.Cancellation) is not { } result)
        {
            return await UnknownUserAsync(context, tenant);
        }

        await context.Out.WriteLineAsync("User disabled.");
        await context.Out.WriteLineAsync($"  sessions ended:         {result.Sessions}");
        await context.Out.WriteLineAsync($"  token families revoked: {result.Families}");
        await context.Out.WriteLineAsync($"  codes deleted:          {result.Codes}");
        return Done;
    }

    private static async Task<int> EnableUserAsync(Context context)
    {
        var arguments = CommandArguments.Parse(context.Args, 2, [], []);
        if (await SelectTenantAsync(context, arguments[0]) is not { } tenant)
        {
            return Failed;
        }

        if (await context.Administration.EnableUserAsync(tenant.Id, arguments[1], context.CorrelationId, context.Cancellation) is not { } enabled)
        {
            return await UnknownUserAsync(context, tenant);
        }

        await context.Out.WriteLineAsync(enabled ? "User enabled. The user must sign in again." : "The user is not disabled. Nothing changed.");
        return Done;
    }

    /// <summary>Finds the tenant and sets the tenant scope, so the query filter and row-level security apply (D20).</summary>
    private static async Task<Tenant?> SelectTenantAsync(Context context, string host)
    {
        var tenant = await context.Administration.FindTenantAsync(host, context.Cancellation);
        if (tenant is null)
        {
            await context.Error.WriteLineAsync($"No tenant has the host '{host}'.");
            return null;
        }

        context.Services.GetRequiredService<TenantScope>().Set(tenant.Id);
        return tenant;
    }

    private static async Task<int> UnknownUserAsync(Context context, Tenant tenant)
    {
        await context.Error.WriteLineAsync($"Tenant '{tenant.Host}' has no such user.");
        return Failed;
    }

    private static async Task WriteSecretAsync(Context context, string secret)
    {
        await context.Out.WriteLineAsync($"  client_secret: {secret}");
        await context.Out.WriteLineAsync("The secret is shown only now. Heimdall stores only its hash.");
    }

    private static async Task<string> ReadFileAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            return await File.ReadAllTextAsync(path, cancellationToken);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new UsageException($"The file '{path}' cannot be read: {exception.Message}");
        }
    }

    private static ClientType ParseType(string value) => value switch
    {
        "public" => ClientType.Public,
        "confidential" => ClientType.Confidential,
        _ => throw new UsageException("The type is public or confidential."),
    };

    private static GrantType ParseGrant(string value) => value switch
    {
        "authorization_code" => GrantType.AuthorizationCode,
        "client_credentials" => GrantType.ClientCredentials,
        "refresh_token" => GrantType.RefreshToken,
        _ => throw new UsageException($"Unknown grant '{value}'."),
    };

    private static string Text(TimeSpan value) => value.ToString("c", CultureInfo.InvariantCulture);
}
