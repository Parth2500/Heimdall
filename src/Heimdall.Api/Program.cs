using Heimdall.Api.Administration;
using Heimdall.Api.Endpoints;
using Heimdall.Api.Hosting;
using Heimdall.Api.Jobs;
using Heimdall.Application;
using Heimdall.Application.Email;
using Heimdall.Application.Keys;
using Heimdall.Application.Registration;
using Heimdall.Application.Settings;
using Heimdall.Application.Users;
using Heimdall.Domain.Keys;
using Heimdall.Infrastructure;
using Heimdall.Infrastructure.Development;
using Heimdall.Infrastructure.Email;
using Heimdall.Infrastructure.Passwords;
using Heimdall.Infrastructure.Keys;
using Heimdall.Infrastructure.Logout;
using Heimdall.Infrastructure.Persistence;
using Heimdall.Infrastructure.Purge;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Console;
using Microsoft.Extensions.Options;

// A command name that is not known must not start a server. "docker run heimdall creat-tenant" would do that.
if (args.Length > 0 && AdminCommands.IsUnknownCommand(args[0]))
{
    await Console.Error.WriteLineAsync($"Unknown command '{args[0]}'.");
    await Console.Error.WriteLineAsync(AdminCommands.Usage);
    return 2;
}

// The options of an admin command are not configuration keys, so the configuration never sees them.
var isAdminCommand = args.Length > 0 && AdminCommands.IsAdminCommand(args[0]);
var builder = WebApplication.CreateBuilder(isAdminCommand ? [] : args);

// Structured logs. Each line carries the correlation ID as a scope value (D7).
if (builder.Environment.IsDevelopment())
{
    builder.Logging.AddSimpleConsole(options => options.IncludeScopes = true);
}
else
{
    builder.Logging.AddJsonConsole(options =>
    {
        options.IncludeScopes = true;
        options.UseUtcTimestamp = true;
    });
}

if (isAdminCommand)
{
    // Standard output holds only the result of the command, so an operator can send it to a secret store.
    builder.Services.Configure<ConsoleLoggerOptions>(options => options.LogToStandardErrorThreshold = LogLevel.Trace);
    builder.Logging.AddFilter(null, LogLevel.Error);
}

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = 64 * 1024;
});

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddHeimdallApiDocumentation(builder.Environment);
builder.Services.AddHeimdallTelemetry(builder.Configuration);

builder.Services.AddOptions<SigningKeyOptions>()
    .Bind(builder.Configuration.GetSection(SigningKeyOptions.SectionName))
    .Validate(options => options.Validate().Count == 0, "Invalid settings in " + SigningKeyOptions.SectionName + ".")
    .ValidateOnStart();
builder.Services.AddSingleton(provider => provider.GetRequiredService<IOptions<SigningKeyOptions>>().Value);
builder.Services.AddOptions<IssuerOptions>().Bind(builder.Configuration.GetSection(IssuerOptions.SectionName));
builder.Services.AddOptions<UiOptions>().Bind(builder.Configuration.GetSection(UiOptions.SectionName));
builder.Services.AddSingleton<AccountIndex>();
builder.Services.AddSingleton<LogoutRequestProtector>();

// D16: the platform limits. A minimum of zero, or a minimum above its maximum, stops the server at startup.
builder.Services.AddOptions<PlatformLimits>()
    .Bind(builder.Configuration.GetSection(PlatformLimits.SectionName))
    .Validate(limits => limits.Validate().Count == 0, "Invalid settings in " + PlatformLimits.SectionName + ".")
    .ValidateOnStart();
builder.Services.AddSingleton(provider => provider.GetRequiredService<IOptions<PlatformLimits>>().Value);

builder.Services.AddOptions<PasswordHashingOptions>()
    .Bind(builder.Configuration.GetSection(PasswordHashingOptions.SectionName))
    .Validate(options => options.Validate().Count == 0, "Invalid settings in " + PasswordHashingOptions.SectionName + ".")
    .ValidateOnStart();
builder.Services.AddSingleton(provider => provider.GetRequiredService<IOptions<PasswordHashingOptions>>().Value);

builder.Services.AddOptions<LoginThrottleOptions>()
    .Bind(builder.Configuration.GetSection(LoginThrottleOptions.SectionName))
    .Validate(options => options.Validate().Count == 0, "Invalid settings in " + LoginThrottleOptions.SectionName + ".")
    .ValidateOnStart();
builder.Services.AddSingleton(provider => provider.GetRequiredService<IOptions<LoginThrottleOptions>>().Value);

// The password is not in any appsettings file. Set it with user-secrets or an environment variable.
// D58: the key of the sign-up code HMAC comes from configuration or a secret store, never from the database. Development
// makes a random key for each start, which is enough for a code that lives 10 minutes. Elsewhere, without a key, sign-up
// answers "unavailable". A key that is too short stops the server.
var registrationOptions = new RegistrationOptions();
if (builder.Configuration["Heimdall:Registration:CodeKey"] is { Length: > 0 } configuredKey)
{
    try
    {
        registrationOptions.CodeKey = Convert.FromBase64String(configuredKey);
    }
    catch (FormatException)
    {
        throw new InvalidOperationException("Heimdall:Registration:CodeKey must be base64.");
    }

    if (registrationOptions.CodeKey.Length < RegistrationOptions.MinimumKeyLength)
    {
        throw new InvalidOperationException($"Heimdall:Registration:CodeKey must have at least {RegistrationOptions.MinimumKeyLength} bytes.");
    }
}
else if (builder.Environment.IsDevelopment())
{
    registrationOptions.CodeKey = System.Security.Cryptography.RandomNumberGenerator.GetBytes(RegistrationOptions.MinimumKeyLength);
}

builder.Services.AddSingleton(registrationOptions);
builder.Services.AddHeimdallApplication();
builder.Services.AddHeimdallInfrastructure(
    provider => provider.GetRequiredService<IConfiguration>().GetConnectionString("Heimdall")
        ?? throw new InvalidOperationException("The connection string 'ConnectionStrings:Heimdall' is not set."),

    // The platform jobs (key job tenant list, purge) need a role in heimdall_platform. Without this setting they use
    // the application connection, which sees every tenant only when its role bypasses row-level security.
    provider => provider.GetRequiredService<IConfiguration>().GetConnectionString("HeimdallPlatform")
        ?? provider.GetRequiredService<IConfiguration>().GetConnectionString("Heimdall")
        ?? throw new InvalidOperationException("The connection string 'ConnectionStrings:Heimdall' is not set."));

// D97: with a master key, the signing keys are encrypted in the database. The development key file holds plain private
// keys, so it is allowed only in Development. Any other environment does not start without a master key. See the check
// after Build.
builder.Services.AddSingleton<IKeyMaterialStore>(provider =>
{
    var keyStore = new KeyStoreOptions();
    provider.GetRequiredService<IConfiguration>().GetSection(KeyStoreOptions.SectionName).Bind(keyStore);
    if (!string.IsNullOrWhiteSpace(keyStore.MasterKeyPath))
    {
        return EncryptedKeyStore.FromFiles(keyStore);
    }

    var environment = provider.GetRequiredService<IHostEnvironment>();
    if (!environment.IsDevelopment())
    {
        throw new InvalidOperationException(
            "No key store is configured for this environment. Set Heimdall:KeyStore:MasterKeyPath. The development key file runs only in Development.");
    }

    var path = provider.GetRequiredService<IConfiguration>()[$"{SigningKeyOptions.SectionName}:DevelopmentKeyFile"]
        ?? ".local/signing-keys.json";
    return new DevelopmentKeyFile(Path.Combine(environment.ContentRootPath, path));
});

// D91: one key ring for all servers, so each server accepts the antiforgery tokens and sealed values of the others.
// See the certificate check after Build.
var keyRingIsEncrypted = builder.Services.AddHeimdallDataProtection(builder.Configuration);

// Antiforgery for the login API. Angular's HttpClient reads the request token cookie and sends the header.
builder.Services.AddAntiforgery(options =>
{
    options.Cookie.Name = SessionEndpoints.AntiforgeryCookie;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.HeaderName = SessionEndpoints.XsrfHeader;
});

builder.Services.AddOptions<ProxyOptions>()
    .Bind(builder.Configuration.GetSection(ProxyOptions.SectionName))
    .Validate(options => options.Validate().Count == 0, "Invalid settings in " + ProxyOptions.SectionName + ".")
    .ValidateOnStart();
builder.Services.AddHeimdallRateLimits(builder.Configuration);
builder.Services.AddOptions<HealthOptions>().Bind(builder.Configuration.GetSection(HealthOptions.SectionName));
builder.Services.AddHeimdallHealthChecks();

builder.Services.AddOptions<BackgroundJobOptions>().Bind(builder.Configuration.GetSection(BackgroundJobOptions.SectionName));
builder.Services.AddSingleton<SigningKeyJob>();
builder.Services.AddHostedService(provider => provider.GetRequiredService<SigningKeyJob>());

builder.Services.AddOptions<PurgeOptions>()
    .Bind(builder.Configuration.GetSection(PurgeOptions.SectionName))
    .Validate(options => options.Validate().Count == 0, "Invalid settings in " + PurgeOptions.SectionName + ".")
    .ValidateOnStart();
builder.Services.AddSingleton(provider => provider.GetRequiredService<IOptions<PurgeOptions>>().Value);
builder.Services.AddHostedService<PurgeJob>();

// D35: outside Development, a back-channel call never reaches a loopback, private, or link-local address.
builder.Services.AddOptions<BackchannelLogoutOptions>()
    .Bind(builder.Configuration.GetSection(BackchannelLogoutOptions.SectionName))
    .PostConfigure(options => options.BlockPrivateAddresses = !builder.Environment.IsDevelopment())
    .Validate(options => options.Validate().Count == 0, "Invalid settings in " + BackchannelLogoutOptions.SectionName + ".")
    .ValidateOnStart();
builder.Services.AddSingleton(provider => provider.GetRequiredService<IOptions<BackchannelLogoutOptions>>().Value);
builder.Services.AddSingleton<IIssuerResolver, ConfiguredIssuerResolver>();
builder.Services.AddSingleton<BackchannelLogoutDelivery>();
builder.Services.AddHostedService<BackchannelLogoutJob>();

// D60: email goes through the outbox. Development writes files when no SMTP host is set. Elsewhere a send fails, logs
// it, and retries, so a missing host never stops the server.
builder.Services.AddOptions<EmailOptions>()
    .Bind(builder.Configuration.GetSection(EmailOptions.SectionName))
    .Validate(options => options.Validate().Count == 0, "Invalid settings in " + EmailOptions.SectionName + ".")
    .ValidateOnStart();
builder.Services.AddSingleton<IEmailProtector, DataProtectionEmailProtector>();
builder.Services.AddScoped<IEmailOutbox, EfEmailOutbox>();
builder.Services.AddScoped<RegistrationService>();
builder.Services.AddScoped<Heimdall.Application.Credentials.CredentialManagement>();
builder.Services.AddScoped<Heimdall.Application.Passkeys.PasskeyRegistration>();
builder.Services.AddScoped<Heimdall.Application.Passkeys.PasskeySignIn>();
builder.Services.AddScoped<Heimdall.Application.Passkeys.PasskeyManagement>();

// D67: the breached-password check. Development turns it off in appsettings, so a laptop needs no network.
builder.Services.AddOptions<BreachCheckOptions>()
    .Bind(builder.Configuration.GetSection(BreachCheckOptions.SectionName))
    .Validate(options => options.Validate().Count == 0, "Invalid settings in " + BreachCheckOptions.SectionName + ".")
    .ValidateOnStart();
if (builder.Configuration.GetValue($"{BreachCheckOptions.SectionName}:Enabled", new BreachCheckOptions().Enabled))
{
    builder.Services.AddHttpClient<IBreachedPasswordCheck, HibpBreachedPasswordCheck>(client => client.DefaultRequestHeaders.UserAgent.ParseAdd("Heimdall"));
}
else
{
    builder.Services.AddSingleton<IBreachedPasswordCheck, NoBreachedPasswordCheck>();
}

// D108: with no SMTP server outside Development, no email can arrive, so the flows that need one are not offered.
var smtpHostSet = !string.IsNullOrEmpty(builder.Configuration[EmailOptions.SectionName + ":Smtp:Host"]);
builder.Services.AddSingleton(new EmailAvailability(smtpHostSet || builder.Environment.IsDevelopment()));
if (builder.Environment.IsDevelopment() && !smtpHostSet)
{
    builder.Services.AddSingleton<IEmailSender, FileEmailSink>();
}
else
{
    builder.Services.AddSingleton<IEmailSender, SmtpEmailSender>();
}

builder.Services.AddSingleton<EmailDelivery>();
builder.Services.AddHostedService<EmailJob>();

var app = builder.Build();

// Before the key store check: these commands use no signing key, so they also run where no key store is configured.
if (isAdminCommand)
{
    return await AdminCommands.RunAsync(app.Services, args, PasswordPrompt.Read, Console.Out, Console.Error, CancellationToken.None);
}

if (registrationOptions.CodeKey is null)
{
    LoggerMessage.Define(
        LogLevel.Warning,
        new EventId(1, "RegistrationCodeKeyMissing"),
        "Heimdall:Registration:CodeKey is not set, so sign-up answers \"unavailable\". Set a base64 key of at least 32 bytes.")(app.Logger, null);
}

// Fail at startup, not at the first request: no key store, or no connection string.
_ = app.Services.GetRequiredService<IKeyMaterialStore>();
_ = app.Configuration.GetConnectionString("Heimdall")
    ?? throw new InvalidOperationException("The connection string 'ConnectionStrings:Heimdall' is not set.");

if (args.Contains("seed-dev", StringComparer.Ordinal))
{
    return await SeedDevelopmentDataAsync(app);
}

if (args.Length > 0 && args[0] == "remove-key")
{
    return await RemoveCompromisedKeyAsync(app, args);
}

// D91: only a server needs the key ring. The commands above run without the certificate.
if (!keyRingIsEncrypted && !app.Environment.IsDevelopment())
{
    throw new InvalidOperationException(
        "Heimdall:DataProtection:CertificatePath is not set. Outside Development, the Data Protection keys must be encrypted.");
}

// First: every later step (HTTPS check, audit source IP) must see the client, not the proxy. Only configured proxies
// are trusted. Without any, forwarded headers are ignored.
var proxies = app.Services.GetRequiredService<IOptions<ProxyOptions>>().Value;
if (proxies.IsEnabled)
{
    app.UseForwardedHeaders(proxies.ToMiddlewareOptions());
}

// The developer exception page shows details in Development only. Elsewhere a failure is an empty 500.
app.UseExceptionHandler(failure => failure.Run(context =>
{
    context.Response.StatusCode = StatusCodes.Status500InternalServerError;
    return Task.CompletedTask;
}));

if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseMiddleware<CorrelationIdMiddleware>();

// Before tenant resolution and the HTTPS check: probes call the container IP over plain HTTP.
app.UseHeimdallHealthChecks(app.Services.GetRequiredService<IOptions<HealthOptions>>().Value);
app.UseMiddleware<TenantResolutionMiddleware>();

// After tenant resolution, because the allowed origins belong to the tenant (D23). Before the rate limiter, so a
// preflight uses no permit and a 429 still carries the CORS header that lets the page read it.
app.UseMiddleware<CorsMiddleware>();

// After tenant resolution: an unknown host or plain HTTP is refused before it uses a permit.
app.UseRateLimiter();

// After tenant resolution: the pages exist only on a tenant origin, where the session cookie works (U2).
AccountPages.Map(app);

app.MapPost(TokenEndpoint.Path, TokenEndpoint.HandleAsync);
app.MapPost(RevokeEndpoint.Path, RevokeEndpoint.HandleAsync);
app.MapPost(IntrospectionEndpoint.Path, IntrospectionEndpoint.HandleAsync);
app.MapPost(PushedAuthorizationEndpoint.Path, PushedAuthorizationEndpoint.HandleAsync);
app.MapGet(WellKnownEndpoints.DiscoveryPath, WellKnownEndpoints.DiscoveryAsync).WithMetadata(new LastGoodTenantAttribute());
app.MapGet(WellKnownEndpoints.JwksPath, WellKnownEndpoints.JwksAsync).WithMetadata(new LastGoodTenantAttribute());
SessionEndpoints.Map(app);
AuthorizeEndpoint.Map(app);
LogoutEndpoint.Map(app);
UserInfoApiEndpoint.Map(app);
app.MapHeimdallApiDocumentation();

await app.RunAsync();
return 0;

static async Task<int> SeedDevelopmentDataAsync(WebApplication app)
{
    // The seed creates a known tenant and client. It must never run against a real environment.
    if (!app.Environment.IsDevelopment())
    {
        await Console.Error.WriteLineAsync("seed-dev runs only when ASPNETCORE_ENVIRONMENT is Development.");
        return 1;
    }

    using var scope = app.Services.CreateScope();
    var result = await scope.ServiceProvider.GetRequiredService<DevelopmentSeeder>().SeedAsync(CancellationToken.None);

    if (result.Created)
    {
        Console.WriteLine("Development data created. The secret is shown only now. Heimdall stores only its hash.");
        Console.WriteLine($"  tenant host:   {result.TenantHost}");
        Console.WriteLine($"  client_id:     {result.ClientId}");
        Console.WriteLine($"  client_secret: {result.ClientSecret}");
        Console.WriteLine($"  audience:      {result.Audience}");
    }

    if (result.HuginnClientSecret is { } huginnSecret)
    {
        Console.WriteLine("Huginn client registered. The secret is shown only now. Heimdall stores only its hash.");
        Console.WriteLine($"  client_id:     {DevelopmentSeeder.HuginnClientId}");
        Console.WriteLine($"  client_secret: {huginnSecret}");
        Console.WriteLine($"  redirect_uri:  {DevelopmentSeeder.HuginnRedirectUri}");
    }

    if (result.SpaCreated)
    {
        Console.WriteLine("Demo SPA client registered. It is a public client with no secret.");
        Console.WriteLine($"  client_id:     {result.SpaClientId}");
        Console.WriteLine($"  redirect_uri:  {DevelopmentSeeder.SpaRedirectUri}");
    }

    if (result.UserPassword is not null)
    {
        Console.WriteLine("Development user created. The password is shown only now. Heimdall stores only its Argon2id hash.");
        Console.WriteLine($"  email:         {result.UserEmail}");
        Console.WriteLine($"  password:      {result.UserPassword}");
    }

    if (result.SecondUserPassword is not null)
    {
        Console.WriteLine("Second development user created. The password is shown only now. Heimdall stores only its Argon2id hash.");
        Console.WriteLine($"  email:         {result.SecondUserEmail}");
        Console.WriteLine($"  password:      {result.SecondUserPassword}");
    }
    else
    {
        Console.WriteLine($"Development data already exists (tenant {result.TenantHost}, client {result.ClientId}).");
        Console.WriteLine("The client secret was shown only once, when it was created.");
    }

    Console.WriteLine($"  signing key:   {result.Kid} ({result.KeyStatus.ToString().ToLowerInvariant()})");
    if (result.KeyStatus == SigningKeyStatus.Pending)
    {
        Console.WriteLine($"  The key can sign from {result.SigningFrom:u}. The running server activates it then.");
    }

    return 0;
}

// Emergency procedure (threat model, JWKS, Elevation of privilege): remove-key <tenant host> <kid>.
// The admin portal (Phase 3) replaces this command. It runs in any environment, with the operator's database access.
static async Task<int> RemoveCompromisedKeyAsync(WebApplication app, string[] args)
{
    if (args.Length != 3)
    {
        await Console.Error.WriteLineAsync("Usage: remove-key <tenant host> <kid>");
        return 2;
    }

    using var scope = app.Services.CreateScope();
    var host = args[1].Trim().ToLowerInvariant();
    var tenantId = await scope.ServiceProvider.GetRequiredService<HeimdallDbContext>().Tenants
        .Where(t => t.Host == host)
        .Select(t => (Guid?)t.Id)
        .SingleOrDefaultAsync();
    if (tenantId is not { } id)
    {
        await Console.Error.WriteLineAsync($"No tenant has the host '{host}'.");
        return 1;
    }

    scope.ServiceProvider.GetRequiredService<TenantScope>().Set(id);
    var result = await scope.ServiceProvider.GetRequiredService<SigningKeyService>()
        .RemoveCompromisedKeyAsync(id, args[2], "cli-remove-key-" + Guid.NewGuid().ToString("N"), CancellationToken.None);

    if (!result.Found)
    {
        await Console.Error.WriteLineAsync($"Tenant '{host}' has no key with kid '{args[2]}'.");
        return 1;
    }

    Console.WriteLine($"Key {args[2]} is out of the JWKS. Tokens it signed no longer verify.");
    if (result.WasActive)
    {
        Console.WriteLine($"It was the active key. Replacement: {result.Replacement.ToString().ToLowerInvariant()}.");
        Console.WriteLine("Token issuance stops until the replacement key is active (one publish wait).");
        Console.WriteLine("Running servers stop using the removed key within one server cache lifetime.");
    }

    return 0;
}

/// <summary>The entry point. Public so that the API tests can host it.</summary>
public partial class Program;
