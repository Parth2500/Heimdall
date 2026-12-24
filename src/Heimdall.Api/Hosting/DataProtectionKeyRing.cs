using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using Heimdall.Infrastructure.Persistence;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.EntityFrameworkCore;

namespace Heimdall.Api.Hosting;

/// <summary>The certificates that encrypt the Data Protection key ring at rest (D91).</summary>
internal sealed class DataProtectionOptions
{
    public const string SectionName = "Heimdall:DataProtection";

    /// <summary>
    /// A PKCS#12 file with an RSA certificate and its private key. It encrypts each new key and opens existing keys.
    /// Required outside Development.
    /// </summary>
    public string? CertificatePath { get; set; }

    public string? CertificatePassword { get; set; }

    /// <summary>Older certificates. They only open keys that they encrypted before a certificate change.</summary>
    public IList<PreviousCertificate> PreviousCertificates { get; } = [];

    public sealed class PreviousCertificate
    {
        public string? Path { get; set; }

        public string? Password { get; set; }
    }
}

/// <summary>
/// One Data Protection key ring for all servers (D91). The antiforgery tokens, the sealed <c>logout_request</c>, and the
/// email outbox use it. The keys are in the database, encrypted with a certificate that is not in the database.
/// </summary>
internal static class DataProtectionKeyRing
{
    /// <summary>
    /// The default name is the content root path, which can differ between servers. A different name gives different
    /// derived keys, so a change of this value makes every outstanding value fail.
    /// </summary>
    private const string ApplicationName = "Heimdall";

    /// <summary>Registers the key ring. Returns false when no certificate is set, so the keys are stored in plain form.</summary>
    public static bool AddHeimdallDataProtection(this IServiceCollection services, IConfiguration configuration)
    {
        var options = configuration.GetSection(DataProtectionOptions.SectionName).Get<DataProtectionOptions>() ?? new DataProtectionOptions();

        services.AddSingleton<IXmlRepository, DatabaseKeyRepository>();
        services.AddOptions<KeyManagementOptions>()
            .Configure<IXmlRepository>((management, repository) => management.XmlRepository = repository);
        services.AddHostedService<DataProtectionKeyRingLoader>();

        var builder = services.AddDataProtection().SetApplicationName(ApplicationName);

        var previous = options.PreviousCertificates.Select(c => Load(c.Path, c.Password)).ToArray();
        if (string.IsNullOrEmpty(options.CertificatePath))
        {
            if (previous.Length > 0)
            {
                throw new InvalidOperationException(
                    $"{DataProtectionOptions.SectionName}:PreviousCertificates is set, but CertificatePath is not.");
            }

            return false;
        }

        var current = Load(options.CertificatePath, options.CertificatePassword);
        builder.ProtectKeysWithCertificate(current);
        builder.UnprotectKeysWithAnyCertificate([current, .. previous]);
        return true;
    }

    private static X509Certificate2 Load(string? path, string? password)
    {
        if (string.IsNullOrEmpty(path))
        {
            throw new InvalidOperationException($"A certificate in {DataProtectionOptions.SectionName} has no path.");
        }

        X509Certificate2 certificate;
        try
        {
            certificate = X509CertificateLoader.LoadPkcs12FromFile(path, password);
        }
        catch (Exception exception) when (exception is CryptographicException or IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException(
                $"The certificate '{path}' in {DataProtectionOptions.SectionName} cannot be read. Check the path, the file rights, and the password.",
                exception);
        }

        // XML encryption wraps the key with RSA. Any other key type would fail only later, when a key is created.
        using var key = certificate.GetRSAPrivateKey();
        if (key is null)
        {
            certificate.Dispose();
            throw new InvalidOperationException($"The certificate '{path}' in {DataProtectionOptions.SectionName} must have an RSA private key.");
        }

        return certificate;
    }
}

/// <summary>
/// Keeps the key ring in <c>data_protection_keys</c>. It connects with the platform role, because the application role
/// has no right on the table. Data Protection keeps the ring in memory and reads it again about once a day, so no request
/// path depends on this class. The interface is synchronous.
/// </summary>
internal sealed class DatabaseKeyRepository : IXmlRepository
{
    private readonly PlatformDbContextFactory _platform;

    public DatabaseKeyRepository(PlatformDbContextFactory platform)
    {
        _platform = platform;
    }

    public IReadOnlyCollection<XElement> GetAllElements()
    {
        using var db = _platform.Create();
        return db.DataProtectionKeys.AsNoTracking().Select(r => r.Xml).ToList().ConvertAll(XElement.Parse);
    }

    public void StoreElement(XElement element, string friendlyName)
    {
        ArgumentNullException.ThrowIfNull(element);
        using var db = _platform.Create();
        db.DataProtectionKeys.Add(new DataProtectionKeyRecord
        {
            FriendlyName = friendlyName,
            Xml = element.ToString(SaveOptions.DisableFormatting),
        });
        db.SaveChanges();
    }
}

/// <summary>
/// Loads the key ring before the server accepts requests, one server at a time. Without the lock, two servers that start
/// on an empty table each create a first key. Each then holds a ring without the other's key, and refuses its values.
/// </summary>
/// <remarks>
/// Later keys need no lock: Data Protection creates the next key two days before it is used, and each server reads the
/// ring again within a day.
/// </remarks>
internal sealed partial class DataProtectionKeyRingLoader : IHostedLifecycleService
{
    // An arbitrary constant that names this lock in the database.
    internal const long LockId = 0x4845494D_44504B52;

    private readonly PlatformDbContextFactory _platform;
    private readonly IDataProtectionProvider _provider;
    private readonly ILogger<DataProtectionKeyRingLoader> _logger;

    public DataProtectionKeyRingLoader(
        PlatformDbContextFactory platform, IDataProtectionProvider provider, ILogger<DataProtectionKeyRingLoader> logger)
    {
        _platform = platform;
        _provider = provider;
        _logger = logger;
    }

    public async Task StartingAsync(CancellationToken cancellationToken)
    {
        try
        {
            var db = _platform.Create();
            await using var disposeDb = db.ConfigureAwait(false);
            var transaction = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await using var disposeTransaction = transaction.ConfigureAwait(false);

            // The end of the transaction releases the lock, also after a crash.
            await db.Database.ExecuteSqlAsync($"SELECT set_config('lock_timeout', '30s', true)", cancellationToken).ConfigureAwait(false);
            await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock({LockId})", cancellationToken).ConfigureAwait(false);

            // The first use reads the ring, and creates a key when the ring has none.
            _ = _provider.CreateProtector("Heimdall.KeyRingLoader").Protect([]);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            // As for every other dependency on the database: the server starts, and /health/ready reports the outage.
            // The first request that needs the ring loads it.
            LogNotLoaded(exception);
        }
    }

    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    [LoggerMessage(Level = LogLevel.Error, Message = "The Data Protection key ring could not be loaded at startup.")]
    private partial void LogNotLoaded(Exception exception);
}
