using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Heimdall.Application.Keys;
using Heimdall.Infrastructure.Keys;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests.Api;

/// <summary>The production key store (D97), as Program.cs registers it from the settings.</summary>
[Collection(PostgresGroup.Name)]
public sealed class EncryptedKeyStoreTests : IDisposable
{
    private readonly PostgresFixture _postgres;
    private readonly string _masterKeyPath = Path.GetTempFileName();
    private readonly TestCertificate _certificate = new();

    public EncryptedKeyStoreTests(PostgresFixture postgres)
    {
        _postgres = postgres;
        File.WriteAllText(_masterKeyPath, Convert.ToBase64String(RandomNumberGenerator.GetBytes(EncryptedKeyStore.MasterKeySize)));
    }

    public void Dispose()
    {
        File.Delete(_masterKeyPath);
        _certificate.Dispose();
    }

    private HeimdallApiFactory CreateServer(string? masterKeyPath) =>
        new(_postgres, environment: "Production")
        {
            UseConfiguredKeyStore = true,
            Settings = { ["Heimdall:KeyStore:MasterKeyPath"] = masterKeyPath },
            HostSettings =
            {
                ["Heimdall:DataProtection:CertificatePath"] = _certificate.Path,
                ["Heimdall:DataProtection:CertificatePassword"] = TestCertificate.Password,
            },
        };

    [DockerFact]
    public async Task Production_server_issues_a_token_and_another_server_signs_with_the_same_key()
    {
        await using var first = CreateServer(_masterKeyPath);
        var tenant = await first.AddTenantAsync();

        // A second server, with its own caches. It has only the database and the master key file.
        await using var second = CreateServer(_masterKeyPath);
        foreach (var api in new[] { first, second })
        {
            using var http = api.ClientFor(tenant.Host);
            using var request = new HttpRequestMessage(HttpMethod.Post, "oauth/v1/token")
            {
                Content = new FormUrlEncodedContent([new("grant_type", "client_credentials")]),
            };
            request.Headers.Authorization = HeimdallApiFactory.Basic(tenant.ClientId, tenant.ClientSecret);
            using var response = await http.SendAsync(request);

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            Assert.NotEmpty(body.RootElement.GetProperty("access_token").GetString()!);
        }

        using var scope = first.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenant.Tenant.Id);
        var reference = await scope.ServiceProvider.GetRequiredService<HeimdallDbContext>().SigningKeys
            .Select(k => k.PrivateKeyRef).SingleAsync();
        Assert.StartsWith(EncryptedKeyStore.ReferencePrefix, reference, StringComparison.Ordinal);
        Assert.IsType<EncryptedKeyStore>(first.Services.GetRequiredService<IKeyMaterialStore>());
    }

    [DockerFact]
    public async Task Production_server_does_not_start_without_a_master_key()
    {
        await using var api = CreateServer(null);

        var failure = Assert.ThrowsAny<Exception>(() => api.CreateClient());

        Assert.Contains("Heimdall:KeyStore:MasterKeyPath", failure.ToString(), StringComparison.Ordinal);
    }
}
