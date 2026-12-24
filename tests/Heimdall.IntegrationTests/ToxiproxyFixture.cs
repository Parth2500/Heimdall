using System.Net.Http.Json;
using Npgsql;
using Testcontainers.Toxiproxy;

namespace Heimdall.IntegrationTests;

/// <summary>
/// Toxiproxy between the server and PostgreSQL. A test uses it to break the network of one server, while its own reads
/// go to PostgreSQL directly.
/// </summary>
public sealed class ToxiproxyFixture : IAsyncLifetime
{
    private const ushort ControlPort = 8474;
    private const ushort ProxyPort = 8666;
    private const string ProxyPath = "proxies/postgres";

    private readonly PostgresFixture _postgres;
    private ToxiproxyContainer? _container;

    public ToxiproxyFixture(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    public string ConnectionString => ThroughProxy(_postgres.ConnectionString);

    public string PlatformConnectionString => ThroughProxy(_postgres.PlatformConnectionString);

    private ToxiproxyContainer Container => _container ?? throw new InvalidOperationException("Docker is not available.");

    public async Task InitializeAsync()
    {
        if (!DockerAvailability.IsAvailable)
        {
            return;
        }

        _container = new ToxiproxyBuilder("ghcr.io/shopify/toxiproxy:2.12.0")
            .WithNetwork(_postgres.Network)
            .WithPortBinding(ProxyPort, assignRandomHostPort: true)
            .Build();
        await _container.StartAsync();

        await PostAsync("proxies", new { name = "postgres", listen = $"0.0.0.0:{ProxyPort}", upstream = PostgresFixture.NetworkAlias + ":5432", enabled = true });
    }

    /// <summary>Closes every connection and refuses new ones, as when PostgreSQL stops.</summary>
    public Task CutAsync() => PostAsync(ProxyPath, new { enabled = false });

    /// <summary>
    /// PostgreSQL still receives and runs each statement, but its answers are lost. The connection closes after a moment.
    /// </summary>
    public Task LoseAnswersAsync() =>
        PostAsync(ProxyPath + "/toxics", new { name = "lose_answers", type = "timeout", stream = "downstream", attributes = new { timeout = 500 } });

    /// <summary>Repairs the network.</summary>
    public async Task RestoreAsync()
    {
        await PostAsync("reset", new { });

        // The pool still holds the broken connections. A test of a retry starts with new ones.
        NpgsqlConnection.ClearAllPools();
    }

    public async Task DisposeAsync()
    {
        if (_container is not null)
        {
            await _container.DisposeAsync();
        }
    }

    private async Task PostAsync(string path, object body)
    {
        using var control = new HttpClient { BaseAddress = new Uri($"http://{Container.Hostname}:{Container.GetMappedPublicPort(ControlPort)}/") };
        using var response = await control.PostAsJsonAsync(path, body);
        response.EnsureSuccessStatusCode();
    }

    private string ThroughProxy(string connectionString) =>
        new NpgsqlConnectionStringBuilder(connectionString)
        {
            Host = Container.Hostname,
            Port = Container.GetMappedPublicPort(ProxyPort),
        }.ConnectionString;
}
