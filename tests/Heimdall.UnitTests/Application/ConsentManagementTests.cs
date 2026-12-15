using System.Net;
using Heimdall.Application.Common;
using Heimdall.Application.Consents;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Tenants;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Application;

public class ConsentManagementTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);

    private readonly Tenant _tenant = Tenant.Create(Guid.CreateVersion7(), "acme.example.com", "Acme", TenantSettings.Default, Now);
    private readonly InMemoryConsentStore _consents = new();
    private readonly RecordingAuditLog _audit = new();
    private readonly ConsentManagement _service;
    private readonly Guid _user = Guid.CreateVersion7();
    private readonly Guid _client = Guid.CreateVersion7();

    public ConsentManagementTests()
    {
        _service = new ConsentManagement(_consents, _audit, new FakeTimeProvider(Now));
    }

    private Task<bool> Revoke() =>
        _service.RevokeAsync(new RequestContext(_tenant, "https://acme.example.com", "corr-1", IPAddress.Parse("203.0.113.7")), _user, _client, "huginn", CancellationToken.None);

    [Fact]
    public async Task A_revocation_is_audited_with_the_client_and_the_counts()
    {
        _consents.NextRevocation = new ConsentRevocation(true, 2, 1);

        Assert.True(await Revoke());

        var audit = Assert.Single(_audit.Events);
        Assert.Equal(AuditEventTypes.ConsentRevoked, audit.Type);
        Assert.Equal(_user, audit.ActorUserId);
        Assert.Equal(_client, audit.ClientPk);
        Assert.Equal("huginn", audit.Data["client_id"]);
        Assert.Equal("2", audit.Data["families_revoked"]);
        Assert.Equal("1", audit.Data["codes_deleted"]);
    }

    [Fact]
    public async Task No_active_consent_means_no_change_and_no_audit_event()
    {
        Assert.False(await Revoke());
        Assert.Empty(_audit.Events);
    }
}
