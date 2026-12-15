using Heimdall.Application.Consents;
using Heimdall.Domain.Consents;

namespace Heimdall.UnitTests.Application;

/// <summary>A test fake. It keeps consents in memory.</summary>
internal sealed class InMemoryConsentStore : IConsentStore
{
    public List<Consent> Consents { get; } = [];

    public Task<Consent?> FindAsync(Guid tenantId, Guid userId, Guid clientPk, CancellationToken cancellationToken) =>
        Task.FromResult(Consents.SingleOrDefault(c => c.TenantId == tenantId && c.UserId == userId && c.ClientPk == clientPk));

    public Task<IReadOnlyList<Consent>> ListActiveAsync(Guid tenantId, IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<Consent>>([.. Consents.Where(c => c.TenantId == tenantId && userIds.Contains(c.UserId) && c.RevokedAt is null).OrderByDescending(c => c.GrantedAt)]);

    public void Add(Consent consent) => Consents.Add(consent);

    public ConsentRevocation NextRevocation { get; set; } = ConsentRevocation.None;

    public Task<ConsentRevocation> RevokeAsync(Guid tenantId, Guid userId, Guid clientPk, DateTimeOffset now, CancellationToken cancellationToken) =>
        Task.FromResult(NextRevocation);

    public Task SaveChangesAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
