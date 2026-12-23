using Heimdall.Domain.Clients;
using Heimdall.Domain.Consents;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Heimdall.Infrastructure.Persistence.Configurations;

internal sealed class ConsentConfiguration : IEntityTypeConfiguration<Consent>
{
    public void Configure(EntityTypeBuilder<Consent> builder)
    {
        builder.ToTable("consents", t => t.HasCheckConstraint("ck_consents_scopes", "cardinality(scopes) > 0"));

        builder.HasKey(c => c.Id);
        builder.Property(c => c.Id).ValueGeneratedNever();
        builder.HasOne<Tenant>().WithMany().HasForeignKey(c => c.TenantId).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne<User>().WithMany().HasForeignKey(c => c.UserId).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne<Client>().WithMany().HasForeignKey(c => c.ClientPk).OnDelete(DeleteBehavior.Restrict);

        builder.PrimitiveCollection(c => c.Scopes)
            .HasColumnName("scopes")
            .HasField("_scopes")
            .UsePropertyAccessMode(PropertyAccessMode.Field);
        builder.Property(c => c.GrantedAt);
        builder.Property(c => c.RevokedAt);

        // D68: one row for each tenant, user, and client. The lookup of /authorize uses this key (D69).
        builder.HasIndex(c => new { c.TenantId, c.UserId, c.ClientPk }).IsUnique();
    }
}
