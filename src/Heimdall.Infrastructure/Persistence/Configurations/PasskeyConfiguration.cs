using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Heimdall.Infrastructure.Persistence.Configurations;

internal sealed class PasskeyConfiguration : IEntityTypeConfiguration<Passkey>
{
    public void Configure(EntityTypeBuilder<Passkey> builder)
    {
        builder.ToTable("passkeys", t =>
        {
            t.HasCheckConstraint("ck_passkeys_credential_id", $"length(credential_id) BETWEEN 1 AND {Passkey.MaxCredentialIdLength}");
            t.HasCheckConstraint("ck_passkeys_sign_count", "sign_count >= 0");
        });

        builder.HasKey(p => p.Id);
        builder.Property(p => p.Id).ValueGeneratedNever();
        builder.HasOne<Tenant>().WithMany().HasForeignKey(p => p.TenantId).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne<User>().WithMany().HasForeignKey(p => p.UserId).OnDelete(DeleteBehavior.Restrict);

        builder.Property(p => p.CredentialId).IsRequired();
        builder.Property(p => p.PublicKey).IsRequired();
        builder.Property(p => p.SignCount);
        builder.Property(p => p.Aaguid);
        builder.Property(p => p.Name).HasMaxLength(Passkey.MaxNameLength).IsRequired();
        builder.Property(p => p.BackupEligible);
        builder.Property(p => p.BackedUp);
        builder.Property(p => p.CreatedAt);
        builder.Property(p => p.LastUsedAt);

        // The sign-in finds the passkey by its credential ID. One ID names one passkey in the tenant.
        builder.HasIndex(p => new { p.TenantId, p.CredentialId }).IsUnique();
        builder.HasIndex(p => new { p.TenantId, p.UserId });
    }
}
