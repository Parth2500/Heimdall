using Heimdall.Domain.Clients;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Tokens;
using Heimdall.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Heimdall.Infrastructure.Persistence.Configurations;

internal sealed class TokenFamilyConfiguration : IEntityTypeConfiguration<TokenFamily>
{
    public void Configure(EntityTypeBuilder<TokenFamily> builder)
    {
        builder.ToTable("token_families", t =>
        {
            t.HasCheckConstraint(
                "ck_token_families_revoked_reason",
                "revoked_reason IS NULL OR revoked_reason IN ('reuse_detected', 'user_logout', 'admin', 'user_disabled', 'consent_removed', 'password_reset', 'password_change')");
            t.HasCheckConstraint("ck_token_families_idle", "idle_expires_at <= absolute_expires_at");
            t.HasCheckConstraint("ck_token_families_dpop_key", "dpop_key_thumbprint IS NULL OR length(dpop_key_thumbprint) = 43");
            t.HasCheckConstraint("ck_token_families_sid", "sid IS NULL OR length(sid) = 22");
        });

        builder.HasKey(f => f.Id);
        builder.Property(f => f.Id).ValueGeneratedNever();

        // The target of the composite foreign key from refresh_tokens: a token and its family share a tenant.
        builder.HasAlternateKey(f => new { f.TenantId, f.Id });

        builder.HasOne<Tenant>().WithMany().HasForeignKey(f => f.TenantId).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne<Client>().WithMany().HasForeignKey(f => f.ClientPk).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne<User>().WithMany().HasForeignKey(f => f.UserId).OnDelete(DeleteBehavior.Restrict);

        // An audit reference only, with no foreign key (docs/schema-design.md, "Purge job").
        builder.Property(f => f.SourceCodeId);
        builder.Property(f => f.Scope).HasMaxLength(1024).IsRequired();
        builder.Property(f => f.CreatedAt);
        builder.Property(f => f.AbsoluteExpiresAt);
        builder.Property(f => f.IdleExpiresAt);
        builder.Property(f => f.DpopKeyThumbprint).HasMaxLength(43);
        builder.Property(f => f.RevokedAt);
        builder.Property(f => f.RevocationReason)
            .HasColumnName("revoked_reason")
            .HasConversion(new SnakeCaseEnumConverter<FamilyRevocationReason>())
            .HasMaxLength(32);

        // D29, D33: a sign-out revokes every family of its session. No foreign key: the session row is purged first.
        builder.Property(f => f.Sid).HasMaxLength(22).IsFixedLength();
        builder.HasIndex(f => new { f.TenantId, f.Sid }).HasFilter("sid IS NOT NULL");

        // Revoke all families of a user or a client.
        builder.HasIndex(f => f.UserId);
        builder.HasIndex(f => f.ClientPk);

        // The purge job finds ended families by these columns.
        builder.HasIndex(f => f.IdleExpiresAt);
        builder.HasIndex(f => f.RevokedAt).HasFilter("revoked_at IS NOT NULL");
    }
}
