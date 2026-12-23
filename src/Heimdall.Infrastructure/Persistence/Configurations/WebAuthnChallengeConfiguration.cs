using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Heimdall.Infrastructure.Persistence.Configurations;

internal sealed class WebAuthnChallengeConfiguration : IEntityTypeConfiguration<WebAuthnChallenge>
{
    public void Configure(EntityTypeBuilder<WebAuthnChallenge> builder)
    {
        builder.ToTable("webauthn_challenges", t =>
        {
            t.HasCheckConstraint("ck_webauthn_challenges_purpose", "purpose IN ('registration', 'sign_in')");
            t.HasCheckConstraint("ck_webauthn_challenges_challenge", $"length(challenge) = {WebAuthnChallenge.ChallengeLength}");
            t.HasCheckConstraint("ck_webauthn_challenges_session", "(purpose = 'registration') = (session_hash IS NOT NULL)");
        });

        builder.HasKey(c => c.IdHash);
        builder.Property(c => c.IdHash).HasConversion(Converters.Hash).HasMaxLength(32).ValueGeneratedNever();
        builder.HasOne<Tenant>().WithMany().HasForeignKey(c => c.TenantId).OnDelete(DeleteBehavior.Restrict);

        builder.Property(c => c.Purpose).HasConversion(new SnakeCaseEnumConverter<WebAuthnPurpose>()).HasMaxLength(16);
        builder.Property(c => c.Challenge).IsRequired();
        builder.Property(c => c.SessionHash).HasConversion(Converters.Hash).HasMaxLength(32);
        builder.Property(c => c.ExpiresAt);

        // The purge job removes by expiry.
        builder.HasIndex(c => c.ExpiresAt);
    }
}
