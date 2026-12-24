using Heimdall.Domain.Tenants;
using Heimdall.Domain.Tokens;
using Heimdall.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Heimdall.Infrastructure.Persistence.Configurations;

internal sealed class EmailChallengeConfiguration : IEntityTypeConfiguration<EmailChallenge>
{
    public void Configure(EntityTypeBuilder<EmailChallenge> builder)
    {
        builder.ToTable("email_challenges", t =>
        {
            t.HasCheckConstraint("ck_email_challenges_purpose", "purpose IN ('sign_up', 'reset', 'email_change')");
            t.HasCheckConstraint("ck_email_challenges_attempts", $"attempts >= 0 AND attempts <= {EmailChallenge.MaxAttempts}");
            t.HasCheckConstraint("ck_email_challenges_code_hmac", $"length(code_hmac) = {EmailChallenge.CodeHmacLength}");
            t.HasCheckConstraint("ck_email_challenges_name", "(purpose = 'sign_up') = (name IS NOT NULL)");
            t.HasCheckConstraint("ck_email_challenges_session", "(purpose = 'email_change') = (session_hash IS NOT NULL)");
            t.HasCheckConstraint("ck_email_challenges_request", "(purpose = 'email_change') = (request_id IS NULL)");
        });

        builder.HasKey(c => c.Id);
        builder.Property(c => c.Id).ValueGeneratedNever();
        builder.HasOne<Tenant>().WithMany().HasForeignKey(c => c.TenantId).OnDelete(DeleteBehavior.Restrict);

        builder.Property(c => c.Purpose).HasConversion(new SnakeCaseEnumConverter<EmailChallengePurpose>()).HasMaxLength(16);
        builder.Property(c => c.EmailNormalized).HasMaxLength(320).IsRequired();
        builder.Property(c => c.Name).HasMaxLength(User.MaxNameLength);
        builder.Property(c => c.CodeHmac).IsRequired();
        builder.Property(c => c.CookieHash).HasConversion(Converters.Hash);
        builder.Property(c => c.RequestId);
        builder.Property(c => c.SessionHash).HasConversion(Converters.Hash).HasMaxLength(32);
        builder.Property(c => c.Attempts);
        builder.Property(c => c.CreatedAt);
        builder.Property(c => c.ExpiresAt);
        builder.Property(c => c.VerifiedAt);

        // The cookie lookup of the code and password steps. A hash is unique in practice (256 random bits).
        builder.HasIndex(c => new { c.TenantId, c.CookieHash }).IsUnique();

        // The mail limits of one address (D61) count by address and time. The purge job removes by expiry.
        builder.HasIndex(c => new { c.TenantId, c.EmailNormalized, c.CreatedAt });
        builder.HasIndex(c => c.ExpiresAt);
    }
}
