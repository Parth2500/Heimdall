using Heimdall.Domain.Tenants;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Heimdall.Infrastructure.Persistence.Configurations;

internal sealed class EmailOutboxConfiguration : IEntityTypeConfiguration<EmailOutboxRecord>
{
    public void Configure(EntityTypeBuilder<EmailOutboxRecord> builder)
    {
        builder.ToTable("email_outbox", t =>
        {
            t.HasCheckConstraint("ck_email_outbox_attempts", "attempts >= 0");
            t.HasCheckConstraint("ck_email_outbox_template", "template BETWEEN 1 AND 11");
        });

        builder.HasKey(r => r.Id);
        builder.Property(r => r.Id).ValueGeneratedNever();
        builder.HasOne<Tenant>().WithMany().HasForeignKey(r => r.TenantId).OnDelete(DeleteBehavior.Restrict);

        // 254 characters is the longest email address (RFC 5321, section 4.5.3.1.3).
        builder.Property(r => r.Recipient).HasMaxLength(254).IsRequired();
        builder.Property(r => r.Template);
        builder.Property(r => r.ProtectedValues).IsRequired();
        builder.Property(r => r.CreatedAt);
        builder.Property(r => r.Attempts);
        builder.Property(r => r.NextAttemptAt);

        // The delivery job takes the due rows by this column.
        builder.HasIndex(r => r.NextAttemptAt);
        builder.HasIndex(r => r.TenantId);
    }
}
