using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Heimdall.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ResetRevocationReason : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_token_families_revoked_reason",
                table: "token_families");

            migrationBuilder.AddCheckConstraint(
                name: "ck_token_families_revoked_reason",
                table: "token_families",
                sql: "revoked_reason IS NULL OR revoked_reason IN ('reuse_detected', 'user_logout', 'admin', 'user_disabled', 'consent_removed', 'password_reset')");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_token_families_revoked_reason",
                table: "token_families");

            migrationBuilder.AddCheckConstraint(
                name: "ck_token_families_revoked_reason",
                table: "token_families",
                sql: "revoked_reason IS NULL OR revoked_reason IN ('reuse_detected', 'user_logout', 'admin', 'user_disabled', 'consent_removed')");
        }
    }
}
