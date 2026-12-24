using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Heimdall.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddCredentialChange : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_token_families_revoked_reason",
                table: "token_families");

            migrationBuilder.DropCheckConstraint(
                name: "ck_email_outbox_template",
                table: "email_outbox");

            migrationBuilder.DropCheckConstraint(
                name: "ck_email_challenges_purpose",
                table: "email_challenges");

            migrationBuilder.AlterColumn<Guid>(
                name: "request_id",
                table: "email_challenges",
                type: "uuid",
                nullable: true,
                oldClrType: typeof(Guid),
                oldType: "uuid");

            migrationBuilder.AddColumn<byte[]>(
                name: "session_hash",
                table: "email_challenges",
                type: "bytea",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddCheckConstraint(
                name: "ck_token_families_revoked_reason",
                table: "token_families",
                sql: "revoked_reason IS NULL OR revoked_reason IN ('reuse_detected', 'user_logout', 'admin', 'user_disabled', 'consent_removed', 'password_reset', 'password_change')");

            migrationBuilder.AddCheckConstraint(
                name: "ck_email_outbox_template",
                table: "email_outbox",
                sql: "template BETWEEN 1 AND 11");

            migrationBuilder.AddCheckConstraint(
                name: "ck_email_challenges_purpose",
                table: "email_challenges",
                sql: "purpose IN ('sign_up', 'reset', 'email_change')");

            migrationBuilder.AddCheckConstraint(
                name: "ck_email_challenges_request",
                table: "email_challenges",
                sql: "(purpose = 'email_change') = (request_id IS NULL)");

            migrationBuilder.AddCheckConstraint(
                name: "ck_email_challenges_session",
                table: "email_challenges",
                sql: "(purpose = 'email_change') = (session_hash IS NOT NULL)");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_token_families_revoked_reason",
                table: "token_families");

            migrationBuilder.DropCheckConstraint(
                name: "ck_email_outbox_template",
                table: "email_outbox");

            migrationBuilder.DropCheckConstraint(
                name: "ck_email_challenges_purpose",
                table: "email_challenges");

            migrationBuilder.DropCheckConstraint(
                name: "ck_email_challenges_request",
                table: "email_challenges");

            migrationBuilder.DropCheckConstraint(
                name: "ck_email_challenges_session",
                table: "email_challenges");

            migrationBuilder.DropColumn(
                name: "session_hash",
                table: "email_challenges");

            migrationBuilder.AlterColumn<Guid>(
                name: "request_id",
                table: "email_challenges",
                type: "uuid",
                nullable: false,
                defaultValue: new Guid("00000000-0000-0000-0000-000000000000"),
                oldClrType: typeof(Guid),
                oldType: "uuid",
                oldNullable: true);

            migrationBuilder.AddCheckConstraint(
                name: "ck_token_families_revoked_reason",
                table: "token_families",
                sql: "revoked_reason IS NULL OR revoked_reason IN ('reuse_detected', 'user_logout', 'admin', 'user_disabled', 'consent_removed', 'password_reset')");

            migrationBuilder.AddCheckConstraint(
                name: "ck_email_outbox_template",
                table: "email_outbox",
                sql: "template BETWEEN 1 AND 7");

            migrationBuilder.AddCheckConstraint(
                name: "ck_email_challenges_purpose",
                table: "email_challenges",
                sql: "purpose IN ('sign_up', 'reset')");
        }
    }
}
