using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Heimdall.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddRegistration : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "email_verified_at",
                table: "users",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "name",
                table: "users",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "registration_open",
                table: "tenants",
                type: "boolean",
                nullable: false,
                defaultValue: true);

            migrationBuilder.CreateTable(
                name: "email_challenges",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    purpose = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    email_normalized = table.Column<string>(type: "character varying(320)", maxLength: 320, nullable: false),
                    name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    code_hmac = table.Column<byte[]>(type: "bytea", nullable: false),
                    cookie_hash = table.Column<byte[]>(type: "bytea", nullable: false),
                    request_id = table.Column<Guid>(type: "uuid", nullable: false),
                    attempts = table.Column<int>(type: "integer", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    verified_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_email_challenges", x => x.id);
                    table.CheckConstraint("ck_email_challenges_attempts", "attempts >= 0 AND attempts <= 5");
                    table.CheckConstraint("ck_email_challenges_code_hmac", "length(code_hmac) = 32");
                    table.CheckConstraint("ck_email_challenges_name", "(purpose = 'sign_up') = (name IS NOT NULL)");
                    table.CheckConstraint("ck_email_challenges_purpose", "purpose IN ('sign_up', 'reset')");
                    table.ForeignKey(
                        name: "fk_email_challenges_tenants_tenant_id",
                        column: x => x.tenant_id,
                        principalTable: "tenants",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "ix_email_challenges_expires_at",
                table: "email_challenges",
                column: "expires_at");

            migrationBuilder.CreateIndex(
                name: "ix_email_challenges_tenant_id_cookie_hash",
                table: "email_challenges",
                columns: new[] { "tenant_id", "cookie_hash" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_email_challenges_tenant_id_email_normalized_created_at",
                table: "email_challenges",
                columns: new[] { "tenant_id", "email_normalized", "created_at" });

            // A tenant-owned table: the same grants and row-level security as the others (EnableRowLevelSecurity).
            migrationBuilder.Sql("GRANT SELECT, INSERT, UPDATE, DELETE ON email_challenges TO heimdall_app, heimdall_platform;");
            migrationBuilder.Sql("ALTER TABLE email_challenges ENABLE ROW LEVEL SECURITY;");
            migrationBuilder.Sql("ALTER TABLE email_challenges FORCE ROW LEVEL SECURITY;");
            migrationBuilder.Sql(
                "CREATE POLICY tenant_isolation ON email_challenges " +
                "USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid) " +
                "WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);");
            migrationBuilder.Sql("CREATE POLICY platform_access ON email_challenges TO heimdall_platform USING (true) WITH CHECK (true);");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "email_challenges");

            migrationBuilder.DropColumn(
                name: "email_verified_at",
                table: "users");

            migrationBuilder.DropColumn(
                name: "name",
                table: "users");

            migrationBuilder.DropColumn(
                name: "registration_open",
                table: "tenants");
        }
    }
}
