using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Heimdall.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddConsents : Migration
    {
        /// <summary>The copy of D72. Public, so a test can run it on rows that it makes.</summary>
        public const string BackfillSql =
            """
                INSERT INTO consents (id, tenant_id, user_id, client_pk, scopes, granted_at, revoked_at)
                SELECT gen_random_uuid(), f.tenant_id, f.user_id, f.client_pk,
                       (SELECT array_agg(DISTINCT s ORDER BY s) FROM unnest(string_to_array(string_agg(f.scope, ' '), ' ')) AS s WHERE s <> ''),
                       min(f.created_at), NULL
                FROM   token_families AS f
                JOIN   clients AS c ON c.tenant_id = f.tenant_id AND c.id = f.client_pk
                WHERE  c.require_consent AND f.revoked_at IS NULL AND f.absolute_expires_at > now()
                GROUP  BY f.tenant_id, f.user_id, f.client_pk
                HAVING string_agg(f.scope, ' ') ~ '[^ ]'
                ON CONFLICT DO NOTHING;
            """;

        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "consents",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    client_pk = table.Column<Guid>(type: "uuid", nullable: false),
                    scopes = table.Column<string[]>(type: "text[]", nullable: false),
                    granted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    revoked_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_consents", x => x.id);
                    table.CheckConstraint("ck_consents_scopes", "cardinality(scopes) > 0");
                    table.ForeignKey(
                        name: "fk_consents_clients_client_pk",
                        column: x => x.client_pk,
                        principalTable: "clients",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "fk_consents_tenants_tenant_id",
                        column: x => x.tenant_id,
                        principalTable: "tenants",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "fk_consents_users_user_id",
                        column: x => x.user_id,
                        principalTable: "users",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "ix_consents_client_pk",
                table: "consents",
                column: "client_pk");

            migrationBuilder.CreateIndex(
                name: "ix_consents_tenant_id_user_id_client_pk",
                table: "consents",
                columns: new[] { "tenant_id", "user_id", "client_pk" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_consents_user_id",
                table: "consents",
                column: "user_id");

            // A tenant-owned table: the same grants and row-level security as the others.
            migrationBuilder.Sql("GRANT SELECT, INSERT, UPDATE, DELETE ON consents TO heimdall_app, heimdall_platform;");
            migrationBuilder.Sql("ALTER TABLE consents ENABLE ROW LEVEL SECURITY;");
            migrationBuilder.Sql("ALTER TABLE consents FORCE ROW LEVEL SECURITY;");
            migrationBuilder.Sql(
                "CREATE POLICY tenant_isolation ON consents " +
                "USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid) " +
                "WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);");
            migrationBuilder.Sql("CREATE POLICY platform_access ON consents TO heimdall_platform USING (true) WITH CHECK (true);");

            // D72: one consent for each user and client with an active family of a client that requires consent. The scopes
            // are the union of the scopes of those families. Without this, an app that the user approved before this change
            // could not be seen or removed. The migration runs as the owner, so row-level security does not apply to it.
            migrationBuilder.Sql(BackfillSql);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "consents");
        }
    }
}
