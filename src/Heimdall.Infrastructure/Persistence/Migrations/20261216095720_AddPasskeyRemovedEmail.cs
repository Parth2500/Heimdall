using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Heimdall.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddPasskeyRemovedEmail : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_email_outbox_template",
                table: "email_outbox");

            migrationBuilder.AddCheckConstraint(
                name: "ck_email_outbox_template",
                table: "email_outbox",
                sql: "template BETWEEN 1 AND 7");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_email_outbox_template",
                table: "email_outbox");

            migrationBuilder.AddCheckConstraint(
                name: "ck_email_outbox_template",
                table: "email_outbox",
                sql: "template BETWEEN 1 AND 6");
        }
    }
}
