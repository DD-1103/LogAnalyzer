using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace LogAnalyzer.Web.Migrations
{
    /// <inheritdoc />
    public partial class DetectionV2 : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Channel",
                table: "LogEvents",
                type: "nvarchar(128)",
                maxLength: 128,
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "EventId",
                table: "LogEvents",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Fields",
                table: "LogEvents",
                type: "nvarchar(max)",
                maxLength: 16000,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Provider",
                table: "LogEvents",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "UserName",
                table: "LogEvents",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Author",
                table: "DetectionRules",
                type: "nvarchar(300)",
                maxLength: 300,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Definition",
                table: "DetectionRules",
                type: "nvarchar(max)",
                maxLength: 65536,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ExternalId",
                table: "DetectionRules",
                type: "nvarchar(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Origin",
                table: "DetectionRules",
                type: "nvarchar(20)",
                maxLength: 20,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ReferenceUrl",
                table: "DetectionRules",
                type: "nvarchar(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Technique",
                table: "DetectionRules",
                type: "nvarchar(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "IncidentId",
                table: "Alerts",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Outcome",
                table: "Alerts",
                type: "nvarchar(20)",
                maxLength: 20,
                nullable: false,
                defaultValue: "Unknown");

            migrationBuilder.AddColumn<string>(
                name: "OutcomeNote",
                table: "Alerts",
                type: "nvarchar(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RuleAuthor",
                table: "Alerts",
                type: "nvarchar(300)",
                maxLength: 300,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Tactic",
                table: "Alerts",
                type: "nvarchar(60)",
                maxLength: 60,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Technique",
                table: "Alerts",
                type: "nvarchar(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "Incidents",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Title = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: false),
                    Entity = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
                    EntityKind = table.Column<string>(type: "nvarchar(10)", maxLength: 10, nullable: false),
                    Severity = table.Column<string>(type: "nvarchar(20)", maxLength: 20, nullable: false),
                    Status = table.Column<string>(type: "nvarchar(20)", maxLength: 20, nullable: false),
                    RiskScore = table.Column<int>(type: "int", nullable: false),
                    Tactics = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: true),
                    Techniques = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: true),
                    AlertCount = table.Column<int>(type: "int", nullable: false),
                    FirstSeen = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    LastSeen = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    Summary = table.Column<string>(type: "nvarchar(4000)", maxLength: 4000, nullable: true),
                    Notes = table.Column<string>(type: "nvarchar(4000)", maxLength: 4000, nullable: true),
                    AssignedToId = table.Column<string>(type: "nvarchar(450)", nullable: true),
                    CreatedAt = table.Column<DateTime>(type: "datetime2", nullable: false),
                    UpdatedAt = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Incidents", x => x.Id);
                    table.ForeignKey(
                        name: "FK_Incidents_AspNetUsers_AssignedToId",
                        column: x => x.AssignedToId,
                        principalTable: "AspNetUsers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateTable(
                name: "SeededRules",
                columns: table => new
                {
                    Name = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: false),
                    SeededAt = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SeededRules", x => x.Name);
                });

            migrationBuilder.CreateIndex(
                name: "IX_Alerts_IncidentId",
                table: "Alerts",
                column: "IncidentId");

            migrationBuilder.CreateIndex(
                name: "IX_Incidents_AssignedToId",
                table: "Incidents",
                column: "AssignedToId");

            migrationBuilder.CreateIndex(
                name: "IX_Incidents_Entity",
                table: "Incidents",
                column: "Entity");

            migrationBuilder.CreateIndex(
                name: "IX_Incidents_RiskScore",
                table: "Incidents",
                column: "RiskScore");

            migrationBuilder.CreateIndex(
                name: "IX_Incidents_Status",
                table: "Incidents",
                column: "Status");

            migrationBuilder.AddForeignKey(
                name: "FK_Alerts_Incidents_IncidentId",
                table: "Alerts",
                column: "IncidentId",
                principalTable: "Incidents",
                principalColumn: "Id",
                onDelete: ReferentialAction.SetNull);

            // Existing rules count as seeded. On a database that already had default rules, the defaults of the
            // previous version count as seeded too (also the ones an admin deleted, so they do not come back).
            // On a new database only the anomaly rule exists here, so DbSeeder adds every default at the first start.
            migrationBuilder.Sql("""
                INSERT INTO SeededRules (Name, SeededAt) SELECT Name, SYSUTCDATETIME() FROM DetectionRules;
                IF EXISTS (SELECT 1 FROM DetectionRules WHERE Kind <> 'Anomaly')
                    INSERT INTO SeededRules (Name, SeededAt)
                    SELECT v.Name, SYSUTCDATETIME()
                    FROM (VALUES (N'SQL injection signatures'), (N'XSS signatures'), (N'Path traversal / LFI'),
                                 (N'Known scanner user agents'), (N'Login brute force'), (N'Directory enumeration'),
                                 (N'Port scan'), (N'Network sweep'), (N'Brute force on remote-access services'),
                                 (N'Flood of blocked connections'), (N'Intrusion prevention / threat event'),
                                 (N'Connection to backdoor / C2 port'), (N'Repeated failed logins on the firewall / VPN')) v(Name)
                    WHERE NOT EXISTS (SELECT 1 FROM SeededRules s WHERE s.Name = v.Name);
                UPDATE DetectionRules SET Origin = CASE WHEN Kind = 'Anomaly' OR Name IN (
                        N'SQL injection signatures', N'XSS signatures', N'Path traversal / LFI', N'Known scanner user agents',
                        N'Login brute force', N'Directory enumeration', N'Port scan', N'Network sweep',
                        N'Brute force on remote-access services', N'Flood of blocked connections',
                        N'Intrusion prevention / threat event', N'Connection to backdoor / C2 port',
                        N'Repeated failed logins on the firewall / VPN') THEN 'builtin' ELSE 'user' END
                WHERE Origin IS NULL;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_Alerts_Incidents_IncidentId",
                table: "Alerts");

            migrationBuilder.DropTable(
                name: "Incidents");

            migrationBuilder.DropTable(
                name: "SeededRules");

            migrationBuilder.DropIndex(
                name: "IX_Alerts_IncidentId",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "Channel",
                table: "LogEvents");

            migrationBuilder.DropColumn(
                name: "EventId",
                table: "LogEvents");

            migrationBuilder.DropColumn(
                name: "Fields",
                table: "LogEvents");

            migrationBuilder.DropColumn(
                name: "Provider",
                table: "LogEvents");

            migrationBuilder.DropColumn(
                name: "UserName",
                table: "LogEvents");

            migrationBuilder.DropColumn(
                name: "Author",
                table: "DetectionRules");

            migrationBuilder.DropColumn(
                name: "Definition",
                table: "DetectionRules");

            migrationBuilder.DropColumn(
                name: "ExternalId",
                table: "DetectionRules");

            migrationBuilder.DropColumn(
                name: "Origin",
                table: "DetectionRules");

            migrationBuilder.DropColumn(
                name: "ReferenceUrl",
                table: "DetectionRules");

            migrationBuilder.DropColumn(
                name: "Technique",
                table: "DetectionRules");

            migrationBuilder.DropColumn(
                name: "IncidentId",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "Outcome",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "OutcomeNote",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "RuleAuthor",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "Tactic",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "Technique",
                table: "Alerts");
        }
    }
}
