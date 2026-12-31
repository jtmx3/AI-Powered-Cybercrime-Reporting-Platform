using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ACCP.Infrastructure.Data.Migrations
{
    /// <summary>
    /// Folds SQL Server security hardening from SSMS_Security_Hardening.sql directly into
    /// EF Core migrations (guarded by IsSqlServer() so SQLite tests remain unaffected):
    /// 1. Widens AES-256-GCM encrypted text columns to NVARCHAR(MAX) without data loss.
    /// 2. Installs dbo.TR_AuditLogs_PreventTampering to block UPDATE/DELETE on dbo.AuditLogs.
    /// </summary>
    public partial class ApplySqlServerSecurityHardening : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            if (!migrationBuilder.IsSqlServer())
            {
                return;
            }

            migrationBuilder.Sql(
                """
                IF EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('dbo.CyberCases') AND name = 'Title')
                    ALTER TABLE dbo.CyberCases ALTER COLUMN [Title] NVARCHAR(MAX) NOT NULL;

                IF EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('dbo.CyberCases') AND name = 'Description')
                    ALTER TABLE dbo.CyberCases ALTER COLUMN [Description] NVARCHAR(MAX) NOT NULL;

                IF EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('dbo.CyberCases') AND name = 'DisclosedReporterName')
                    ALTER TABLE dbo.CyberCases ALTER COLUMN [DisclosedReporterName] NVARCHAR(MAX) NULL;

                IF EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('dbo.CyberCases') AND name = 'DisclosedReporterEmail')
                    ALTER TABLE dbo.CyberCases ALTER COLUMN [DisclosedReporterEmail] NVARCHAR(MAX) NULL;

                IF EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('dbo.CaseMessages') AND name = 'Content')
                    ALTER TABLE dbo.CaseMessages ALTER COLUMN [Content] NVARCHAR(MAX) NOT NULL;

                IF EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('dbo.CaseNotes') AND name = 'Content')
                    ALTER TABLE dbo.CaseNotes ALTER COLUMN [Content] NVARCHAR(MAX) NOT NULL;

                IF EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('dbo.IntakeRiskAssessments') AND name = 'Summary')
                    ALTER TABLE dbo.IntakeRiskAssessments ALTER COLUMN [Summary] NVARCHAR(MAX) NOT NULL;

                IF EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('dbo.IntakeRiskAssessments') AND name = 'RiskExplanation')
                    ALTER TABLE dbo.IntakeRiskAssessments ALTER COLUMN [RiskExplanation] NVARCHAR(MAX) NOT NULL;
                """);

            migrationBuilder.Sql(
                """
                IF OBJECT_ID('dbo.TR_AuditLogs_PreventTampering', 'TR') IS NOT NULL
                    DROP TRIGGER dbo.TR_AuditLogs_PreventTampering;
                """);

            migrationBuilder.Sql(
                """
                CREATE TRIGGER dbo.TR_AuditLogs_PreventTampering
                ON dbo.AuditLogs
                INSTEAD OF UPDATE, DELETE
                AS
                BEGIN
                    SET NOCOUNT ON;
                    RAISERROR (N'سجل التدقيق الأمني (AuditLogs) محمي للقراءة والإضافة فقط؛ يُمنع تعديل أو حذف السجلات.', 16, 1);
                    ROLLBACK TRANSACTION;
                END;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            if (!migrationBuilder.IsSqlServer())
            {
                return;
            }

            migrationBuilder.Sql(
                """
                IF OBJECT_ID('dbo.TR_AuditLogs_PreventTampering', 'TR') IS NOT NULL
                    DROP TRIGGER dbo.TR_AuditLogs_PreventTampering;
                """);
        }
    }
}
