using LogAnalyzer.Web.Data;
using LogAnalyzer.Web.Models;
using LogAnalyzer.Web.Services;
using LogAnalyzer.Web.Services.Correlation;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace LogAnalyzer.Tests;

/// <summary>Attack outcome and incidents.</summary>
public class CorrelationTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 10, 10, 0, 0, TimeSpan.Zero);

    private static AttackOutcome Web(AttackType type, params (int Status, int Count)[] s) =>
        OutcomeAnalyzer.Decide(LogSource.WebAccess, type, new EvidenceSummary { Statuses = s.ToDictionary(x => x.Status, x => x.Count) }).Outcome;

    [Fact]
    public void Web_outcomes()
    {
        Assert.Equal(AttackOutcome.Blocked, Web(AttackType.SqlInjection, (403, 5), (404, 2)));
        Assert.Equal(AttackOutcome.Attempted, Web(AttackType.SqlInjection, (200, 5)));
        Assert.Equal(AttackOutcome.PossiblySuccessful, Web(AttackType.SqlInjection, (200, 5), (500, 1)));
        Assert.Equal(AttackOutcome.Attempted, Web(AttackType.Scanner, (500, 1), (200, 1)));
        Assert.Equal(AttackOutcome.PossiblySuccessful, Web(AttackType.SensitiveFileAccess, (404, 20), (200, 1)));
        Assert.Equal(AttackOutcome.Blocked, Web(AttackType.BruteForce, (401, 40)));
        Assert.Equal(AttackOutcome.Attempted, Web(AttackType.BruteForce, (200, 40)));
        Assert.Equal(AttackOutcome.Successful, Web(AttackType.BruteForce, (401, 40), (302, 1)));
        Assert.Equal(AttackOutcome.Successful, Web(AttackType.BruteForce, (200, 40), (302, 1)));
        Assert.Equal(AttackOutcome.Attempted, Web(AttackType.BruteForce, (302, 40)));   // every answer is a redirect
        Assert.Equal(AttackOutcome.Unknown, Web(AttackType.Anomaly, (200, 5)));
        Assert.Equal(AttackOutcome.Unknown, Web(AttackType.Xss));
    }

    [Fact]
    public void Firewall_and_windows_outcomes()
    {
        static AttackOutcome Fw(AttackType t, params (FirewallAction A, int N)[] a) =>
            OutcomeAnalyzer.Decide(LogSource.Firewall, t, new EvidenceSummary { Actions = a.ToDictionary(x => x.A, x => x.N) }).Outcome;
        Assert.Equal(AttackOutcome.Blocked, Fw(AttackType.PortScan, (FirewallAction.Deny, 9), (FirewallAction.Drop, 1)));
        Assert.Equal(AttackOutcome.Attempted, Fw(AttackType.BruteForce, (FirewallAction.Allow, 9)));
        Assert.Equal(AttackOutcome.PossiblySuccessful, Fw(AttackType.SuspiciousOutbound, (FirewallAction.Allow, 1)));
        Assert.Equal(AttackOutcome.Successful, OutcomeAnalyzer.Decide(LogSource.WindowsEvent, AttackType.BruteForce, new EvidenceSummary { LogonAfterwards = "x" }).Outcome);
        Assert.Equal(AttackOutcome.Unknown, OutcomeAnalyzer.Decide(LogSource.WindowsEvent, AttackType.LogTampering, new EvidenceSummary()).Outcome);
    }

    private static AlertFact Fact(long id, string entity, AttackType type, Severity sev, double hours, AttackOutcome outcome = AttackOutcome.Attempted) =>
        new(id, entity, (int)type, type.ToString(), type, sev, outcome, AttackCatalog.For(type).Tactic, AttackCatalog.For(type).Techniques, T0.AddHours(hours), T0.AddHours(hours + 0.1), 3);

    [Fact]
    public void One_attacker_with_several_stages_is_one_incident()
    {
        var d = Assert.Single(IncidentBuilder.Build(
        [
            Fact(1, "203.0.113.5", AttackType.PortScan, Severity.High, 0), Fact(2, "203.0.113.5", AttackType.SqlInjection, Severity.High, 2),
            Fact(3, "203.0.113.5", AttackType.WebShell, Severity.Critical, 3, AttackOutcome.PossiblySuccessful),
            Fact(4, "198.51.100.1", AttackType.Scanner, Severity.Medium, 1)   // a lone scanner is not an incident
        ]));
        Assert.Equal(3, d.Alerts.Count);
        Assert.Equal("Reconnaissance, Initial Access, Persistence", d.Tactics);
        Assert.Equal(Severity.Critical, d.Severity);
        Assert.StartsWith("203.0.113.5: Web shell", d.Title);
        Assert.EndsWith("possibly successful", d.Title);
    }

    [Fact]
    public void Quiet_day_splits_success_always_counts_and_blocked_noise_does_not()
    {
        Assert.Equal(2, IncidentBuilder.Build([Fact(1, "a1", AttackType.BruteForce, Severity.High, 0, AttackOutcome.Successful), Fact(2, "a1", AttackType.BruteForce, Severity.High, 48, AttackOutcome.Successful)]).Count);
        Assert.Empty(IncidentBuilder.Build([Fact(1, "a1", AttackType.PortScan, Severity.High, 0, AttackOutcome.Blocked)]));
        Assert.Empty(IncidentBuilder.Build([Fact(1, "-", AttackType.BruteForce, Severity.High, 0, AttackOutcome.Successful), Fact(2, "12 other IPs", AttackType.BruteForce, Severity.High, 0, AttackOutcome.Successful)]));
        Assert.InRange(IncidentBuilder.Score(Enumerable.Range(1, 30).Select(n => Fact(n, "a1", (AttackType)(n % 20), Severity.Critical, 0)).ToList()), 100, 100);
    }

    private static AppDbContext Db() => new(new DbContextOptionsBuilder<AppDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString()).Options);

    private static void AddAlerts(AppDbContext db)
    {
        foreach (var (rule, type) in new[] { (1, AttackType.SqlInjection), (2, AttackType.Scanner) })
        {
            var e = new LogEvent { LogFileId = 1, ClientIp = "203.0.113.5", Timestamp = T0, StatusCode = type == AttackType.SqlInjection ? 500 : 200, Url = "/p?id=1" };
            var a = new Alert
            {
                LogFileId = 1, RuleId = rule, SourceIp = "203.0.113.5", AttackType = type, Severity = Severity.High, FirstSeen = T0, LastSeen = T0, EventCount = 1, Title = "t",
                Tactic = AttackCatalog.For(type).Tactic
            };
            a.Evidence.Add(new AlertEvidence { LogEvent = e });
            db.Alerts.Add(a);
        }
        db.SaveChanges();
    }

    [Fact]
    public async Task Running_detection_again_keeps_one_incident_with_its_status_and_notes()
    {
        await using var db = Db();
        db.LogFiles.Add(new LogFile { Id = 1, FileName = "a", Source = LogSource.WebAccess });
        db.DetectionRules.AddRange(new DetectionRule { Id = 1, Name = "sql" }, new DetectionRule { Id = 2, Name = "scan" });
        AddAlerts(db);
        var service = new CorrelationService(db, NullLogger<CorrelationService>.Instance);

        await service.UpdateAsync(1, default);
        var incident = Assert.Single(db.Incidents);
        Assert.Equal(AttackOutcome.PossiblySuccessful, db.Alerts.Single(a => a.AttackType == AttackType.SqlInjection).Outcome);
        Assert.All(db.Alerts, a => Assert.Equal(incident.Id, a.IncidentId));
        incident.Status = IncidentStatus.Closed;
        incident.Notes = "handled";
        db.SaveChanges();

        db.Alerts.RemoveRange(db.Alerts);
        db.SaveChanges();
        AddAlerts(db);
        await service.UpdateAsync(1, default);
        var again = Assert.Single(db.Incidents);
        Assert.Equal((incident.Id, IncidentStatus.Closed, "handled", 2), (again.Id, again.Status, again.Notes, again.AlertCount));

        db.Alerts.RemoveRange(db.Alerts);   // the file was deleted
        db.SaveChanges();
        await service.UpdateAsync(1, default);
        Assert.Empty(db.Incidents);
    }
}
