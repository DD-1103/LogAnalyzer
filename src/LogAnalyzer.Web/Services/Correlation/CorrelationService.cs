using LogAnalyzer.Web.Data;
using LogAnalyzer.Web.Models;
using Microsoft.EntityFrameworkCore;

namespace LogAnalyzer.Web.Services.Correlation;

/// <summary>
/// After detection: decides the outcome of each alert (blocked, attempted, possibly successful, successful) and groups
/// related alerts into incidents with a risk score. Called by the worker for every analysed file; never fails the file.
/// </summary>
public sealed class CorrelationService(AppDbContext db, ILogger<CorrelationService> logger)
{
    /// <summary>Alerts whose largest answer is compared with the page's normal size (one query each).</summary>
    private const int MaxSizeChecks = 50;

    public async Task UpdateAsync(int logFileId, CancellationToken ct)
    {
        await SetOutcomesAsync(logFileId, ct);
        var incidents = await UpdateIncidentsAsync(logFileId, ct);
        logger.LogInformation("Correlation for log file {Id}: {Incidents} incidents", logFileId, incidents);
    }

    private async Task SetOutcomesAsync(int logFileId, CancellationToken ct)
    {
        var source = await db.LogFiles.Where(f => f.Id == logFileId).Select(f => f.Source).FirstOrDefaultAsync(ct);
        var alerts = await db.Alerts.Where(a => a.LogFileId == logFileId).ToListAsync(ct);
        if (alerts.Count == 0)
            return;

        var statuses = new Dictionary<long, Dictionary<int, int>>();
        var actions = new Dictionary<long, Dictionary<FirewallAction, int>>();
        if (source == LogSource.WebAccess)
            foreach (var x in await db.AlertEvidence.Where(e => e.Alert!.LogFileId == logFileId)
                         .GroupBy(e => new { e.AlertId, e.LogEvent!.StatusCode }).Select(g => new { g.Key.AlertId, g.Key.StatusCode, Count = g.Count() }).ToListAsync(ct))
                (statuses.TryGetValue(x.AlertId, out var d) ? d : statuses[x.AlertId] = [])[x.StatusCode] = x.Count;
        else if (source == LogSource.Firewall)
            foreach (var x in await db.AlertEvidence.Where(e => e.Alert!.LogFileId == logFileId && e.LogEvent!.Action != null)
                         .GroupBy(e => new { e.AlertId, e.LogEvent!.Action }).Select(g => new { g.Key.AlertId, g.Key.Action, Count = g.Count() }).ToListAsync(ct))
                (actions.TryGetValue(x.AlertId, out var d) ? d : actions[x.AlertId] = [])[x.Action!.Value] = x.Count;

        var checks = 0;
        foreach (var a in alerts)
        {
            (long, long)? large = null;
            if (source == LogSource.WebAccess && checks < MaxSizeChecks
                && a.AttackType is AttackType.SqlInjection or AttackType.PathTraversal or AttackType.CommandInjection or AttackType.Ssrf or AttackType.Xxe or AttackType.NoSqlInjection)
            {
                checks++;
                large = await LargeAnswerAsync(a, ct);
            }
            var (outcome, note) = OutcomeAnalyzer.Decide(source, a.AttackType, new EvidenceSummary
            {
                Statuses = statuses.GetValueOrDefault(a.Id) ?? [],
                Actions = actions.GetValueOrDefault(a.Id) ?? [],
                LargeAnswer = large,
                LogonAfterwards = source == LogSource.WindowsEvent && a.AttackType == AttackType.BruteForce ? await LogonAfterwardsAsync(a, ct) : null
            });
            (a.Outcome, a.OutcomeNote) = (outcome, note is { Length: > 500 } ? note[..500] : note);
        }
        await db.SaveChangesAsync(ct);
        db.ChangeTracker.Clear();
    }

    /// <summary>The largest successful answer of the alert when it is far above what the same page normally sends.</summary>
    private async Task<(long, long)?> LargeAnswerAsync(Alert a, CancellationToken ct)
    {
        var top = await db.AlertEvidence.Where(e => e.AlertId == a.Id && e.LogEvent!.StatusCode >= 200 && e.LogEvent.StatusCode < 300 && e.LogEvent.ResponseSize > 10_000)
            .OrderByDescending(e => e.LogEvent!.ResponseSize).Select(e => new { e.LogEvent!.Url, e.LogEvent.ResponseSize }).FirstOrDefaultAsync(ct);
        if (top is null || top.Url.IndexOf('?') is not (> 0 and var q))
            return null;
        var (path, prefix) = (top.Url[..q], top.Url[..(q + 1)]);
        var normal = await db.LogEvents.Where(e => e.LogFileId == a.LogFileId && (e.Url == path || e.Url.StartsWith(prefix)) && e.StatusCode == 200 && e.ResponseSize > 0
                                                   && !db.AlertEvidence.Any(x => x.LogEventId == e.Id))
            .OrderBy(e => e.Id).Take(200).Select(e => e.ResponseSize!.Value).ToListAsync(ct);
        if (normal.Count < 5)
            return null;
        normal.Sort();
        var median = normal[normal.Count / 2];
        return top.ResponseSize > median * 5 && top.ResponseSize > median + 10_000 ? (top.ResponseSize.Value, median) : null;
    }

    /// <summary>A successful logon (4624) from the same address, up to half an hour after the failed ones.</summary>
    private async Task<string?> LogonAfterwardsAsync(Alert a, CancellationToken ct)
    {
        if (!ParsedLine.IsIpLiteral(a.SourceIp))
            return null;
        var until = a.LastSeen.AddMinutes(30);
        var logon = await db.LogEvents.Where(e => e.LogFileId == a.LogFileId && e.EventId == 4624 && e.ClientIp == a.SourceIp && e.Timestamp > a.FirstSeen && e.Timestamp <= until)
            .OrderBy(e => e.Timestamp).Select(e => new { e.Timestamp, e.UserName, e.Device }).FirstOrDefaultAsync(ct);
        return logon is null ? null
            : $"After {a.EventCount:N0} failed logons the same address logged on as \"{logon.UserName}\" to {logon.Device} at {logon.Timestamp:HH:mm:ss}.";
    }

    private async Task<int> UpdateIncidentsAsync(int logFileId, CancellationToken ct)
    {
        // Every attacker of this file, and every incident that lost its alerts (detection was run again, a file was deleted).
        var entities = await db.Alerts.Where(a => a.LogFileId == logFileId).Select(a => a.SourceIp).Distinct().ToListAsync(ct);
        entities.AddRange(await db.Incidents.Where(i => i.Alerts.Count() != i.AlertCount).Select(i => i.Entity).Distinct().ToListAsync(ct));
        entities = entities.Where(IncidentBuilder.IsEntity).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var total = 0;
        foreach (var chunk in entities.Chunk(500))
        {
            var alerts = await db.Alerts.Include(a => a.Rule)
                .Where(a => chunk.Contains(a.SourceIp) && a.Status != AlertStatus.FalsePositive).ToListAsync(ct);
            var drafts = IncidentBuilder.Build(alerts.Select(a => new AlertFact(a.Id, a.SourceIp, a.RuleId, a.Rule?.Name ?? a.Title, a.AttackType, a.Severity,
                a.Outcome, a.Tactic, a.Technique, a.FirstSeen, a.LastSeen, a.EventCount)));
            var stored = await db.Incidents.Where(i => chunk.Contains(i.Entity)).ToListAsync(ct);
            var byId = alerts.ToDictionary(a => a.Id);
            foreach (var a in alerts)
                a.IncidentId = null;
            foreach (var d in drafts)
            {
                // The same incident as before when the attacker and the time fit: its status, owner and notes are kept.
                var incident = stored.Find(i => string.Equals(i.Entity, d.Entity, StringComparison.OrdinalIgnoreCase)
                                                && i.FirstSeen <= d.Last + IncidentBuilder.Gap && i.LastSeen >= d.First - IncidentBuilder.Gap);
                if (incident is null)
                    db.Incidents.Add(incident = new Incident { Entity = d.Entity, EntityKind = ParsedLine.IsIpLiteral(d.Entity) ? "Ip" : "Host" });
                else
                    stored.Remove(incident);
                (incident.Title, incident.Summary, incident.Severity, incident.RiskScore) = (d.Title, d.Summary, d.Severity, d.Score);
                (incident.Tactics, incident.Techniques, incident.AlertCount) = (d.Tactics, d.Techniques, d.Alerts.Count);
                (incident.FirstSeen, incident.LastSeen, incident.UpdatedAt) = (d.First, d.Last, DateTime.UtcNow);
                foreach (var f in d.Alerts)
                    byId[f.Id].Incident = incident;
                total++;
            }
            db.Incidents.RemoveRange(stored);
            await db.SaveChangesAsync(ct);
            db.ChangeTracker.Clear();
        }
        return total;
    }
}
