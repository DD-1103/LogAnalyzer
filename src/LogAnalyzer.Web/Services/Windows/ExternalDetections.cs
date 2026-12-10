using System.Text.RegularExpressions;
using LogAnalyzer.Web.Data;
using LogAnalyzer.Web.Models;
using Microsoft.EntityFrameworkCore;

namespace LogAnalyzer.Web.Services.Windows;

/// <summary>
/// Detections reported by external tools in an imported file (Chainsaw hunt / Hayabusa output): the parser stores the
/// tool's rule name in ThreatName; an External rule with that ExternalId turns those events into alerts.
/// </summary>
public static class ExternalDetections
{
    public static IEventMatcher? Create(DetectionRule rule, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(rule.ExternalId))
        {
            error = "An external rule needs the tool's rule name (ExternalId).";
            return null;
        }
        return new Matcher(rule.ExternalId, rule.Origin);
    }

    private sealed class Matcher(string externalId, string? tool) : IEventMatcher
    {
        public MatchVerdict Match(EventContext context)
        {
            var e = context.Event;
            return e.EventType == "detection" && string.Equals(Cut(e.ThreatName), externalId, StringComparison.Ordinal)
                   && (tool is null || e.RuleName is null || e.RuleName == tool)
                ? new MatchVerdict(true, "reported by " + (tool ?? "an external tool"))
                : MatchVerdict.No;
        }
    }

    /// <summary>ExternalId column length.</summary>
    internal static string? Cut(string? s) => s is { Length: > 200 } ? s[..200] : s;
}

/// <summary>Makes sure an External rule exists for every tool detection in a file before detection runs.</summary>
public static partial class ExternalRules
{
    private const int MaxNewRules = 500;

    public static async Task EnsureAsync(AppDbContext db, int logFileId, LogSource source, CancellationToken ct)
    {
        if (source != LogSource.WindowsEvent)
            return;
        var found = await db.LogEvents.AsNoTracking()
            .Where(e => e.LogFileId == logFileId && e.EventType == "detection" && e.ThreatName != null)
            .GroupBy(e => new { e.ThreatName, Tool = e.RuleName })
            .Select(g => new { g.Key.ThreatName, g.Key.Tool, FirstId = g.Min(e => e.Id) })
            .OrderBy(x => x.FirstId).Take(MaxNewRules).ToListAsync(ct);
        if (found.Count == 0)
            return;

        var existing = await db.DetectionRules.AsNoTracking().Select(r => new { r.Name, r.ExternalId, r.Origin }).ToListAsync(ct);
        var names = existing.Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var known = existing.Where(r => r.ExternalId != null).Select(r => (r.ExternalId!, r.Origin ?? "")).ToHashSet();
        var ids = found.Select(f => f.FirstId).ToList();
        var samples = await db.LogEvents.AsNoTracking().Where(e => ids.Contains(e.Id))
            .Select(e => new { e.Id, e.Method, e.Fields }).ToDictionaryAsync(e => e.Id, ct);
        var added = new List<string>();
        foreach (var f in found)
        {
            var tool = f.Tool ?? RuleOrigins.Chainsaw;
            if (known.Contains((ExternalDetections.Cut(f.ThreatName)!, tool)))
                continue;
            var fields = EventFields.Parse(samples[f.FirstId].Fields);
            var rule = NewRule(tool, f.ThreatName!, samples[f.FirstId].Method, fields.GetValueOrDefault("_author"), fields.GetValueOrDefault("_tags"));
            if (!names.Add(rule.Name))
                continue; // the name is taken by another rule
            db.DetectionRules.Add(rule);
            added.Add(rule.Name);
        }
        if (added.Count == 0)
            return;
        var list = string.Join(", ", added);
        db.AuditEntries.Add(new AuditEntry
        {
            UserName = "system", Action = "Rule.ImportExternal", Target = $"{added.Count} rules (file #{logFileId})",
            Details = list.Length > 1900 ? list[..1900] : list
        });
        await db.SaveChangesAsync(ct);
        db.ChangeTracker.Clear();
    }

    /// <summary>The rule for one detection of a tool (pure, unit-tested).</summary>
    public static DetectionRule NewRule(string tool, string title, string level, string? author, string? tags)
    {
        var shown = char.ToUpperInvariant(tool[0]) + tool[1..];
        var name = $"{shown}: {title}";
        var t = (tags ?? "").ToLowerInvariant();
        var techniques = Technique().Matches(t).Select(m => m.Value.ToUpperInvariant()).Distinct().Take(5).ToList();
        return new DetectionRule
        {
            Name = name.Length > 150 ? name[..150] : name,
            Description = $"Detection reported by {shown} in an imported file; the app shows it but does not re-check it.",
            Kind = RuleKind.External, AppliesTo = LogSource.WindowsEvent, Field = RuleField.EventData, Origin = tool,
            ExternalId = ExternalDetections.Cut(title),
            Author = author is { Length: > 300 } ? author[..300] : string.IsNullOrWhiteSpace(author) ? null : author,
            Technique = techniques.Count == 0 ? null : string.Join(", ", techniques),
            Severity = level.ToLowerInvariant() switch
            {
                "critical" or "crit" => Severity.Critical,
                "high" => Severity.High,
                "low" or "informational" or "info" => Severity.Low,
                _ => Severity.Medium
            },
            AttackType = AttackTypeOf(t, title.ToLowerInvariant())
        };
    }

    /// <summary>The attack type that fits the ATT&amp;CK tags and the title (both lower case) of a Windows rule.</summary>
    public static AttackType AttackTypeOf(string tags, string title)
    {
        bool Any(params ReadOnlySpan<string> words)
        {
            foreach (var w in words)
                if (tags.Contains(w) || title.Contains(w))
                    return true;
            return false;
        }
        return Any("t1110", "brute force", "password spray", "failed logon") ? AttackType.BruteForce
            : Any("t1070.001", "log clear", "logs cleared") ? AttackType.LogTampering
            : Any("t1136", "t1098", "user added", "account created", "added to") ? AttackType.AccountManipulation
            : Any("credential-access", "credential_access", "credaccess", "mimikatz", "lsass", "kerberoast") ? AttackType.CredentialTheft
            : Any("lateral-movement", "lateral_movement", "latmov") ? AttackType.LateralMovement
            : Any("persistence", "persis", "t1543", "t1053") ? AttackType.Persistence
            : Any("defense-evasion", "defense_evasion", "evasion") ? AttackType.DefenseEvasion
            : Any("execution", "exec", "powershell") ? AttackType.SuspiciousExecution
            : Any("discovery", "disc") ? AttackType.Discovery
            : AttackType.ExternalDetection;
    }

    [GeneratedRegex(@"\bt\d{4}(\.\d{3})?\b")]
    private static partial Regex Technique();
}
