using LogAnalyzer.Web.Helpers;
using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Services.Correlation;

/// <summary>What the evidence of one alert looks like (counts only, so the rules below are unit-testable).</summary>
public sealed record EvidenceSummary
{
    /// <summary>Web: requests per HTTP status.</summary>
    public IReadOnlyDictionary<int, int> Statuses { get; init; } = new Dictionary<int, int>();
    /// <summary>Firewall: events per action.</summary>
    public IReadOnlyDictionary<FirewallAction, int> Actions { get; init; } = new Dictionary<FirewallAction, int>();
    /// <summary>Web: an answer far larger than the page normally sends (size, normal size), null when there is none.</summary>
    public (long Size, long Normal)? LargeAnswer { get; init; }
    /// <summary>Windows: a successful logon from the same address right after the failed ones.</summary>
    public string? LogonAfterwards { get; init; }
}

/// <summary>Did the attack work? Careful by design: "successful" needs a clear sign, everything else stays a hint.</summary>
public static class OutcomeAnalyzer
{
    private static readonly HashSet<int> Refused = [400, 401, 403, 404, 405, 406, 410, 413, 414, 415, 429, 431, 444, 451, 501];

    public static (AttackOutcome Outcome, string? Note) Decide(LogSource source, AttackType type, EvidenceSummary e) => source switch
    {
        LogSource.WebAccess => Web(type, e),
        LogSource.Firewall => Firewall(type, e),
        LogSource.WindowsEvent when type == AttackType.BruteForce && e.LogonAfterwards is { } logon => (AttackOutcome.Successful, logon),
        _ => (AttackOutcome.Unknown, null)
    };

    private static (AttackOutcome, string?) Web(AttackType type, EvidenceSummary e)
    {
        var total = e.Statuses.Values.Sum();
        if (total == 0 || type == AttackType.Anomaly)
            return (AttackOutcome.Unknown, null);
        int Count(Func<int, bool> match) => e.Statuses.Where(s => match(s.Key)).Sum(s => s.Value);
        var refused = Count(Refused.Contains);
        var ok = Count(s => s is >= 200 and < 300);
        var redirects = Count(s => s is 302 or 303);
        var errors = Count(s => s is 500 or 503);

        if (type == AttackType.BruteForce)
        {
            // Failed log-ins look alike; the odd one out is a different answer: a redirect after 200/401/403, or a 2xx after 401/403.
            var denied = Count(s => s is 401 or 403);
            if (redirects > 0 && redirects <= total / 10 && denied + ok >= total * 8 / 10)
                return (AttackOutcome.Successful, $"{redirects} of {total} log-in attempts ended in a redirect while the others failed: a password was probably found.");
            if (ok > 0 && ok <= total / 10 && denied >= total * 8 / 10)
                return (AttackOutcome.Successful, $"{ok} of {total} log-in attempts were accepted after {denied} refused ones: a password was probably found.");
            return denied + Count(s => s is 404 or 429) == total
                ? (AttackOutcome.Blocked, $"All {total} log-in attempts were refused.")
                : (AttackOutcome.Attempted, "No sign of a successful log-in.");
        }
        if (refused == total)
            return (AttackOutcome.Blocked, $"All {total} requests were refused ({Codes(e.Statuses)}).");
        if (e.LargeAnswer is { } large)
            return (AttackOutcome.PossiblySuccessful,
                $"One answer had {Format.Bytes(large.Size)}, normally about {Format.Bytes(large.Normal)}: data may have been returned.");
        if (type is AttackType.WebShell or AttackType.SensitiveFileAccess && ok > 0)
            return (AttackOutcome.PossiblySuccessful, $"{ok} of {total} requests were answered with success (2xx): the file probably exists.");
        if (errors > 0 && type is AttackType.SqlInjection or AttackType.NoSqlInjection or AttackType.CommandInjection or AttackType.CodeInjection
                or AttackType.TemplateInjection or AttackType.Xxe or AttackType.LdapInjection)
            return (AttackOutcome.PossiblySuccessful, $"{errors} of {total} requests caused a server error: the input reached the application's code.");
        return (AttackOutcome.Attempted, $"{total - refused} of {total} requests were answered normally; nothing shows that the attack worked.");
    }

    private static (AttackOutcome, string?) Firewall(AttackType type, EvidenceSummary e)
    {
        var total = e.Actions.Values.Sum();
        if (total == 0)
            return (AttackOutcome.Unknown, null);
        var allowed = e.Actions.GetValueOrDefault(FirewallAction.Allow);
        var blocked = e.Actions.Where(a => a.Key is FirewallAction.Deny or FirewallAction.Drop or FirewallAction.Reject).Sum(a => a.Value);
        if (blocked == total)
            return (AttackOutcome.Blocked, $"The firewall blocked all {total} connections.");
        if (allowed > 0)
            return type == AttackType.SuspiciousOutbound
                ? (AttackOutcome.PossiblySuccessful, $"The firewall allowed {allowed} of {total} connections to the outside.")
                : (AttackOutcome.Attempted, $"The firewall allowed {allowed} of {total} connections.");
        return (AttackOutcome.Unknown, null);
    }

    private static string Codes(IReadOnlyDictionary<int, int> statuses) =>
        string.Join(", ", statuses.OrderByDescending(s => s.Value).Take(3).Select(s => "HTTP " + s.Key));
}

/// <summary>The facts about an alert that incidents are built from.</summary>
public sealed record AlertFact(long Id, string Entity, int RuleId, string RuleName, AttackType Type, Severity Severity, AttackOutcome Outcome,
    string? Tactic, string? Technique, DateTimeOffset First, DateTimeOffset Last, int Events);

/// <summary>An incident as computed from alerts (not yet stored).</summary>
public sealed record IncidentDraft(string Entity, int Score, Severity Severity, string Title, string Summary, string Tactics, string Techniques,
    DateTimeOffset First, DateTimeOffset Last, IReadOnlyList<AlertFact> Alerts);

/// <summary>
/// Risk-based correlation: the alerts of one attacker or computer, over all files and log kinds, become one incident
/// when they are more than an isolated event (several attack stages, a high score, or a success).
/// </summary>
public static class IncidentBuilder
{
    /// <summary>A quiet period this long starts a new incident.</summary>
    public static readonly TimeSpan Gap = TimeSpan.FromHours(24);

    public const int MinScore = 50, PerExtraTactic = 10, MaxStory = 12;

    public static List<IncidentDraft> Build(IEnumerable<AlertFact> alerts)
    {
        var drafts = new List<IncidentDraft>();
        foreach (var entity in alerts.Where(a => IsEntity(a.Entity)).GroupBy(a => a.Entity, StringComparer.OrdinalIgnoreCase))
        {
            var cluster = new List<AlertFact>();
            var end = DateTimeOffset.MinValue;
            foreach (var a in entity.OrderBy(a => a.First).ThenBy(a => a.Id))
            {
                if (cluster.Count > 0 && a.First - end > Gap)
                {
                    Add(drafts, cluster);
                    cluster = [];
                    end = DateTimeOffset.MinValue;
                }
                cluster.Add(a);
                if (a.Last > end)
                    end = a.Last;
            }
            Add(drafts, cluster);
        }
        return drafts;
    }

    /// <summary>Not "-" (no source) and not the merged alert "123 other IPs".</summary>
    public static bool IsEntity(string entity) => entity.Length > 1 && !entity.Contains(' ');

    /// <summary>0-100. Each rule counts once, with its worst alert; more attack stages raise the score.</summary>
    public static int Score(IReadOnlyList<AlertFact> alerts)
    {
        var points = alerts.GroupBy(a => a.RuleId).Sum(g => g.Max(a =>
            (a.Severity switch { Severity.Critical => 40, Severity.High => 25, Severity.Medium => 15, _ => 5 })
            * (a.Outcome switch { AttackOutcome.Successful => 2.0, AttackOutcome.PossiblySuccessful => 1.5, AttackOutcome.Blocked => 0.5, _ => 1.0 })));
        var tactics = Tactics(alerts).Count;
        return (int)Math.Clamp(Math.Round(points + Math.Max(0, tactics - 1) * PerExtraTactic), 0, 100);
    }

    private static List<string> Tactics(IEnumerable<AlertFact> alerts) =>
        alerts.Select(a => a.Tactic).OfType<string>().Distinct().OrderBy(AttackCatalog.Rank).ToList();

    private static void Add(List<IncidentDraft> drafts, List<AlertFact> cluster)
    {
        if (cluster.Count == 0)
            return;
        var score = Score(cluster);
        var tactics = Tactics(cluster);
        var success = cluster.Any(a => a.Outcome == AttackOutcome.Successful);
        var possible = cluster.Any(a => a.Outcome == AttackOutcome.PossiblySuccessful);
        if (!success && score < MinScore && (tactics.Count < 2 || score < MinScore / 2))
            return;

        var severity = success || score >= 80 ? Severity.Critical : score >= 50 ? Severity.High : Severity.Medium;
        var types = cluster.OrderByDescending(a => a.Severity).ThenByDescending(a => a.Outcome).Select(a => Format.AttackLabel(a.Type)).Distinct().ToList();
        var title = $"{cluster[0].Entity}: {string.Join(", ", types.Take(3))}{(types.Count > 3 ? $" and {types.Count - 3} more" : "")}"
                    + (success ? " - successful" : possible ? " - possibly successful" : "");
        var story = cluster.Take(MaxStory).Select(a =>
            $"{a.First:dd/MM HH:mm} {a.RuleName}: {a.Events:N0} event{(a.Events == 1 ? "" : "s")}"
            + (a.Outcome == AttackOutcome.Unknown ? "" : $", {Format.OutcomeLabel(a.Outcome).ToLowerInvariant()}")).ToList();
        if (cluster.Count > MaxStory)
            story.Add($"... and {cluster.Count - MaxStory} more alerts");
        var techniques = cluster.SelectMany(a => (a.Technique ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).Distinct();
        drafts.Add(new IncidentDraft(cluster[0].Entity, score, severity, Cut(title, 300), Cut(string.Join("\n", story), 4000), Cut(string.Join(", ", tactics), 300),
            Cut(string.Join(", ", techniques), 300), cluster.Min(a => a.First), cluster.Max(a => a.Last), cluster));
    }

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
}
