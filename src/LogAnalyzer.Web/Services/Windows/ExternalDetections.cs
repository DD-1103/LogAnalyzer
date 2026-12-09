using LogAnalyzer.Web.Data;
using LogAnalyzer.Web.Models;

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
        return new Matcher(rule.ExternalId);
    }

    private sealed class Matcher(string externalId) : IEventMatcher
    {
        public MatchVerdict Match(EventContext context) =>
            string.Equals(context.Event.ThreatName, externalId, StringComparison.Ordinal)
                ? new MatchVerdict(true)
                : MatchVerdict.No;
    }
}

/// <summary>
/// Makes sure an External rule exists for every tool detection in a file before detection runs.
/// PLACEHOLDER: implemented by the Windows event-log work package.
/// </summary>
public static class ExternalRules
{
    public static Task EnsureAsync(AppDbContext db, int logFileId, LogSource source, CancellationToken ct) => Task.CompletedTask;
}
