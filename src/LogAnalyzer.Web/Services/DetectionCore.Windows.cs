using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Services;

/// <summary>Regex and threshold rules on Windows event logs (Sigma and External rules go through their matchers).</summary>
public sealed partial class DetectionCore
{
    /// <summary>
    /// Windows events: a signature rule matches its regex on the field (e.g. EventData, EventId, Message). A threshold
    /// rule counts the events that match Field/Pattern (and PathPattern on the message, when set) per source inside
    /// the time window; the source is the remote address of the event or, without one, the computer name.
    /// </summary>
    private void ProcessWindows(CompiledRule r, DetectionEvent e)
    {
        // Chainsaw / Hayabusa already judged these events: their own (External) rules make the alerts.
        if (e.EventType == "detection")
            return;
        var value = FieldValue(r.Rule.Field, e);
        if (r.Rule.Kind == RuleKind.Signature)
        {
            if (r.Pattern is null || value is null)
                return;
            var outcome = Evaluate(r, r.Pattern, value);
            if (outcome == MatchOutcome.NoMatch)
                return;
            var hit = GetHit(r.Rule.Id, e.ClientIp);
            hit.Add(e.Id, e.Timestamp);
            if (outcome == MatchOutcome.Timeout)
                hit.TimedOutEvents++;
            return;
        }

        if (r.Rule.Kind != RuleKind.Threshold || !HasSource(e))
            return;
        if (r.Pattern is not null && (value is null || Evaluate(r, r.Pattern, value) == MatchOutcome.NoMatch))
            return;
        if (r.PathPattern is not null && Evaluate(r, r.PathPattern, e.Url ?? string.Empty) == MatchOutcome.NoMatch)
            return;

        var key = (r.Rule.Id, e.ClientIp);
        if (!_windows.TryGetValue(key, out var window))
            _windows[key] = window = new SlidingWindow();
        window.Add(e.Timestamp, e.Id);
        window.DropOlderThan(e.Timestamp - r.Window);
        if (window.Count >= r.Rule.Threshold)
            window.FlushPending(GetHit(r.Rule.Id, e.ClientIp));
    }
}
