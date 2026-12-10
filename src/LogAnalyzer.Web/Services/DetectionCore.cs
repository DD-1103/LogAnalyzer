using System.Text.RegularExpressions;
using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Services;

/// <summary>The fields of a log event that detection looks at (no database types, so it is unit-testable).</summary>
public sealed record DetectionEvent(
    long Id,
    string ClientIp,
    DateTimeOffset Timestamp,
    string Method,
    string Url,
    int StatusCode,
    string? UserAgent,
    string? Referrer,
    long? ResponseSize = null)
{
    // Firewall fields (null for web access logs); for firewall events Url holds the message.
    public string? DestinationIp { get; init; }
    public int? SourcePort { get; init; }
    public int? DestinationPort { get; init; }
    public string? Transport { get; init; }
    public FirewallAction? Action { get; init; }
    public string? EventType { get; init; }
    public string? RuleName { get; init; }
    public string? ThreatName { get; init; }

    // Windows event fields (null for web and firewall logs); for Windows events Url holds the message.
    public string? Device { get; init; }
    public int? EventId { get; init; }
    public string? Channel { get; init; }
    public string? Provider { get; init; }
    public string? UserName { get; init; }
    /// <summary>Event data as stored (JSON object of name/value strings); see <see cref="Fields"/>.</summary>
    public string? FieldsJson { get; init; }

    private IReadOnlyDictionary<string, string>? _fields;

    /// <summary>Event data by name (case-insensitive), parsed once from <see cref="FieldsJson"/>; empty when there is none.</summary>
    public IReadOnlyDictionary<string, string> Fields => _fields ??= EventFields.Parse(FieldsJson);
}

/// <summary>Reads and writes the JSON object of Windows event data (<see cref="DetectionEvent.FieldsJson"/>).</summary>
public static class EventFields
{
    private static readonly IReadOnlyDictionary<string, string> Empty =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Max stored length (LogEvent.Fields column).</summary>
    public const int MaxJsonLength = 16000;

    /// <summary>Name/value pairs of a JSON object; non-string values as their JSON text. Never throws.</summary>
    public static IReadOnlyDictionary<string, string> Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return Empty;
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object)
                return Empty;
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in doc.RootElement.EnumerateObject())
                result[p.Name] = p.Value.ValueKind == System.Text.Json.JsonValueKind.String ? p.Value.GetString() ?? "" : p.Value.GetRawText();
            return result;
        }
        catch (System.Text.Json.JsonException)
        {
            return Empty;
        }
    }

    /// <summary>JSON object text of the pairs (null when empty); values are cut so the result fits the column.</summary>
    public static string? ToJson(IEnumerable<KeyValuePair<string, string?>> pairs)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in pairs)
            if (!string.IsNullOrEmpty(k) && v is not null)
                dict[k] = v.Length > 2000 ? v[..2000] : v;
        if (dict.Count == 0)
            return null;
        var json = System.Text.Json.JsonSerializer.Serialize(dict);
        while (json.Length > MaxJsonLength && dict.Count > 0)
        {
            // Drop the longest value until it fits (keeps the short, identifying fields).
            var longest = dict.MaxBy(p => p.Value.Length).Key;
            dict.Remove(longest);
            json = System.Text.Json.JsonSerializer.Serialize(dict);
        }
        return dict.Count == 0 ? null : json;
    }

    /// <summary>"Name=Value" lines (for regex rules on <see cref="LogAnalyzer.Web.Models.RuleField.EventData"/>).</summary>
    public static string Flatten(DetectionEvent e)
    {
        var sb = new System.Text.StringBuilder();
        sb.Append("EventID=").Append(e.EventId).Append("\nChannel=").Append(e.Channel).Append('\n').Append(e.Url);
        foreach (var (k, v) in e.Fields)
            sb.Append('\n').Append(k).Append('=').Append(v);
        return sb.ToString();
    }
}

/// <summary>Result of a matcher that is not a single regex (analysers, Sigma rules, external detections).</summary>
public readonly record struct MatchVerdict(bool IsMatch, string? Reason = null)
{
    public static readonly MatchVerdict No = new(false);
}

/// <summary>
/// Per-event state shared by all matchers of one event, e.g. the decoded and normalised request, so that each view is
/// computed once per event and not once per rule. Matchers add their own cached views with <see cref="Get{T}"/>.
/// </summary>
public sealed class EventContext(DetectionEvent e)
{
    private Dictionary<Type, object>? _cache;

    public DetectionEvent Event => e;

    /// <summary>The value of type <typeparamref name="T"/> for this event, created on first use.</summary>
    public T Get<T>(Func<DetectionEvent, T> create) where T : class
    {
        _cache ??= [];
        if (_cache.TryGetValue(typeof(T), out var cached))
            return (T)cached;
        var value = create(e);
        _cache[typeof(T)] = value;
        return value;
    }
}

/// <summary>Logic of an Analyzer, Sigma or External rule (see <see cref="EventMatchers"/>). Must be thread-safe and never throw.</summary>
public interface IEventMatcher
{
    MatchVerdict Match(EventContext context);
}

/// <summary>A rule with its regexes compiled once.</summary>
public sealed class CompiledRule
{
    public required DetectionRule Rule { get; init; }

    /// <summary>The logic of Analyzer, Sigma and External rules (null for regex / threshold rules).</summary>
    public IEventMatcher? Matcher { get; init; }
    public Regex? Pattern { get; init; }
    public Regex? PathPattern { get; init; }
    public TimeSpan Window { get; init; }

    /// <summary>Destination-port filter (firewall rules only; null = any port).</summary>
    public PortSet? Ports { get; init; }

    /// <summary>Firewall-action filter (firewall rules only; null = any action).</summary>
    public ActionSet? Actions { get; init; }

    public bool IsFirewall => Rule.AppliesTo == LogSource.Firewall;

    /// <summary>Firewall semantics, fixed when the rule is compiled (see <see cref="FirewallSemantics"/>).</summary>
    public bool CountsPerTarget { get; init; }
    public bool CountsConnections { get; init; }
    public bool InternalSourceOnly { get; init; }
    public bool IgnoresReplies { get; init; }

    /// <summary>
    /// True when a pattern needs the backtracking engine (backreferences, lookarounds, atomic groups):
    /// only such rules can time out. All other rules use the linear-time NonBacktracking engine.
    /// </summary>
    public bool Backtracking { get; init; }
}

/// <summary>Outcome of one regex evaluation. A timeout is never treated as a silent "no match".</summary>
public enum MatchOutcome
{
    NoMatch,
    Match,
    Timeout
}

/// <summary>Events of one IP that matched one rule.</summary>
public sealed class RuleHit(int ruleId, string ip)
{
    public int RuleId { get; } = ruleId;
    public string Ip { get; } = ip;
    public HashSet<long> EventIds { get; } = [];

    /// <summary>Events counted as matches only because the rule's regex timed out (fail-closed).</summary>
    public int TimedOutEvents { get; set; }

    /// <summary>Above 0: this hit merges the evidence of that many source addresses (see <see cref="DetectionCore.CapPerRule"/>).</summary>
    public int MergedSources { get; set; }

    /// <summary>Different reasons matchers gave (at most <see cref="MaxReasons"/>), shown in the alert's "Why".</summary>
    public List<string> Reasons { get; } = [];

    public const int MaxReasons = 5;

    public void AddReason(string? reason)
    {
        if (!string.IsNullOrWhiteSpace(reason) && Reasons.Count < MaxReasons && !Reasons.Contains(reason))
            Reasons.Add(reason.Length > 200 ? reason[..200] : reason);
    }
    public DateTimeOffset First { get; private set; } = DateTimeOffset.MaxValue;
    public DateTimeOffset Last { get; private set; } = DateTimeOffset.MinValue;

    /// <summary>Adds many events at once (anomaly hits cover all events of an IP).</summary>
    public void AddMany(IEnumerable<long> ids, DateTimeOffset first, DateTimeOffset last)
    {
        EventIds.UnionWith(ids);
        if (first < First) First = first;
        if (last > Last) Last = last;
    }

    public void Add(long id, DateTimeOffset ts) => TryAdd(id, ts);

    /// <summary>Returns false when the event already was evidence of this hit.</summary>
    private bool TryAdd(long id, DateTimeOffset ts)
    {
        if (!EventIds.Add(id))
            return false;
        if (ts < First) First = ts;
        if (ts > Last) Last = ts;
        return true;
    }

    /// <summary>What the firewall evidence consists of (null for web hits and merged hits): explains the alert.</summary>
    public TrafficSummary? Traffic { get; private set; }

    /// <summary>Adds a firewall event and counts its target, port and action for the explanation.</summary>
    public void AddTraffic(long id, DateTimeOffset ts, string? destinationIp, int? destinationPort, FirewallAction? action,
        string? threat = null)
    {
        if (TryAdd(id, ts))
            (Traffic ??= new TrafficSummary()).Add(destinationIp, destinationPort, action, threat);
    }
}

/// <summary>
/// Pure rule-matching logic shared by the detection engine, the rule tester and the unit tests.
/// Signature rules match a regex on one event; threshold rules count matching events per IP
/// inside a sliding time window; distinct-count rules (firewall) count the different values of a field
/// (destination ports of one host = port scan, destination IPs = network sweep) per source IP inside the window.
/// Events must be fed in timestamp order.
/// </summary>
/// <param name="rules">The compiled rules.</param>
/// <param name="idleWindowLimit">Firewall windows kept per rule before idle ones (nothing inside the time window) are removed.</param>
public sealed partial class DetectionCore(IReadOnlyList<CompiledRule> rules, int idleWindowLimit = 10_000)
{
    /// <summary>Limits the damage of a badly written (catastrophic backtracking) regex.</summary>
    public static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    /// <summary>After this many timeouts in one file a rule is skipped for the rest of it (circuit breaker).</summary>
    public const int MaxTimeoutsPerRule = 50;

    /// <summary>Between URL, user agent and referrer in <see cref="RuleField.Request"/>.</summary>
    public const char RequestSeparator = '\u001f';

    private readonly Dictionary<(int RuleId, string Ip), RuleHit> _hits = [];
    private readonly Dictionary<int, int> _timeouts = [];
    private readonly Dictionary<int, long> _skipped = [];
    private readonly Dictionary<(int RuleId, string Ip), SlidingWindow> _windows = [];

    // Per rule (same index as rules): the open windows of its sources, for firewall threshold / distinct-count rules.
    private readonly FirewallWindows?[] _firewallWindows = rules
        .Select(r => r.IsFirewall && r.Rule.Kind is RuleKind.Threshold or RuleKind.DistinctCount
            ? new FirewallWindows(r.Window, idleWindowLimit)
            : null)
        .ToArray();
    private readonly ReplyTracker? _replies = rules.Any(r => r.IgnoresReplies) ? new ReplyTracker() : null;

    /// <summary>Firewall windows currently in memory (idle ones are removed, so this does not grow with the log).</summary>
    public int OpenFirewallWindows => _firewallWindows.Sum(w => w?.Count ?? 0);

    public IReadOnlyCollection<RuleHit> Hits => _hits.Values;
    public long EventsProcessed { get; private set; }

    /// <summary>Regex timeouts per rule id (each one was counted as a match).</summary>
    public IReadOnlyDictionary<int, int> Timeouts => _timeouts;

    /// <summary>Events per rule id that were not checked because the rule's circuit breaker was open.</summary>
    public IReadOnlyDictionary<int, long> SkippedEvents => _skipped;

    /// <summary>Human-readable notes about timeouts and skipped rules (shown on the file page / rule tester).</summary>
    public List<string> Warnings(Func<int, string> ruleName)
    {
        var list = new List<string>();
        foreach (var (ruleId, count) in _timeouts)
        {
            var text = $"Rule \"{ruleName(ruleId)}\" timed out on {count:N0} event(s); they were counted as matches.";
            if (_skipped.TryGetValue(ruleId, out var skipped))
                text += $" After {MaxTimeoutsPerRule} timeouts the rule was skipped for the remaining {skipped:N0} event(s).";
            list.Add(text + " Simplify its pattern.");
        }
        return list;
    }

    public void Process(DetectionEvent e)
    {
        EventsProcessed++;
        string? decodedUrl = null; // decoded only when a web rule needs it
        EventContext? context = null; // shared by matchers (analysers, Sigma), created only when one runs
        var isReply = _replies is not null && _replies.Observe(e);

        for (var i = 0; i < rules.Count; i++)
        {
            var r = rules[i];
            if (r.Matcher is not null)
            {
                ProcessMatcher(r, context ??= new EventContext(e), e);
                continue;
            }
            if (r.IsFirewall)
            {
                ProcessFirewall(r, _firewallWindows[i], e, isReply);
                continue;
            }
            if (r.Rule.AppliesTo == LogSource.WindowsEvent)
            {
                ProcessWindows(r, e);
                continue;
            }

            var url = decodedUrl ??= UrlDecoder.Decode(e.Url);
            if (r.Rule.Kind == RuleKind.Signature)
            {
                var value = r.Rule.Field switch
                {
                    RuleField.UserAgent => e.UserAgent ?? string.Empty,
                    RuleField.Referrer => UrlDecoder.Decode(e.Referrer),
                    RuleField.Url => url,
                    RuleField.Request => url + RequestSeparator + e.UserAgent + RequestSeparator + UrlDecoder.Decode(e.Referrer),
                    var other => FieldValue(other, e) // firewall fields: null on web events = no match
                };
                var outcome = r.Pattern is null || value is null ? MatchOutcome.NoMatch : Evaluate(r, r.Pattern, value);
                if (outcome != MatchOutcome.NoMatch)
                {
                    var hit = GetHit(r.Rule.Id, e.ClientIp);
                    hit.Add(e.Id, e.Timestamp);
                    if (outcome == MatchOutcome.Timeout)
                        hit.TimedOutEvents++;
                }
            }
            else if (r.Rule.Kind == RuleKind.Threshold && MatchesThresholdFilters(r, e, url))
            {
                var key = (r.Rule.Id, e.ClientIp);
                if (!_windows.TryGetValue(key, out var window))
                    _windows[key] = window = new SlidingWindow();

                window.Add(e.Timestamp, e.Id);
                window.DropOlderThan(e.Timestamp - r.Window);

                // Threshold reached: every event currently in the window is evidence. Events added at an earlier
                // trigger are already in the hit, so only the not-yet-added newest ones are copied (linear time;
                // copying the whole window every time was quadratic for fast scanners).
                if (window.Count >= r.Rule.Threshold)
                    window.FlushPending(GetHit(r.Rule.Id, e.ClientIp));
            }
        }
    }

    /// <summary>
    /// Firewall rules: the action and port filters apply to every kind; text fields are matched as logged
    /// (no URL decoding). Threshold and distinct-count rules work per source IP; events without a source are skipped.
    /// What exactly is counted (connections, per target host, no replies) is described in <see cref="FirewallSemantics"/>.
    /// </summary>
    private void ProcessFirewall(CompiledRule r, FirewallWindows? windows, DetectionEvent e, bool isReply)
    {
        if (r.Actions is not null && !r.Actions.Contains(e.Action))
            return;
        if (r.Ports is not null && !r.Ports.Contains(e.DestinationPort))
            return;
        if (r.InternalSourceOnly && !InternalAddress.IsInternal(e.ClientIp))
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
            hit.AddTraffic(e.Id, e.Timestamp, e.DestinationIp, e.DestinationPort, e.Action, e.ThreatName);
            if (outcome == MatchOutcome.Timeout)
                hit.TimedOutEvents++;
            return;
        }

        if (windows is null || !HasSource(e) || (isReply && r.IgnoresReplies))
            return;
        var distinct = r.Rule.Kind == RuleKind.DistinctCount;
        if ((distinct && value is null) || !MatchesFirewallPatterns(r, e, value))
            return;

        // What is counted: the different values of the field, the different connections (client ports), or every event.
        var counted = distinct ? value : r.CountsConnections && e.SourcePort is int sourcePort ? PortText(sourcePort) : null;
        var window = windows.Get(e.ClientIp, r.CountsPerTarget ? e.DestinationIp : null, e.Timestamp);
        window.Add(e, counted);
        window.DropOlderThan(e.Timestamp - r.Window);

        // Threshold reached: every event in the window is evidence (each one is copied at most once).
        if (window.Distinct >= r.Rule.Threshold)
            window.FlushPending(GetHit(r.Rule.Id, e.ClientIp));
    }

    /// <summary>"-" (or nothing) means the line had no source address: it cannot be attributed to one attacker.</summary>
    private static bool HasSource(DetectionEvent e) => !string.IsNullOrEmpty(e.ClientIp) && e.ClientIp != "-";

    /// <summary>
    /// Analyzer, Sigma and External rules: the matcher decides per event and may give a reason for the alert's "Why".
    /// A regex timeout inside a matcher is fail-closed like in <see cref="Evaluate"/> (counted as a match, reported,
    /// rule skipped for the rest of the file after <see cref="MaxTimeoutsPerRule"/> timeouts).
    /// </summary>
    private void ProcessMatcher(CompiledRule r, EventContext context, DetectionEvent e)
    {
        var id = r.Rule.Id;
        if (_timeouts.TryGetValue(id, out var count) && count >= MaxTimeoutsPerRule)
        {
            _skipped[id] = _skipped.GetValueOrDefault(id) + 1;
            return;
        }
        MatchVerdict verdict;
        try
        {
            verdict = r.Matcher!.Match(context);
        }
        catch (RegexMatchTimeoutException)
        {
            _timeouts[id] = count + 1;
            var timedOut = GetHit(id, e.ClientIp);
            timedOut.Add(e.Id, e.Timestamp);
            timedOut.TimedOutEvents++;
            return;
        }
        if (!verdict.IsMatch)
            return;
        var hit = GetHit(id, e.ClientIp);
        hit.Add(e.Id, e.Timestamp);
        hit.AddReason(verdict.Reason);
    }

    /// <summary>
    /// Optional regexes of firewall threshold / distinct-count rules: the path pattern on the message, and the
    /// pattern on the rule's field (e.g. Field EventType, Pattern ^auth$). A timeout counts as a match (fail-closed).
    /// </summary>
    private bool MatchesFirewallPatterns(CompiledRule r, DetectionEvent e, string? fieldValue)
    {
        if (r.PathPattern is not null && Evaluate(r, r.PathPattern, e.Url ?? string.Empty) == MatchOutcome.NoMatch)
            return false;
        if (r.Pattern is not null && (fieldValue is null || Evaluate(r, r.Pattern, fieldValue) == MatchOutcome.NoMatch))
            return false;
        return true;
    }

    /// <summary>
    /// Raw text of a field (no URL decoding). For firewall events <see cref="DetectionEvent.Url"/> holds the message.
    /// Null when the event does not have the field.
    /// </summary>
    public static string? FieldValue(RuleField field, DetectionEvent e) => field switch
    {
        RuleField.Url or RuleField.Message => e.Url,
        RuleField.UserAgent => e.UserAgent,
        RuleField.Referrer => e.Referrer,
        RuleField.Request => e.Url + RequestSeparator + e.UserAgent + RequestSeparator + e.Referrer,
        RuleField.EventId => e.EventId?.ToString(System.Globalization.CultureInfo.InvariantCulture),
        RuleField.EventData => EventFields.Flatten(e),
        RuleField.ThreatName => e.ThreatName,
        RuleField.RuleName => e.RuleName,
        RuleField.EventType => e.EventType,
        RuleField.DestinationIp => e.DestinationIp,
        RuleField.DestinationPort => e.DestinationPort is int p ? PortText(p) : null,
        _ => null
    };

    private static readonly string?[] PortTexts = new string?[65536];

    /// <summary>Port number as text, cached (a port scan produces millions of these).</summary>
    private static string PortText(int port) =>
        port is >= 0 and <= 65535
            ? PortTexts[port] ??= port.ToString(System.Globalization.CultureInfo.InvariantCulture)
            : port.ToString(System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>
    /// Keeps at most <paramref name="maxPerRule"/> alerts per rule (the sources with the most events). The evidence of
    /// all other sources is merged into one extra hit, so no matching event is lost (evaluation metrics stay exact),
    /// but a log with 200k fake or spoofed "IP" values cannot create 200k alerts.
    /// </summary>
    public static List<RuleHit> CapPerRule(IEnumerable<RuleHit> hits, int maxPerRule)
    {
        var result = new List<RuleHit>();
        foreach (var group in hits.GroupBy(h => h.RuleId))
        {
            var ordered = group.OrderByDescending(h => h.EventIds.Count).ThenBy(h => h.Ip, StringComparer.Ordinal).ToList();
            if (ordered.Count <= maxPerRule)
            {
                result.AddRange(ordered);
                continue;
            }
            result.AddRange(ordered.Take(maxPerRule));
            var rest = ordered.Skip(maxPerRule).ToList();
            var merged = new RuleHit(group.Key, $"{rest.Count:N0} other IPs") { MergedSources = rest.Count };
            foreach (var h in rest)
            {
                merged.AddMany(h.EventIds, h.First, h.Last);
                merged.TimedOutEvents += h.TimedOutEvents;
            }
            result.Add(merged);
        }
        return result;
    }

    /// <summary>Compiles a rule; returns null (with the reason) when it cannot be used.</summary>
    public static CompiledRule? TryCompile(DetectionRule rule, out string? error)
    {
        error = null;
        try
        {
            if (!PortSet.TryParse(rule.PortFilter, out var ports, out error)
                || !ActionSet.TryParse(rule.ActionFilter, out var actions, out error))
                return null;

            // Analyzer, Sigma and External rules bring their own logic; Pattern holds an analyser id, not a regex.
            IEventMatcher? matcher = null;
            if (EventMatchers.UsesMatcher(rule.Kind))
            {
                matcher = EventMatchers.Create(rule, out error);
                if (matcher is null)
                {
                    error ??= "The rule's logic could not be loaded.";
                    return null;
                }
            }

            var patternBacktracks = false;
            var pattern = matcher is null ? Build(rule.Pattern, out patternBacktracks) : null;
            var path = Build(rule.PathPattern, out var pathBacktracks);
            var compiled = new CompiledRule
            {
                Rule = rule,
                Matcher = matcher,
                Pattern = pattern,
                PathPattern = path,
                Window = TimeSpan.FromSeconds(rule.WindowSeconds ?? 60),
                Backtracking = patternBacktracks || pathBacktracks,
                Ports = ports,
                Actions = actions,
                CountsPerTarget = FirewallSemantics.CountsPerTarget(rule),
                CountsConnections = FirewallSemantics.CountsConnections(rule),
                InternalSourceOnly = FirewallSemantics.InternalSourceOnly(rule),
                IgnoresReplies = FirewallSemantics.IgnoresReplies(rule)
            };

            error = rule.Kind switch
            {
                RuleKind.Signature when compiled.Pattern is null => "A signature rule needs a pattern.",
                RuleKind.Threshold when rule.Threshold is not > 0 => "A threshold rule needs a threshold above 0.",
                RuleKind.Anomaly when rule.Threshold is not > 0 => "An anomaly rule needs a minimum request count above 0.",
                RuleKind.Anomaly when rule.AppliesTo != LogSource.WebAccess => "Anomaly rules only run on web access logs.",
                RuleKind.DistinctCount when rule.AppliesTo != LogSource.Firewall => "Distinct-count rules only run on firewall logs.",
                RuleKind.DistinctCount when rule.Threshold is not >= 2 =>
                    "A distinct-count rule needs a threshold of at least 2 different values.",
                RuleKind.Analyzer when rule.AppliesTo != LogSource.WebAccess => "Analysers only run on web access logs.",
                RuleKind.External when rule.AppliesTo != LogSource.WindowsEvent =>
                    "External detections only come from Windows event-log tools (Chainsaw, Hayabusa).",
                _ => null
            };
            return error is null ? compiled : null;
        }
        catch (ArgumentException ex)
        {
            error = "Invalid regular expression: " + ex.Message;
            return null;
        }
    }

    /// <summary>
    /// Compiles with the NonBacktracking engine (linear time: no catastrophic backtracking, so no timeouts and no
    /// ReDoS evasion). Patterns using constructs it does not support fall back to the classic engine with a timeout.
    /// </summary>
    public static Regex? Build(string? pattern, out bool backtracking)
    {
        backtracking = false;
        if (string.IsNullOrWhiteSpace(pattern))
            return null;
        try
        {
            return new Regex(pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, RegexTimeout);
        }
        catch (NotSupportedException)
        {
            backtracking = true;
            return new Regex(pattern, RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout);
        }
    }

    private bool MatchesThresholdFilters(CompiledRule r, DetectionEvent e, string decodedUrl) =>
        (r.Rule.MethodFilter is null || string.Equals(r.Rule.MethodFilter, e.Method, StringComparison.OrdinalIgnoreCase))
        && (r.Rule.StatusFilter is null || r.Rule.StatusFilter == e.StatusCode)
        && (r.PathPattern is null || Evaluate(r, r.PathPattern, decodedUrl) != MatchOutcome.NoMatch);

    /// <summary>
    /// Runs one regex of a rule. A timeout is fail-closed (counted as a match and reported), so an attacker cannot
    /// hide a payload behind input that makes a weak pattern backtrack. After <see cref="MaxTimeoutsPerRule"/>
    /// timeouts the rule is skipped for the rest of the file (reported as well) so the worker is not blocked for hours.
    /// </summary>
    private MatchOutcome Evaluate(CompiledRule r, Regex regex, string input)
    {
        var id = r.Rule.Id;
        if (_timeouts.TryGetValue(id, out var count) && count >= MaxTimeoutsPerRule)
        {
            _skipped[id] = _skipped.GetValueOrDefault(id) + 1;
            return MatchOutcome.NoMatch;
        }
        var outcome = Match(regex, input);
        if (outcome == MatchOutcome.Timeout)
            _timeouts[id] = count + 1;
        return outcome;
    }

    public static MatchOutcome Match(Regex regex, string input)
    {
        try
        {
            return regex.IsMatch(input) ? MatchOutcome.Match : MatchOutcome.NoMatch;
        }
        catch (RegexMatchTimeoutException)
        {
            return MatchOutcome.Timeout;
        }
    }

    private RuleHit GetHit(int ruleId, string ip)
    {
        if (!_hits.TryGetValue((ruleId, ip), out var hit))
            _hits[(ruleId, ip)] = hit = new RuleHit(ruleId, ip);
        return hit;
    }
}

/// <summary>
/// Events of one (threshold rule, IP) inside the time window, oldest first. <see cref="Pending"/> counts the newest
/// events that are not yet evidence; all older events in the window already are (invariant).
/// </summary>
internal sealed class SlidingWindow
{
    private readonly List<(DateTimeOffset Ts, long Id)> _items = [];
    private int _head;

    public int Count => _items.Count - _head;
    public int Pending { get; private set; }

    public void Add(DateTimeOffset ts, long id)
    {
        _items.Add((ts, id));
        Pending++;
    }

    /// <summary>Removes events older than <paramref name="cutoff"/> (the newest event always stays).</summary>
    public void DropOlderThan(DateTimeOffset cutoff)
    {
        while (Count > 1 && _items[_head].Ts < cutoff)
            _head++;
        if (Pending > Count)
            Pending = Count;
        // Reclaim memory now and then instead of shifting the list on every event.
        if (_head > 1024 && _head > _items.Count / 2)
        {
            _items.RemoveRange(0, _head);
            _head = 0;
        }
    }

    /// <summary>Adds the pending (newest) events to the hit; afterwards the whole window is evidence.</summary>
    public void FlushPending(RuleHit hit)
    {
        for (var i = _items.Count - Pending; i < _items.Count; i++)
            hit.Add(_items[i].Id, _items[i].Ts);
        Pending = 0;
    }
}

/// <summary>The open windows of one firewall rule: one per source IP, or per source and target host.</summary>
internal sealed class FirewallWindows(TimeSpan length, int idleLimit)
{
    private readonly Dictionary<(string Source, string Target), FirewallWindow> _windows = [];
    private int _cleanupAt;

    public int Count => _windows.Count;

    public FirewallWindow Get(string source, string? target, DateTimeOffset now)
    {
        // Removes windows whose newest event is older than the window length: with events in timestamp order the next
        // event of that source would drop all their events anyway, so the evidence stays identical. A clean-up visits
        // every window, but only after their number has doubled since the last one: linear overall.
        if (_windows.Count >= Math.Max(idleLimit, _cleanupAt))
        {
            var cutoff = now - length;
            foreach (var (k, w) in _windows)
                if (w.Newest < cutoff)
                    _windows.Remove(k);
            _cleanupAt = _windows.Count * 2;
        }

        var key = (source, target ?? string.Empty);
        if (!_windows.TryGetValue(key, out var window))
            _windows[key] = window = new FirewallWindow();
        return window;
    }
}

/// <summary>
/// Firewall events of one source (and target) inside the time window, oldest first, with a value -> count map so the
/// number of DIFFERENT values (ports, hosts, connections) is known in O(1); events without a value count one by one.
/// Like <see cref="SlidingWindow"/>, <see cref="Pending"/> counts the newest events that are not evidence yet.
/// </summary>
internal sealed class FirewallWindow
{
    private readonly record struct Item(DateTimeOffset Ts, long Id, string? Value, string? DestinationIp, int? DestinationPort,
        FirewallAction? Action);

    private readonly List<Item> _items = new(1); // most sources have a single event: do not reserve four
    private Dictionary<string, int>? _counts;
    private int _head;
    private int _withoutValue;

    public int Count => _items.Count - _head;
    public int Pending { get; private set; }
    public DateTimeOffset Newest => _items[^1].Ts;

    /// <summary>Number of different values among the events in the window.</summary>
    public int Distinct => _withoutValue + (_counts?.Count ?? 0);

    public void Add(DetectionEvent e, string? value)
    {
        _items.Add(new Item(e.Timestamp, e.Id, value, e.DestinationIp, e.DestinationPort, e.Action));
        Pending++;
        if (value is null)
        {
            _withoutValue++;
            return;
        }
        _counts ??= new Dictionary<string, int>(StringComparer.Ordinal);
        _counts[value] = _counts.GetValueOrDefault(value) + 1;
    }

    /// <summary>Removes events older than <paramref name="cutoff"/> (the newest event always stays).</summary>
    public void DropOlderThan(DateTimeOffset cutoff)
    {
        while (Count > 1 && _items[_head].Ts < cutoff)
        {
            if (_items[_head].Value is not { } value)
                _withoutValue--;
            else if (_counts![value] == 1)
                _counts.Remove(value);
            else
                _counts[value]--;
            _head++;
        }
        if (Pending > Count)
            Pending = Count;
        // Reclaim memory now and then instead of shifting the list on every event.
        if (_head > 1024 && _head > _items.Count / 2)
        {
            _items.RemoveRange(0, _head);
            _head = 0;
        }
    }

    /// <summary>Adds the pending (newest) events to the hit; afterwards the whole window is evidence.</summary>
    public void FlushPending(RuleHit hit)
    {
        for (var i = _items.Count - Pending; i < _items.Count; i++)
        {
            var item = _items[i];
            hit.AddTraffic(item.Id, item.Ts, item.DestinationIp, item.DestinationPort, item.Action);
        }
        Pending = 0;
    }
}

/// <summary>
/// Recognises the second half of a connection: a packet from A:p to B is a reply when B connected to A:p before.
/// Flow logs (AWS VPC) and packet logs write both directions; without this, every busy server looks like a port
/// scanner or sweeper of its own clients. Blocked connections get no reply, so they are not remembered, and a scan
/// from a fixed source port (nmap -g 53) is not mistaken for replies unless the target really uses that service.
/// Memory is bounded: two generations of at most <see cref="MaxPerGeneration"/> (client, server, port) entries.
/// </summary>
internal sealed class ReplyTracker
{
    private const int MaxPerGeneration = 100_000;
    private static readonly TimeSpan MaxGenerationAge = TimeSpan.FromMinutes(15);

    private HashSet<(string Client, string Server, int Port)> _current = [];
    private HashSet<(string Client, string Server, int Port)> _previous = [];
    private DateTimeOffset? _started;

    /// <summary>Remembers the event's connection; returns true when the event is a reply to an earlier one.</summary>
    public bool Observe(DetectionEvent e)
    {
        if (e.DestinationIp is not { } destination || e.SourcePort is not int sourcePort || e.DestinationPort is not int destinationPort
            || sourcePort == 0 || destinationPort == 0)
            return false;
        _started ??= e.Timestamp;
        if (_current.Count >= MaxPerGeneration || e.Timestamp - _started > MaxGenerationAge)
        {
            (_previous, _current) = (_current, _previous);
            _current.Clear();
            _started = e.Timestamp;
        }

        var asReply = (destination, e.ClientIp, sourcePort);
        if (_current.Contains(asReply))
            return true;
        if (_previous.Contains(asReply))
        {
            _current.Add(asReply); // still in use
            return true;
        }
        // A packet from a service port to a client port is the second half of something that started earlier (or a
        // scan): never remember it as a request, or the real request would look like the reply.
        if (e.Action is not (FirewallAction.Deny or FirewallAction.Drop or FirewallAction.Reject)
            && !(sourcePort < 1024 && destinationPort >= 1024))
            _current.Add((e.ClientIp, destination, destinationPort));
        return false;
    }
}
