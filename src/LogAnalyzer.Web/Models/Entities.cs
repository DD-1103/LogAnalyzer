using System.Text.Json;
using Microsoft.AspNetCore.Identity;

namespace LogAnalyzer.Web.Models;

public class AppUser : IdentityUser
{
    public string FullName { get; set; } = string.Empty;

    /// <summary>Disabled by an administrator: cannot sign in (the account and its history are kept).</summary>
    public bool IsDisabled { get; set; }

    /// <summary>Analysts only: SOC 1 or SOC 2 (decides who may close alerts). Null for administrators.</summary>
    public AnalystTier? Tier { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? LastLoginAt { get; set; }

    /// <summary>Set for seeded accounts and passwords chosen by an administrator: the user must pick a new password first.</summary>
    public bool MustChangePassword { get; set; }

    // When the user last opened these pages; drives the "new since last visit" nav badges.
    public DateTime? AlertsSeenAt { get; set; }
    public DateTime? RulesSeenAt { get; set; }
}

public class LogFile
{
    public int Id { get; set; }
    public string FileName { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public DateTime UploadedAt { get; set; } = DateTime.UtcNow;

    /// <summary>Null once the uploader's account was deleted; <see cref="UploadedByName"/> keeps who it was.</summary>
    public string? UploadedById { get; set; }
    public AppUser? UploadedBy { get; set; }
    public string? UploadedByName { get; set; }

    /// <summary>Uploader for display, also after the account was deleted.</summary>
    public string UploaderDisplay => UploadedBy?.Email ?? (UploadedByName is null ? "unknown" : UploadedByName + " (deleted user)");

    public LogFileStatus Status { get; set; } = LogFileStatus.Pending;

    /// <summary>Web access log or firewall log (set when the file is parsed); rules only run on their kind.</summary>
    public LogSource Source { get; set; } = LogSource.WebAccess;

    /// <summary>Detected (or chosen) format, e.g. "Fortinet FortiGate"; several when a collector mixes devices.</summary>
    public string? Format { get; set; }

    /// <summary>Format id chosen on upload ("auto" or null = detect from the first lines).</summary>
    public string? RequestedFormat { get; set; }

    public int TotalLines { get; set; }
    public int ParsedLines { get; set; }
    public int FailedLines { get; set; }
    public string? ErrorMessage { get; set; }
    public DateTime? ProcessedAt { get; set; }

    /// <summary>Notes from the last detection run, e.g. rules whose regex timed out.</summary>
    public string? DetectionWarnings { get; set; }

    // Performance measurements for RQ3 (parse + bulk insert, and detection incl. anomaly model).
    public long? ParseMilliseconds { get; set; }
    public long? DetectionMilliseconds { get; set; }

    /// <summary>Times processing was started since the last success; protects against crash loops on start-up.</summary>
    public int ProcessingAttempts { get; set; }

    public ICollection<LogEvent> Events { get; set; } = new List<LogEvent>();
    public ICollection<Alert> Alerts { get; set; } = new List<Alert>();
}

/// <summary>
/// Requests per hour of one log file (all / flagged as malicious), computed once after detection so the dashboard
/// does not have to aggregate millions of events on every page load.
/// </summary>
public class LogFileHourStat
{
    public int LogFileId { get; set; }
    /// <summary>Start of the hour, in the time zone of the log (as written in the log lines).</summary>
    public DateTime Hour { get; set; }
    public int Total { get; set; }
    public int Flagged { get; set; }
}

/// <summary>One parsed line of an access log (Combined Log Format).</summary>
public class LogEvent
{
    public long Id { get; set; }

    public int LogFileId { get; set; }
    public LogFile? LogFile { get; set; }

    public int LineNumber { get; set; }
    public string ClientIp { get; set; } = string.Empty;
    public DateTimeOffset Timestamp { get; set; }
    public string Method { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string? Protocol { get; set; }
    public int StatusCode { get; set; }
    public long? ResponseSize { get; set; }
    public string? Referrer { get; set; }
    public string? UserAgent { get; set; }
    public string RawLine { get; set; } = string.Empty;

    // Firewall / network fields (null for web access logs). For firewall events ClientIp = source address,
    // Method = action word (e.g. "DENY"), Url = message / summary, StatusCode = 0 (see ParsedLine.Network).
    public string? DestinationIp { get; set; }
    public int? SourcePort { get; set; }
    public int? DestinationPort { get; set; }
    /// <summary>Transport protocol in lower case: tcp, udp, icmp, ipv6-icmp, gre, esp, ... or the protocol number.</summary>
    public string? Transport { get; set; }
    public FirewallAction? Action { get; set; }
    /// <summary>Vendor event type in lower case: traffic, threat, auth, vpn, system, ...</summary>
    public string? EventType { get; set; }
    public string? RuleName { get; set; }
    public string? ThreatName { get; set; }
    /// <summary>Firewall host name / serial that wrote the line; for Windows events the computer name.</summary>
    public string? Device { get; set; }

    // Windows event fields (null for web and firewall logs). For Windows events Url = message / summary,
    // Method = level ("INFORMATION", "WARNING", ...), ClientIp = remote address of the event or the computer name.
    public int? EventId { get; set; }
    /// <summary>Event log channel, e.g. Security, System, Microsoft-Windows-Sysmon/Operational.</summary>
    public string? Channel { get; set; }
    /// <summary>Event provider, e.g. Microsoft-Windows-Security-Auditing.</summary>
    public string? Provider { get; set; }
    /// <summary>Account the event is about (TargetUserName / SubjectUserName / EvtxECmd UserName).</summary>
    public string? UserName { get; set; }
    /// <summary>Event data as a JSON object of name/value strings (EventData / UserData of the record).</summary>
    public string? Fields { get; set; }
}

public class DetectionRule
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public AttackType AttackType { get; set; }
    public Severity Severity { get; set; }
    public RuleKind Kind { get; set; }

    // Signature rules
    public RuleField Field { get; set; } = RuleField.Url;
    public string? Pattern { get; set; }

    // Threshold rules: count events matching the filters per IP inside a sliding window
    public int? Threshold { get; set; }
    public int? WindowSeconds { get; set; }
    public string? MethodFilter { get; set; }   // e.g. "POST"
    public string? PathPattern { get; set; }    // regex on URL, e.g. "login"
    public int? StatusFilter { get; set; }      // e.g. 404

    /// <summary>Kind of log the rule runs on (web rules never run on firewall files and vice versa).</summary>
    public LogSource AppliesTo { get; set; } = LogSource.WebAccess;

    // Firewall filters (Threshold, DistinctCount and Signature rules on firewall logs)
    /// <summary>Comma-separated actions, e.g. "Deny,Drop,Reject"; null = any action.</summary>
    public string? ActionFilter { get; set; }
    /// <summary>Comma-separated destination ports / ranges, e.g. "22,23,3389,5900-5902"; null = any port.</summary>
    public string? PortFilter { get; set; }

    // Anomaly rules: Threshold = minimum requests per IP, ScoreThreshold = Isolation Forest score (0.5-1)
    public double? ScoreThreshold { get; set; }

    /// <summary>Sigma rules: the rule's YAML. Analysers: optional settings. Null for regex rules.</summary>
    public string? Definition { get; set; }
    /// <summary>Who wrote the rule (Sigma / Chainsaw "author"); alerts must keep it (Detection Rule License 1.1).</summary>
    public string? Author { get; set; }
    /// <summary>Where the rule comes from (link to the Sigma rule, CVE advisory, ...).</summary>
    public string? ReferenceUrl { get; set; }
    /// <summary>MITRE ATT&amp;CK technique ids, e.g. "T1190" or "T1059.001, T1027"; null = derived from the attack type.</summary>
    public string? Technique { get; set; }
    /// <summary>Sigma rule id, or the rule name used by an external tool (Chainsaw, Hayabusa) for External rules.</summary>
    public string? ExternalId { get; set; }
    /// <summary>builtin, user, sigma, chainsaw or hayabusa (see <see cref="RuleOrigins"/>).</summary>
    public string? Origin { get; set; }

    public bool IsEnabled { get; set; } = true;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public ICollection<Alert> Alerts { get; set; } = new List<Alert>();
}

public class Alert
{
    public long Id { get; set; }
    public string Title { get; set; } = string.Empty;

    public int RuleId { get; set; }
    public DetectionRule? Rule { get; set; }

    public int LogFileId { get; set; }
    public LogFile? LogFile { get; set; }

    public string SourceIp { get; set; } = string.Empty;
    public AttackType AttackType { get; set; }
    public Severity Severity { get; set; }
    public AlertStatus Status { get; set; } = AlertStatus.New;

    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }
    public int EventCount { get; set; }

    // Anomaly alerts: Isolation Forest score and the features that made the IP stand out.
    public double? Score { get; set; }
    public string? Details { get; set; }

    /// <summary>Did the attack work? Set after detection from status codes, response sizes and later events.</summary>
    public AttackOutcome Outcome { get; set; } = AttackOutcome.Unknown;
    /// <summary>Why the outcome was chosen, e.g. "3 of 12 requests returned 200 with 40x the normal response size".</summary>
    public string? OutcomeNote { get; set; }
    /// <summary>MITRE ATT&amp;CK tactic, e.g. "Initial Access".</summary>
    public string? Tactic { get; set; }
    /// <summary>MITRE ATT&amp;CK technique ids, e.g. "T1190".</summary>
    public string? Technique { get; set; }
    /// <summary>Author of the rule (kept for Sigma / Chainsaw rules, Detection Rule License 1.1).</summary>
    public string? RuleAuthor { get; set; }

    /// <summary>The incident this alert belongs to (null = not correlated).</summary>
    public int? IncidentId { get; set; }
    public Incident? Incident { get; set; }

    // Set when threat intelligence changed the severity (e.g. GreyNoise says the IP is a benign scanner).
    public Severity? OriginalSeverity { get; set; }
    public string? SeverityNote { get; set; }

    public string? Notes { get; set; }
    public string? AssignedToId { get; set; }
    public AppUser? AssignedTo { get; set; }

    /// <summary>Set when a SOC 1 analyst hands the alert over to SOC 2.</summary>
    public DateTime? EscalatedAt { get; set; }
    public string? EscalatedBy { get; set; }
    /// <summary>Account id of the escalating analyst (no foreign key: the account may be deleted later).</summary>
    public string? EscalatedById { get; set; }
    public string? EscalationReason { get; set; }

    /// <summary>When the SOC 2 owner (<see cref="AssignedToId"/>) took the escalation.</summary>
    public DateTime? ClaimedAt { get; set; }

    /// <summary>The SOC 2 owner's decision; only the owner can set or change it.</summary>
    public EscalationVerdict? Verdict { get; set; }
    public DateTime? VerdictAt { get; set; }
    public string? VerdictBy { get; set; }

    public ICollection<AlertComment> Comments { get; set; } = new List<AlertComment>();

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public ICollection<AlertEvidence> Evidence { get; set; } = new List<AlertEvidence>();
}

/// <summary>
/// Several alerts about one attacker (IP address) or host, grouped by the correlation step: a kill-chain view with a
/// risk score, so analysts work on one case instead of many separate alerts.
/// </summary>
public class Incident
{
    public int Id { get; set; }
    public string Title { get; set; } = string.Empty;
    /// <summary>The IP address, host or account the alerts share.</summary>
    public string Entity { get; set; } = string.Empty;
    /// <summary>Ip, Host or User.</summary>
    public string EntityKind { get; set; } = "Ip";
    public Severity Severity { get; set; }
    public IncidentStatus Status { get; set; } = IncidentStatus.Open;
    /// <summary>0-100: severities, outcomes, number of ATT&amp;CK tactics, threat intel and anomaly scores combined.</summary>
    public int RiskScore { get; set; }
    /// <summary>ATT&amp;CK tactics in kill-chain order, comma separated.</summary>
    public string? Tactics { get; set; }
    /// <summary>ATT&amp;CK technique ids, comma separated.</summary>
    public string? Techniques { get; set; }
    public int AlertCount { get; set; }
    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }
    /// <summary>Plain-language story of the incident (what happened in which order, what worked).</summary>
    public string? Summary { get; set; }
    public string? Notes { get; set; }
    public string? AssignedToId { get; set; }
    public AppUser? AssignedTo { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;

    public ICollection<Alert> Alerts { get; set; } = new List<Alert>();
}

/// <summary>
/// Names of default rules that were seeded once. A default rule is added to existing databases only if its name is
/// not here, so a default rule an admin deleted does not come back at the next start.
/// </summary>
public class SeededRule
{
    public string Name { get; set; } = string.Empty;
    public DateTime SeededAt { get; set; } = DateTime.UtcNow;
}

/// <summary>Values of <see cref="DetectionRule.Origin"/>.</summary>
public static class RuleOrigins
{
    public const string Builtin = "builtin";
    public const string User = "user";
    public const string Sigma = "sigma";
    public const string Chainsaw = "chainsaw";
    public const string Hayabusa = "hayabusa";
}

/// <summary>Links an alert to the log lines that triggered it.</summary>
public class AlertEvidence
{
    public long Id { get; set; }
    public long AlertId { get; set; }
    public Alert? Alert { get; set; }
    public long LogEventId { get; set; }
    public LogEvent? LogEvent { get; set; }
}

/// <summary>Cached enrichment data for an IP address.</summary>
public class IpInfo
{
    public string Ip { get; set; } = string.Empty;
    public string? CountryCode { get; set; }
    public string? CountryName { get; set; }
    public string? City { get; set; }
    public double? Latitude { get; set; }
    public double? Longitude { get; set; }
    public int? AbuseScore { get; set; }
    public DateTime LastChecked { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// Cached answer of one threat-intelligence provider (AbuseIPDB, GreyNoise, VirusTotal) about one IP.
/// One row per (Ip, Provider); refreshed after <c>Enrichment:CacheDays</c> or on demand.
/// </summary>
public class IpReputation
{
    public long Id { get; set; }
    public string Ip { get; set; } = string.Empty;
    /// <summary>IP address, domain or file hash (the column is still called Ip for compatibility).</summary>
    public IndicatorType Kind { get; set; } = IndicatorType.Ip;
    public string Provider { get; set; } = string.Empty;
    public ThreatVerdict Verdict { get; set; }

    /// <summary>0-100 where the provider gives a score (AbuseIPDB confidence, VirusTotal % of engines).</summary>
    public int? Score { get; set; }

    public string? Summary { get; set; }

    /// <summary>Provider-specific details as a JSON object of label -> value (ISP, last seen, ...).</summary>
    public string? AttributesJson { get; set; }

    /// <summary>The provider's own wording of its verdict (shown on the vendor card).</summary>
    public string? VendorVerdict { get; set; }

    public string? Error { get; set; }
    public DateTime CheckedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Set when the last refresh failed (rate limit, key rejected, timeout) but an earlier good answer was kept:
    /// the verdict above is still the one from <see cref="CheckedAt"/>.
    /// </summary>
    public DateTime? LastAttemptAt { get; set; }
    public string? LastAttemptError { get; set; }

    /// <summary>A real answer from the provider (not an error or a skipped lookup).</summary>
    public bool HasVerdict => Verdict is not (ThreatVerdict.Error or ThreatVerdict.Skipped);

    public Dictionary<string, string> GetAttributes()
    {
        if (string.IsNullOrEmpty(AttributesJson))
            return [];
        try
        {
            return JsonSerializer.Deserialize<Dictionary<string, string>>(AttributesJson) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }
}

/// <summary>One audited user action (login, upload, rule change, triage, export...).</summary>
public class AuditEntry
{
    public long Id { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public string? UserName { get; set; }
    public string Action { get; set; } = string.Empty;
    public string? Target { get; set; }
    public string? Details { get; set; }
    public string? IpAddress { get; set; }
}

/// <summary>A note on an alert by any analyst: second opinions, escalation reasons and verdict explanations.</summary>
public class AlertComment
{
    public long Id { get; set; }
    public long AlertId { get; set; }
    public Alert? Alert { get; set; }

    /// <summary>No foreign key: comments stay when the author's account is deleted.</summary>
    public string? AuthorId { get; set; }
    public string AuthorName { get; set; } = string.Empty;
    public string Text { get; set; } = string.Empty;

    /// <summary>"comment", "escalation", "claim", "release" or "verdict" - drives the icon in the timeline.</summary>
    public string Kind { get; set; } = "comment";
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

/// <summary>An in-app notification for one user (bell in the navigation).</summary>
public class Notification
{
    public long Id { get; set; }
    public string UserId { get; set; } = string.Empty;
    public AppUser? User { get; set; }

    public string Title { get; set; } = string.Empty;
    public string? Body { get; set; }
    /// <summary>Local URL to open (always app-relative, e.g. /Alerts/Details/67).</summary>
    public string? Link { get; set; }
    /// <summary>"escalation", "claim", "verdict" or "comment".</summary>
    public string Kind { get; set; } = "info";
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>Set the first time the user opens the bell; only read notifications can be deleted.</summary>
    public DateTime? ReadAt { get; set; }
}
