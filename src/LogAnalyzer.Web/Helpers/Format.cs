using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Helpers;

public static class Format
{
    public static string Bytes(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB"];
        double size = bytes;
        var unit = 0;
        while (size >= 1024 && unit < units.Length - 1)
        {
            size /= 1024;
            unit++;
        }
        return $"{size:0.#} {units[unit]}";
    }

    public static string StatusBadge(LogFileStatus status) => status switch
    {
        LogFileStatus.Pending => "text-bg-secondary",
        LogFileStatus.Processing => "text-bg-info",
        LogFileStatus.Analyzing => "text-bg-primary",
        LogFileStatus.Completed => "text-bg-success",
        LogFileStatus.Failed => "text-bg-danger",
        LogFileStatus.Deleting => "text-bg-dark",
        _ => "text-bg-secondary"
    };

    public static bool IsBusy(LogFileStatus status) =>
        status is LogFileStatus.Pending or LogFileStatus.Processing or LogFileStatus.Analyzing or LogFileStatus.Deleting;

    public static string SeverityBadge(Severity severity) => severity switch
    {
        Severity.Critical => "text-bg-danger",
        Severity.High => "text-bg-warning",
        Severity.Medium => "text-bg-info",
        _ => "text-bg-secondary"
    };

    public static string AlertStatusBadge(AlertStatus status) => status switch
    {
        AlertStatus.New => "text-bg-danger",
        AlertStatus.Investigating => "text-bg-warning",
        AlertStatus.FalsePositive => "text-bg-secondary",
        AlertStatus.Closed => "text-bg-success",
        _ => "text-bg-secondary"
    };

    public static string AttackLabel(AttackType type) => type switch
    {
        AttackType.SqlInjection => "SQL injection",
        AttackType.Xss => "XSS",
        AttackType.PathTraversal => "Path traversal / LFI",
        AttackType.BruteForce => "Brute force",
        AttackType.Scanner => "Scanner",
        AttackType.DirectoryEnumeration => "Directory enumeration",
        AttackType.Anomaly => "Anomaly",
        AttackType.PortScan => "Port scan",
        AttackType.NetworkSweep => "Network sweep",
        AttackType.Intrusion => "Intrusion",
        AttackType.BlockedTraffic => "Blocked traffic",
        AttackType.SuspiciousOutbound => "Suspicious outbound",
        AttackType.AuthenticationFailure => "Authentication failure",
        AttackType.CommandInjection => "Command injection",
        AttackType.CodeInjection => "Code injection",
        AttackType.TemplateInjection => "Template injection (SSTI)",
        AttackType.JndiInjection => "JNDI / Log4Shell injection",
        AttackType.Ssrf => "SSRF",
        AttackType.Xxe => "XML external entity (XXE)",
        AttackType.NoSqlInjection => "NoSQL injection",
        AttackType.LdapInjection => "LDAP injection",
        AttackType.CrlfInjection => "CRLF injection",
        AttackType.OpenRedirect => "Open redirect",
        AttackType.WebShell => "Web shell",
        AttackType.SensitiveFileAccess => "Sensitive file probing",
        AttackType.ExploitAttempt => "Known exploit (CVE)",
        AttackType.RemoteFileInclusion => "Remote file inclusion",
        AttackType.ProtocolAbuse => "Protocol abuse",
        AttackType.AccountManipulation => "Account manipulation",
        AttackType.LogTampering => "Log tampering",
        AttackType.Persistence => "Persistence",
        AttackType.SuspiciousExecution => "Suspicious execution",
        AttackType.CredentialTheft => "Credential theft",
        AttackType.LateralMovement => "Lateral movement",
        AttackType.Malware => "Malware",
        AttackType.DefenseEvasion => "Defense evasion",
        AttackType.Discovery => "Discovery",
        AttackType.ExternalDetection => "Other detection",
        _ => type.ToString()
    };

    /// <summary>Attack types found in firewall logs (used to group the attack-type lists).</summary>
    public static bool IsNetworkAttack(AttackType type) => type is AttackType.PortScan or AttackType.NetworkSweep
        or AttackType.Intrusion or AttackType.BlockedTraffic or AttackType.SuspiciousOutbound or AttackType.AuthenticationFailure;

    /// <summary>Attack types found in Windows event logs (used to group the attack-type lists).</summary>
    public static bool IsWindowsAttack(AttackType type) => type is >= AttackType.AccountManipulation and <= AttackType.ExternalDetection;

    /// <summary>Which kind of log an attack type belongs to (for grouping lists and choosing the evidence view).</summary>
    public static LogSource SourceOf(AttackType type) =>
        IsWindowsAttack(type) ? LogSource.WindowsEvent : IsNetworkAttack(type) ? LogSource.Firewall : LogSource.WebAccess;

    public static string FieldLabel(RuleField field) => field switch
    {
        RuleField.Url => "URL",
        RuleField.UserAgent => "User agent",
        RuleField.Referrer => "Referrer",
        RuleField.Message => "Message",
        RuleField.ThreatName => "Threat name",
        RuleField.RuleName => "Firewall rule name",
        RuleField.EventType => "Event type",
        RuleField.DestinationPort => "Destination port",
        RuleField.DestinationIp => "Destination IP",
        RuleField.Request => "Request (URL, user agent, referrer)",
        RuleField.EventId => "Event ID",
        RuleField.EventData => "Event data",
        _ => field.ToString()
    };

    public static string KindLabel(RuleKind kind) => kind switch
    {
        RuleKind.DistinctCount => "Distinct count",
        RuleKind.Analyzer => "Analyser",
        RuleKind.External => "External tool",
        _ => kind.ToString()
    };

    public static string SourceLabel(LogSource source) => source switch
    {
        LogSource.Firewall => "Firewall",
        LogSource.WindowsEvent => "Windows events",
        _ => "Web access"
    };

    /// <summary>Icon and chip class of the kind of log a rule or file belongs to.</summary>
    public static (string Icon, string Chip) SourceStyle(LogSource source) => source switch
    {
        LogSource.Firewall => ("bi-bricks", "lg-chip-firewall"),
        LogSource.WindowsEvent => ("bi-windows", "lg-chip-windows"),
        _ => ("bi-globe2", "lg-chip-web")
    };

    public static string OutcomeLabel(AttackOutcome outcome) => outcome switch
    {
        AttackOutcome.Blocked => "Blocked",
        AttackOutcome.Attempted => "Attempted",
        AttackOutcome.PossiblySuccessful => "Possibly successful",
        AttackOutcome.Successful => "Successful",
        _ => "Not assessed"
    };

    /// <summary>Badge class of an outcome: success stands out, blocked attempts recede.</summary>
    public static string OutcomeBadge(AttackOutcome outcome) => outcome switch
    {
        AttackOutcome.Successful => "text-bg-danger",
        AttackOutcome.PossiblySuccessful => "text-bg-warning",
        AttackOutcome.Attempted => "text-bg-info",
        AttackOutcome.Blocked => "text-bg-success",
        _ => "text-bg-secondary"
    };

    public static string IncidentStatusBadge(IncidentStatus status) => status switch
    {
        IncidentStatus.Open => "text-bg-danger",
        IncidentStatus.Investigating => "text-bg-warning",
        _ => "text-bg-secondary"
    };

    public static string FirewallActionBadge(FirewallAction? action) => action switch
    {
        FirewallAction.Allow => "text-bg-success",
        FirewallAction.Deny or FirewallAction.Drop or FirewallAction.Reject => "text-bg-danger",
        FirewallAction.Alert => "text-bg-warning",
        _ => "text-bg-secondary"
    };

    public static string Percent(double value) => (value * 100).ToString("0.0") + "%";

    /// <summary>AbuseIPDB confidence score colour: 75+ = very likely malicious.</summary>
    public static string AbuseBadge(int score) => score switch
    {
        >= 75 => "text-bg-danger",
        >= 25 => "text-bg-warning",
        _ => "text-bg-secondary"
    };

    /// <summary>
    /// Makes a value safe for CSV: quotes it, and neutralises leading =, +, -, @ so that
    /// attacker-controlled log data cannot run as a formula when the file is opened in Excel (CSV injection).
    /// </summary>
    public static string Csv(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return "\"\"";
        // Spreadsheets skip leading spaces / line breaks and also accept full-width signs as formula starters.
        var first = value.TrimStart(' ', '\u00A0', '\u3000');
        if (value[0] is '\t' or '\r' or '\n' || (first.Length > 0 && FormulaStart.Contains(first[0])))
            value = "'" + value;
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }

    private const string FormulaStart = "=+-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20";

    public static string HttpStatusClass(int code) => code switch
    {
        >= 500 => "text-danger",
        >= 400 => "text-warning",
        >= 300 => "text-info",
        _ => "text-success"
    };

    /// <summary>Icon and tint of each threat-intel vendor (no vendor logos: plain icons, one colour per vendor).</summary>
    public static (string Icon, string Tint) VendorStyle(string slug) => slug switch
    {
        "abuseipdb" => ("bi-flag-fill", "lg-tint-red"),
        "greynoise" => ("bi-broadcast", "lg-tint-teal"),
        "virustotal" => ("bi-shield-fill-check", "lg-tint-blue"),
        "gti" => ("bi-google", "lg-tint-indigo"),
        "recordedfuture" => ("bi-bullseye", "lg-tint-orange"),
        "otx" => ("bi-people-fill", "lg-tint-green"),
        "threatfox" => ("bi-bug-fill", "lg-tint-red"),
        "urlhaus" => ("bi-link-45deg", "lg-tint-orange"),
        "malwarebazaar" => ("bi-archive-fill", "lg-tint-gray"),
        _ => ("bi-globe2", "lg-tint-gray")
    };

    /// <summary>CSS tone of a provider verdict (vendor cards, legend).</summary>
    public static string VerdictTone(ThreatVerdict verdict) => verdict switch
    {
        ThreatVerdict.Malicious => "malicious",
        ThreatVerdict.Suspicious => "suspicious",
        ThreatVerdict.Benign => "benign",
        ThreatVerdict.Error => "failed",
        ThreatVerdict.Skipped => "skipped",
        _ => "none"
    };

    public static string VerdictLabel(ThreatVerdict verdict) => verdict switch
    {
        ThreatVerdict.NotFound => "No record",
        ThreatVerdict.Unknown => "No detection",
        ThreatVerdict.Error => "Failed",
        _ => verdict.ToString()
    };

    public static string ConsensusTone(LogAnalyzer.Web.Services.ConsensusVerdict verdict) => verdict switch
    {
        LogAnalyzer.Web.Services.ConsensusVerdict.Malicious => "malicious",
        LogAnalyzer.Web.Services.ConsensusVerdict.Suspicious => "suspicious",
        LogAnalyzer.Web.Services.ConsensusVerdict.Benign => "benign",
        LogAnalyzer.Web.Services.ConsensusVerdict.NoThreatFound => "clean",
        _ => "none"
    };

    public static string VerdictBadge(ThreatVerdict verdict) => verdict switch
    {
        ThreatVerdict.Malicious => "text-bg-danger",
        ThreatVerdict.Suspicious => "text-bg-warning",
        ThreatVerdict.Benign => "text-bg-success",
        ThreatVerdict.Error => "text-bg-dark border border-danger-subtle",
        ThreatVerdict.Skipped => "text-bg-dark border",
        _ => "text-bg-secondary"
    };

    /// <summary>Compact label for tables: "AbuseIPDB 87%", "GreyNoise benign", "VT 5/94".</summary>
    public static string ReputationShort(IpReputation r)
    {
        var a = r.GetAttributes();
        return r.Provider switch
        {
            "AbuseIPDB" when r.Score is int s => $"AbuseIPDB {s}%",
            "GreyNoise" when a.TryGetValue("Classification", out var c) => $"GreyNoise {c}",
            "GreyNoise" when r.Verdict == ThreatVerdict.NotFound => "GreyNoise: not noise",
            "VirusTotal" when a.TryGetValue("Malicious", out var m) => $"VT {m} malicious",
            _ => $"{r.Provider} {r.Verdict.ToString().ToLowerInvariant()}"
        };
    }

    /// <summary>"01:02:03", with the days in front from 24 hours on ("2 d 01:02:03").</summary>
    public static string Duration(TimeSpan value)
    {
        var time = value.Duration();
        return (time.Days > 0 ? $"{time.Days} d " : "") + time.ToString(@"hh\:mm\:ss");
    }

    public static string TimeAgo(DateTime utc)
    {
        var d = DateTime.UtcNow - utc;
        return d.TotalMinutes < 1 ? "just now"
            : d.TotalHours < 1 ? $"{(int)d.TotalMinutes} min ago"
            : d.TotalDays < 1 ? $"{(int)d.TotalHours} h ago"
            : $"{(int)d.TotalDays} d ago";
    }
}
