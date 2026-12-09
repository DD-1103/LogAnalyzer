namespace LogAnalyzer.Web.Models;

public enum LogFileStatus
{
    Pending = 0,
    Processing = 1,
    Completed = 2,
    Failed = 3,
    Analyzing = 4,
    Deleting = 5
}

public enum AttackType
{
    BruteForce = 0,
    SqlInjection = 1,
    Xss = 2,
    PathTraversal = 3,
    Scanner = 4,
    DirectoryEnumeration = 5,
    Anomaly = 6,
    // Firewall / network attacks (firewall logs, since 2026-11-21)
    /// <summary>One source probes many ports of a host (vertical scan).</summary>
    PortScan = 7,
    /// <summary>One source probes the same service on many hosts (horizontal sweep).</summary>
    NetworkSweep = 8,
    /// <summary>The firewall's own IPS / anti-malware / botnet engine reported an attack.</summary>
    Intrusion = 9,
    /// <summary>Many blocked connections from one source (flooding, persistent probing).</summary>
    BlockedTraffic = 10,
    /// <summary>Internal host talking to typical backdoor / C2 / mining ports, or blocked outbound traffic.</summary>
    SuspiciousOutbound = 11,
    /// <summary>Failed VPN / administrator logins on the firewall itself.</summary>
    AuthenticationFailure = 12,

    // More web attacks (detection v2, 2026-12)
    /// <summary>OS command injection (; | && $() backticks followed by shell commands).</summary>
    CommandInjection = 13,
    /// <summary>Server-side code injection (PHP eval/system, phpinfo, &lt;?php ...).</summary>
    CodeInjection = 14,
    /// <summary>Server-side template injection ({{7*7}}, ${7*7}, __class__ ...).</summary>
    TemplateInjection = 15,
    /// <summary>JNDI / Log4Shell lookups (${jndi:ldap://...}) and other expression-language injection.</summary>
    JndiInjection = 16,
    /// <summary>Server-side request forgery: internal or cloud-metadata addresses, gopher:// / dict:// URLs in parameters.</summary>
    Ssrf = 17,
    /// <summary>XML external entities (&lt;!DOCTYPE ... SYSTEM / &lt;!ENTITY).</summary>
    Xxe = 18,
    /// <summary>NoSQL operator injection ([$ne]=, [$regex]=, $where).</summary>
    NoSqlInjection = 19,
    /// <summary>LDAP filter injection (*)(uid=*, )(|( ...).</summary>
    LdapInjection = 20,
    /// <summary>CRLF / HTTP response splitting (%0d%0a followed by a header).</summary>
    CrlfInjection = 21,
    /// <summary>Open redirect: a redirect parameter pointing to another site.</summary>
    OpenRedirect = 22,
    /// <summary>Requests to known web shells or shell-like parameters (cmd=, exec=) on script files.</summary>
    WebShell = 23,
    /// <summary>Probing for secrets and configuration files (.env, .git/config, backups, keys).</summary>
    SensitiveFileAccess = 24,
    /// <summary>Request shape of a known, named vulnerability exploit (CVE paths).</summary>
    ExploitAttempt = 25,
    /// <summary>Remote file inclusion (?page=http://...).</summary>
    RemoteFileInclusion = 26,
    /// <summary>Unusual HTTP methods or malformed requests (TRACE, PROPFIND, raw spaces in the request line).</summary>
    ProtocolAbuse = 27,

    // Windows event logs (detection v2, 2026-12)
    /// <summary>Accounts created, enabled or added to privileged groups.</summary>
    AccountManipulation = 28,
    /// <summary>Security or system logs cleared, auditing changed.</summary>
    LogTampering = 29,
    /// <summary>Services, scheduled tasks, Run keys or WMI subscriptions that start malware again.</summary>
    Persistence = 30,
    /// <summary>Suspicious process or script execution (encoded PowerShell, LOLBins, download cradles).</summary>
    SuspiciousExecution = 31,
    /// <summary>Credential theft: LSASS access, Mimikatz, Kerberoasting, DCSync.</summary>
    CredentialTheft = 32,
    /// <summary>Remote execution and logons between hosts (PsExec, WMI, RDP, admin shares).</summary>
    LateralMovement = 33,
    /// <summary>Malware reported by Microsoft Defender or another antivirus.</summary>
    Malware = 34,
    /// <summary>Security tools disabled or bypassed (Defender off, AMSI bypass, firewall changes).</summary>
    DefenseEvasion = 35,
    /// <summary>Reconnaissance commands (whoami, net group, nltest, AD queries).</summary>
    Discovery = 36,
    /// <summary>Detection reported by an external tool (Chainsaw, Hayabusa) or an imported Sigma rule of another kind.</summary>
    ExternalDetection = 37
}

/// <summary>Did the attack behind an alert work? Inferred from status codes, response sizes and later events.</summary>
public enum AttackOutcome
{
    /// <summary>Not assessed (or not applicable, e.g. firewall events).</summary>
    Unknown = 0,
    /// <summary>Every request was refused (401/403/404/405/406/429 or a firewall deny).</summary>
    Blocked = 1,
    /// <summary>The server answered normally, but nothing shows that the attack worked.</summary>
    Attempted = 2,
    /// <summary>Signs of success: unusual response sizes, server errors after injection probes, 2xx on a web shell.</summary>
    PossiblySuccessful = 3,
    /// <summary>Clear success, e.g. a successful login right after a brute-force run.</summary>
    Successful = 4
}

/// <summary>State of an incident (several correlated alerts about one attacker or host).</summary>
public enum IncidentStatus
{
    Open = 0,
    Investigating = 1,
    Closed = 2
}

/// <summary>What kind of log a file contains; rules only run on files of their kind.</summary>
public enum LogSource
{
    /// <summary>Apache / Nginx access log (Common / Combined Log Format).</summary>
    WebAccess = 0,
    /// <summary>Firewall / network device log (FortiGate, Palo Alto, Cisco ASA, ...).</summary>
    Firewall = 1,
    /// <summary>
    /// Windows event logs: .evtx files, EvtxECmd (Eric Zimmerman) CSV/JSON output, Chainsaw / Hayabusa detections.
    /// For these events ClientIp holds the remote address when the event has one (logons), otherwise the computer name.
    /// </summary>
    WindowsEvent = 2
}

/// <summary>Normalised decision of a firewall about a connection or event.</summary>
public enum FirewallAction
{
    /// <summary>No decision in the log line (e.g. an informational or system event).</summary>
    Unknown = 0,
    Allow = 1,
    /// <summary>Blocked by policy (vendor words: deny, block, discard).</summary>
    Deny = 2,
    /// <summary>Silently dropped.</summary>
    Drop = 3,
    /// <summary>Refused with a reset / ICMP unreachable.</summary>
    Reject = 4,
    /// <summary>Detected but not blocked (IPS in monitor mode, "alert", "detect", "pass" with a threat).</summary>
    Alert = 5
}

public enum Severity
{
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3
}

/// <summary>
/// Signature = regex match on a single event. Threshold = N matching events from one IP within a time window.
/// Anomaly = Isolation Forest over per-IP behaviour features (no fixed pattern).
/// </summary>
public enum RuleKind
{
    Signature = 0,
    Threshold = 1,
    Anomaly = 2,
    /// <summary>
    /// Firewall: N or more DIFFERENT values of <see cref="DetectionRule.Field"/> (destination ports = port scan,
    /// destination IPs = network sweep) from one source inside the time window, after the action/port filters.
    /// </summary>
    DistinctCount = 3,
    /// <summary>
    /// A built-in analyser that does more than one regex (e.g. the lexical SQL-injection and XSS analysers on every
    /// decoded parameter). <see cref="DetectionRule.Pattern"/> holds the analyser id.
    /// </summary>
    Analyzer = 4,
    /// <summary>A Sigma rule (YAML in <see cref="DetectionRule.Definition"/>), evaluated by the built-in Sigma engine.</summary>
    Sigma = 5,
    /// <summary>
    /// A detection reported by an external tool (Chainsaw, Hayabusa) in an imported file. Matches events whose
    /// ThreatName equals <see cref="DetectionRule.ExternalId"/>; the app does not evaluate the tool's logic itself.
    /// </summary>
    External = 6
}

/// <summary>Which field of a log event a signature rule inspects.</summary>
public enum RuleField
{
    Url = 0,
    UserAgent = 1,
    Referrer = 2,
    // Firewall fields
    /// <summary>The event's message / summary text (LogEvent.Url holds it for firewall events).</summary>
    Message = 3,
    /// <summary>IPS / antivirus / botnet signature name reported by the firewall.</summary>
    ThreatName = 4,
    /// <summary>Name or id of the firewall policy / ACL that matched.</summary>
    RuleName = 5,
    /// <summary>Vendor event type, e.g. traffic, threat, auth, vpn, system.</summary>
    EventType = 6,
    DestinationPort = 7,
    DestinationIp = 8,
    /// <summary>Web: the decoded URL, the user agent and the referrer (attacks are injected into all three).</summary>
    Request = 9,
    // Windows event fields
    /// <summary>Windows event id, e.g. 4625.</summary>
    EventId = 10,
    /// <summary>All event data as "Name=Value" lines plus the message (Windows events).</summary>
    EventData = 11
}

/// <summary>Verdict a SOC 2 analyst gives on an escalated alert.</summary>
public enum EscalationVerdict
{
    /// <summary>Confirmed attack (true positive).</summary>
    Malicious = 1,
    /// <summary>Not an attack: the rule fired on legitimate traffic.</summary>
    FalsePositive = 2,
    /// <summary>Not decided yet: keep the alert open and watch the source.</summary>
    KeepMonitoring = 3,
    /// <summary>Real activity, but expected or harmless (e.g. an authorised scanner).</summary>
    Benign = 4
}

/// <summary>What an analyst can look up at the threat-intel providers.</summary>
public enum IndicatorType
{
    Ip,
    Domain,
    Hash
}

/// <summary>SOC tier of an analyst: SOC 1 triages and escalates, SOC 2 investigates and closes (see SocPermissions).</summary>
public enum AnalystTier
{
    Soc1 = 1,
    Soc2 = 2
}

public enum AlertStatus
{
    New = 0,
    Investigating = 1,
    FalsePositive = 2,
    Closed = 3
}

/// <summary>Normalised verdict of a threat-intelligence provider about an IP address.</summary>
public enum ThreatVerdict
{
    Unknown = 0,
    Benign = 1,
    Suspicious = 2,
    Malicious = 3,
    NotFound = 4,   // the provider has no data about this IP
    Error = 5,      // lookup failed (bad key, quota, network) - retried on the next run
    Skipped = 6     // not configured, or a private address that is never sent out
}
