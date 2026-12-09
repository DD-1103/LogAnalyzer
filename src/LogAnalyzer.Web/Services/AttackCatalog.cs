using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Services;

/// <summary>MITRE ATT&amp;CK tactic and technique(s) of an attack type (enterprise matrix, v16 names).</summary>
public sealed record AttackInfo(string? Tactic, string? Techniques);

/// <summary>
/// Maps the app's attack types to MITRE ATT&amp;CK, and orders tactics along the kill chain. A rule's own
/// <see cref="DetectionRule.Technique"/> (e.g. from a Sigma rule's tags) wins over this default.
/// </summary>
public static class AttackCatalog
{
    /// <summary>Enterprise tactics in kill-chain order.</summary>
    public static readonly IReadOnlyList<string> TacticOrder =
    [
        "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
        "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control",
        "Exfiltration", "Impact"
    ];

    /// <summary>Technique names for the ids used by the built-in rules (shown next to the id).</summary>
    public static readonly IReadOnlyDictionary<string, string> TechniqueNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["T1003"] = "OS Credential Dumping",
        ["T1021"] = "Remote Services",
        ["T1053"] = "Scheduled Task/Job",
        ["T1059"] = "Command and Scripting Interpreter",
        ["T1059.001"] = "PowerShell",
        ["T1070.001"] = "Clear Windows Event Logs",
        ["T1087"] = "Account Discovery",
        ["T1098"] = "Account Manipulation",
        ["T1110"] = "Brute Force",
        ["T1136"] = "Create Account",
        ["T1190"] = "Exploit Public-Facing Application",
        ["T1204"] = "User Execution",
        ["T1498"] = "Network Denial of Service",
        ["T1505.003"] = "Web Shell",
        ["T1543"] = "Create or Modify System Process",
        ["T1547"] = "Boot or Logon Autostart Execution",
        ["T1552.001"] = "Credentials In Files",
        ["T1552.005"] = "Cloud Instance Metadata API",
        ["T1558.003"] = "Kerberoasting",
        ["T1562.001"] = "Disable or Modify Tools",
        ["T1571"] = "Non-Standard Port",
        ["T1595"] = "Active Scanning",
        ["T1595.001"] = "Scanning IP Blocks",
        ["T1595.002"] = "Vulnerability Scanning",
        ["T1595.003"] = "Wordlist Scanning"
    };

    public static AttackInfo For(AttackType type) => type switch
    {
        AttackType.BruteForce or AttackType.AuthenticationFailure => new("Credential Access", "T1110"),
        AttackType.SqlInjection or AttackType.Xss or AttackType.PathTraversal or AttackType.Intrusion
            or AttackType.JndiInjection or AttackType.Xxe or AttackType.NoSqlInjection or AttackType.LdapInjection
            or AttackType.CrlfInjection or AttackType.OpenRedirect or AttackType.ExploitAttempt
            or AttackType.RemoteFileInclusion => new("Initial Access", "T1190"),
        AttackType.Ssrf => new("Initial Access", "T1190, T1552.005"),
        AttackType.CommandInjection or AttackType.CodeInjection or AttackType.TemplateInjection =>
            new("Execution", "T1190, T1059"),
        AttackType.Scanner => new("Reconnaissance", "T1595.002"),
        AttackType.DirectoryEnumeration => new("Reconnaissance", "T1595.003"),
        AttackType.ProtocolAbuse => new("Reconnaissance", "T1595"),
        AttackType.PortScan => new("Reconnaissance", "T1595"),
        AttackType.NetworkSweep => new("Reconnaissance", "T1595.001"),
        AttackType.BlockedTraffic => new("Impact", "T1498"),
        AttackType.SuspiciousOutbound => new("Command and Control", "T1571"),
        AttackType.WebShell => new("Persistence", "T1505.003"),
        AttackType.SensitiveFileAccess => new("Credential Access", "T1552.001"),
        AttackType.AccountManipulation => new("Persistence", "T1098, T1136"),
        AttackType.LogTampering => new("Defense Evasion", "T1070.001"),
        AttackType.Persistence => new("Persistence", "T1543, T1053, T1547"),
        AttackType.SuspiciousExecution => new("Execution", "T1059"),
        AttackType.CredentialTheft => new("Credential Access", "T1003"),
        AttackType.LateralMovement => new("Lateral Movement", "T1021"),
        AttackType.Malware => new("Execution", "T1204"),
        AttackType.DefenseEvasion => new("Defense Evasion", "T1562.001"),
        AttackType.Discovery => new("Discovery", "T1087"),
        _ => new(null, null) // Anomaly, ExternalDetection: no fixed technique
    };

    /// <summary>Position of a tactic in the kill chain (unknown tactics last).</summary>
    public static int Rank(string? tactic)
    {
        for (var i = 0; i < TacticOrder.Count; i++)
            if (string.Equals(TacticOrder[i], tactic, StringComparison.OrdinalIgnoreCase))
                return i;
        return TacticOrder.Count;
    }

    /// <summary>"T1190 Exploit Public-Facing Application" (the id alone when the name is not known).</summary>
    public static string Describe(string techniqueId) =>
        TechniqueNames.TryGetValue(techniqueId.Trim(), out var name) ? $"{techniqueId.Trim()} {name}" : techniqueId.Trim();
}
