using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Data;

public static partial class DbSeeder
{
    /// <summary>
    /// Built-in rules for Windows event logs (seeded once, also used by the unit tests). The regexes run over the event
    /// as text: "EventID=n", "Channel=...", the message and one "Name=Value" line per data field (EventFields.Flatten).
    /// </summary>
    public static IEnumerable<DetectionRule> DefaultWindowsRules()
    {
        static DetectionRule Rule(string name, AttackType type, Severity severity, string technique, string description, string pattern) => new()
        {
            Name = name, AppliesTo = LogSource.WindowsEvent, Kind = RuleKind.Signature, Field = RuleField.EventData,
            AttackType = type, Severity = severity, Technique = technique, Description = description, Pattern = "(?is)" + pattern
        };

        // Command lines that administrators rarely and attackers often use.
        const string suspicious =
            @"(\s-e(nc|ncodedcommand|c)?\s+[a-z0-9+/=]{20}|downloadstring|downloadfile|invoke-expression|\biex\b|frombase64string|certutil[^\n]*(urlcache|decode)"
            + @"|bitsadmin[^\n]*transfer|mshta[^\n]*(http|script:)|regsvr32[^\n]*/i:|rundll32[^\n]*javascript|vssadmin[^\n]*delete|wbadmin[^\n]*delete"
            + @"|bcdedit[^\n]*recoveryenabled|wevtutil[^\n]*\bcl\b|(procdump|comsvcs)[^\n]*(lsass|minidump)|mimikatz|sekurlsa|lsadump"
            + @"|net1?(\.exe)?""?\s+(user|localgroup)\s[^\n]*/add|psexec|wmic[^\n]*process[^\n]*call)";

        yield return new DetectionRule
        {
            Name = "Windows: failed logons (brute force)", AppliesTo = LogSource.WindowsEvent, Kind = RuleKind.Threshold,
            Field = RuleField.EventId, Pattern = "^(4625|4771|4776)$", Threshold = 10, WindowSeconds = 300,
            AttackType = AttackType.BruteForce, Severity = Severity.High, Technique = "T1110",
            Description = "At least 10 failed logons from one address (or on one computer) in 5 minutes: password guessing or spraying. " +
                          "A service with an old password looks the same."
        };
        yield return Rule("Windows: event log cleared", AttackType.LogTampering, Severity.High, "T1070.001",
            "The security or system log was cleared (1102, 104), often to hide an intrusion.",
            @"EventID=1102\nChannel=Security|EventID=104\nChannel=System");
        yield return Rule("Windows: account created or made administrator", AttackType.AccountManipulation, Severity.High, "T1136, T1098",
            "A user account was created (4720) or added to a privileged group (4728, 4732, 4756). Check whether IT did this.",
            @"EventID=4720\n|EventID=(4728|4732|4756)\n.*(administrators|domain admins|enterprise admins|remote desktop users|backup operators|s-1-5-32-544|-51[29]\b)");
        yield return Rule("Windows: suspicious service installed", AttackType.Persistence, Severity.High, "T1543.003",
            "A new service (7045, 4697) starts a script interpreter or a program from a temporary or user folder.",
            @"EventID=(7045|4697)\n.*(imagepath|servicefilename)=[^\n]*(powershell|cmd(\.exe)?\s|%comspec%|\\temp\\|\\appdata\\|\\users\\public|\\admin\$|psexe|rundll32|mshta|\\\\127)");
        yield return Rule("Windows: suspicious scheduled task", AttackType.Persistence, Severity.Medium, "T1053.005",
            "A scheduled task was created (4698) that runs a script interpreter or a program from a temporary folder.",
            @"EventID=4698\n.*(powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|\\temp\\|\\appdata\\|\\users\\public|https?://)");
        yield return Rule("Windows: suspicious process", AttackType.SuspiciousExecution, Severity.High, "T1059",
            "A process started (4688, Sysmon 1) with a command line typical of attacks: encoded PowerShell, download commands, " +
            "deleting backups, dumping passwords, adding users.",
            @"EventID=(4688|1)\n.*\n(process)?commandline=[^\n]*" + suspicious);
        yield return Rule("Windows: malicious PowerShell script", AttackType.SuspiciousExecution, Severity.High, "T1059.001",
            "A PowerShell script block (4104) downloads and runs code, loads code into memory or turns off protections.",
            @"EventID=4104\n.*(downloadstring|downloadfile|net\.webclient|invoke-mimikatz|invoke-expression|\biex\b|frombase64string|amsiutils|reflection\.assembly|virtualalloc|set-mppreference|invoke-shellcode|-bxor)");
        yield return Rule("Windows: credential theft", AttackType.CredentialTheft, Severity.Critical, "T1003, T1558.003",
            "Kerberoasting (4769 with RC4 tickets), DCSync (4662 replication rights) or access to the LSASS process (Sysmon 10).",
            @"EventID=4769\n.*ticketencryptiontype=0x17\b|EventID=4662\n.*(1131f6aa|1131f6ad|89e95b76)|EventID=10\n.*targetimage=[^\n]*\\lsass\.exe");
        yield return Rule("Windows: malware found by Defender", AttackType.Malware, Severity.High, "T1204",
            "Microsoft Defender detected malware (1116, 1117).",
            @"EventID=(1006|1015|1116|1117)\nChannel=Microsoft-Windows-Windows Defender");
        yield return Rule("Windows: protection turned off", AttackType.DefenseEvasion, Severity.High, "T1562.001",
            "Defender protection was disabled (5001, 5010, 5012) or the audit policy changed (4719).",
            @"EventID=(5001|5010|5012)\nChannel=Microsoft-Windows-Windows Defender|EventID=4719\n");
    }
}
