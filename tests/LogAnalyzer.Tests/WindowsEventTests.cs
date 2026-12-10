using System.Diagnostics;
using LogAnalyzer.Web.Data;
using LogAnalyzer.Web.Models;
using LogAnalyzer.Web.Services;
using LogAnalyzer.Web.Services.LogFormats;
using LogAnalyzer.Web.Services.Windows;
using Microsoft.EntityFrameworkCore;

namespace LogAnalyzer.Tests;

/// <summary>Windows event logs: .evtx, EvtxECmd, Chainsaw and Hayabusa output, the built-in Windows rules.</summary>
public class WindowsEventTests
{
    private static string Sample(string name)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "samples", "windows")))
            dir = dir.Parent;
        return Path.Combine(dir!.FullName, "samples", "windows", name);
    }

    private static async Task<(ILogFormat? Format, List<ParsedLine> Events, int Failed)> ReadAsync(string path)
    {
        TextReader Open() => path.EndsWith(".json") && File.ReadAllText(path).StartsWith('[')
            ? new LinesReader(LinesReader.JsonArray(File.OpenRead(path)))
            : new StreamReader(path);
        ILogFormat? format;
        using (var probe = new BoundedLineReader(Open(), 256 * 1024))
            format = (await LogImport.DetectAsync(probe, LogParseContext.Default, default)).Format;
        var events = new List<ParsedLine>();
        var failed = 0;
        if (format is null) return (null, events, 0);
        var parser = new MultiFormatParser(format, LogParseContext.Default);
        using var reader = new BoundedLineReader(Open(), 256 * 1024);
        while (await reader.ReadLineAsync(default) is { } line)
        {
            if (line.Text.Length == 0) continue;
            var outcome = parser.Parse(line.Text, out var p);
            if (outcome == ParseOutcome.Parsed) events.Add(p!);
            else if (outcome == ParseOutcome.Failed) failed++;
        }
        return (format, events, failed);
    }

    private static List<(string Rule, RuleHit Hit)> Detect(IEnumerable<ParsedLine> events, IEnumerable<DetectionRule>? extra = null)
    {
        var id = 0;
        var rules = DbSeeder.DefaultWindowsRules().Concat(extra ?? []).Select(r => { r.Id = ++id; return r; }).ToList();
        var core = new DetectionCore(rules.Select(r => DetectionCore.TryCompile(r, out var e) ?? throw new InvalidOperationException(r.Name + ": " + e)).ToList());
        long n = 0;
        foreach (var p in events.OrderBy(p => p.Timestamp))
            core.Process(new DetectionEvent(++n, p.ClientIp, p.Timestamp, p.Method, p.Url, 0, null, null)
            {
                EventId = p.EventId, Channel = p.Channel, Provider = p.Provider, Device = p.Device, UserName = p.UserName, EventType = p.EventType,
                ThreatName = p.ThreatName, RuleName = p.RuleName, FieldsJson = p.FieldsJson
            });
        return core.Hits.Select(h => (rules.Single(r => r.Id == h.RuleId).Name, h)).ToList();
    }

    [Theory]
    [InlineData("evtxecmd.csv", "windows-events-csv")]
    [InlineData("evtxecmd.json", "windows-events")]
    public async Task EvtxECmd_output_is_read_and_the_attack_story_is_found(string file, string format)
    {
        var (detected, events, failed) = await ReadAsync(Sample(file));
        Assert.Equal(format, detected?.Id);
        Assert.Equal(LogSource.WindowsEvent, detected!.Source);
        Assert.Equal(0, failed);
        Assert.Equal(70, events.Count);

        var hits = Detect(events);
        Assert.Equal(
            [
                "Windows: account created or made administrator", "Windows: event log cleared", "Windows: failed logons (brute force)",
                "Windows: suspicious process", "Windows: suspicious service installed"
            ],
            hits.Select(h => h.Rule).Order(StringComparer.Ordinal));
        var brute = hits.Single(h => h.Rule.Contains("brute")).Hit;
        Assert.Equal("203.0.113.77", brute.Ip);   // the attacker's address, not the computer
        Assert.Equal(24, brute.EventIds.Count);
        Assert.Equal("DC01.lab.example", hits.Single(h => h.Rule.Contains("cleared")).Hit.Ip);
    }

    [Theory]
    [InlineData("chainsaw-hunt.jsonl", "windows-events", "chainsaw")]
    [InlineData("chainsaw-hunt.json", "windows-events", "chainsaw")]
    [InlineData("hayabusa.csv", "windows-events-csv", "hayabusa")]
    public async Task Tool_detections_become_alerts(string file, string format, string tool)
    {
        var (detected, events, failed) = await ReadAsync(Sample(file));
        Assert.Equal(format, detected?.Id);
        Assert.Equal(0, failed);
        Assert.Equal(28, events.Count);
        Assert.All(events, e => Assert.Equal(("detection", tool), (e.EventType, e.RuleName)));
        Assert.Contains(events, e => e.ThreatName == "Account Brute Force" && e.ClientIp == "203.0.113.77" && e.EventId == 4625);

        var external = events.Select(e => e.ThreatName!).Distinct().Select(t => ExternalRules.NewRule(tool, t, "high", "a", "attack.t1110")).ToList();
        var hits = Detect(events, external);
        Assert.Equal(5, hits.Count(h => h.Rule.StartsWith(char.ToUpperInvariant(tool[0]) + tool[1..] + ": ")));
        Assert.Equal(5, hits.Count); // the app's own rules do not alert a second time
    }

    [Fact]
    public void External_rule_takes_severity_type_and_author_from_the_tool()
    {
        var r = ExternalRules.NewRule("chainsaw", "Security Audit Logs Cleared", "CRITICAL", "frack113", "attack.defense_evasion, attack.t1070.001");
        Assert.Equal("Chainsaw: Security Audit Logs Cleared", r.Name);
        Assert.Equal((Severity.Critical, AttackType.LogTampering, "T1070.001", "frack113"), (r.Severity, r.AttackType, r.Technique!, r.Author!));
        Assert.NotNull(DetectionCore.TryCompile(r, out _));
        Assert.Equal(150, ExternalRules.NewRule("hayabusa", new string('x', 400), "info", null, null).Name.Length);
    }

    [Fact]
    public async Task External_rules_are_created_once_and_only_for_windows_files()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString()).Options;
        await using var db = new AppDbContext(options);
        db.LogEvents.Add(new LogEvent { LogFileId = 1, EventType = "detection", ThreatName = "A", RuleName = "chainsaw", Method = "HIGH" });
        db.LogEvents.Add(new LogEvent { LogFileId = 1, EventType = "detection", ThreatName = "A", RuleName = "chainsaw", Method = "HIGH" });
        db.LogEvents.Add(new LogEvent { LogFileId = 1, EventType = "event", ThreatName = null, Method = "INFO" });
        await db.SaveChangesAsync();
        await ExternalRules.EnsureAsync(db, 1, LogSource.WebAccess, default);
        Assert.Empty(db.DetectionRules);
        await ExternalRules.EnsureAsync(db, 1, LogSource.WindowsEvent, default);
        await ExternalRules.EnsureAsync(db, 1, LogSource.WindowsEvent, default);
        Assert.Equal("Chainsaw: A", Assert.Single(db.DetectionRules).Name);
    }

    private const string Xml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
        <EventID>4625</EventID><Level>0</Level><Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime="2026-12-09T22:10:00.1234567Z"/>
        <Channel>Security</Channel><Computer>DC01.lab.example</Computer></System>
        <EventData><Data Name="TargetUserName">alice</Data><Data Name="IpAddress">::ffff:203.0.113.77</Data><Data Name="LogonType">3</Data></EventData></Event>
        """;

    [Fact]
    public void Event_xml_survives_the_way_through_the_pipeline()
    {
        var json = WindowsEvent.FromXml(Xml)!.ToJson();
        Assert.Equal(ParseOutcome.Parsed, new WindowsEventJsonFormat().CreateParser(LogParseContext.Default).Parse(json, out var p));
        Assert.Equal((4625, "Security", "DC01.lab.example", "203.0.113.77", "alice", "AUDIT FAILURE"),
            (p!.EventId!.Value, p.Channel!, p.Device!, p.ClientIp, p.UserName!, p.Method));
        Assert.Contains("\"LogonType\":\"3\"", p.FieldsJson);
    }

    [Theory]
    [InlineData("<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///c:/windows/win.ini\">]><Event><System><EventID>&x;</EventID></System></Event>")]
    [InlineData("<Event></Event>")]
    [InlineData("not xml")]
    public void Dangerous_or_broken_xml_is_rejected(string xml) => Assert.Null(WindowsEvent.FromXml(xml));

    [Theory]
    [InlineData("")]
    [InlineData("{}")]
    [InlineData("{\"document\":[],\"name\":\"a\",\"timestamp\":\"x\"}")]
    [InlineData("{\"document\":5,\"name\":\"aaaaaaaaaaa\"}")]
    [InlineData("{\"LogAnalyzerEvent\":1,\"EventId\":\"x\"}")]
    public void Broken_lines_fail_without_an_exception(string line) =>
        Assert.Equal(ParseOutcome.Failed, new WindowsEventJsonFormat().CreateParser(LogParseContext.Default).Parse(line, out _));

    [Fact]
    public void Csv_values_may_contain_quotes_commas_and_line_breaks()
    {
        var p = new WindowsEventCsvFormat().CreateParser(LogParseContext.Default);
        Assert.Equal(ParseOutcome.Skipped, p.Parse("TimeCreated,EventId,Channel,Computer,MapDescription", out _));
        Assert.Equal(ParseOutcome.Skipped, p.Parse("2026-12-09 22:00:00,4104,PS,WS01,\"line one, with \"\"quotes\"\"", out _));
        Assert.Equal(ParseOutcome.Parsed, p.Parse("line two\"", out var e));
        Assert.Contains("line one, with \"quotes\" line two", e!.Url);
    }

    public static TheoryData<string, int, string, string> RuleCases() => new()
    {
        { "Windows: event log cleared", 104, "System", "x" },
        { "Windows: suspicious process", 1, "Microsoft-Windows-Sysmon/Operational", "CommandLine=vssadmin.exe delete shadows /all" },
        { "Windows: suspicious process", 4688, "Security", "CommandLine=net user helpdesk2 x /add" },
        { "Windows: malicious PowerShell script", 4104, "Microsoft-Windows-PowerShell/Operational", "ScriptBlockText=(New-Object Net.WebClient).DownloadString('http://x')" },
        { "Windows: credential theft", 4769, "Security", "TicketEncryptionType=0x17" },
        { "Windows: credential theft", 10, "Microsoft-Windows-Sysmon/Operational", @"TargetImage=C:\Windows\System32\lsass.exe" },
        { "Windows: malware found by Defender", 1116, "Microsoft-Windows-Windows Defender/Operational", "x" },
        { "Windows: protection turned off", 5001, "Microsoft-Windows-Windows Defender/Operational", "x" },
        { "Windows: suspicious scheduled task", 4698, "Security", "TaskContent=<Command>powershell</Command>" },
        { "Windows: suspicious service installed", 7045, "System", @"ImagePath=C:\Users\Public\a.exe" },
        { "Windows: account created or made administrator", 4732, "Security", "TargetUserName=Administrators" }
    };

    private static ParsedLine Event(int id, string channel, string data)
    {
        var eq = data.IndexOf('=');
        var e = new WindowsEvent { EventId = id, Channel = channel, Computer = "WS01", Time = DateTimeOffset.UnixEpoch.AddYears(50), Message = "m" };
        if (eq > 0) e.Data[data[..eq]] = data[(eq + 1)..];
        return e.ToLine();
    }

    [Theory]
    [MemberData(nameof(RuleCases))]
    public void Windows_rule_fires(string rule, int id, string channel, string data) =>
        Assert.Contains(Detect([Event(id, channel, data)]), h => h.Rule == rule);

    [Theory]
    [InlineData(4688, "Security", @"CommandLine=C:\Windows\explorer.exe")]
    [InlineData(4624, "Security", "LogonType=3")]
    [InlineData(4769, "Security", "TicketEncryptionType=0x12")]
    [InlineData(7045, "System", @"ImagePath=C:\Program Files\App\svc.exe")]
    [InlineData(4732, "Security", "TargetUserName=Printers")]
    [InlineData(104, "Application", "x")]
    [InlineData(4625, "Security", "IpAddress=203.0.113.9")] // a single failed logon
    public void Ordinary_events_raise_no_alert(int id, string channel, string data) => Assert.Empty(Detect([Event(id, channel, data)]));

    [Fact]
    public void Default_windows_rules_are_valid_linear_and_survive_the_rule_form()
    {
        foreach (var rule in DbSeeder.DefaultWindowsRules())
        {
            Assert.True(RuleValidator.Validate(rule).Count == 0, rule.Name + ": " + string.Join(" ", RuleValidator.Validate(rule)));
            Assert.False(DetectionCore.TryCompile(rule, out _)!.Backtracking, rule.Name);
            Assert.True(rule.Pattern!.Length <= 2000, rule.Name);
            var model = LogAnalyzer.Web.ViewModels.RuleFormModel.From(rule);
            model.Normalize();
            var saved = model.ToRule();
            Assert.Equal((rule.Pattern, rule.Field, rule.Kind, rule.Threshold, rule.AppliesTo), (saved.Pattern, saved.Field, saved.Kind, saved.Threshold, saved.AppliesTo));
        }
    }

    [Fact]
    public async Task Evtx_file_is_opened_and_a_broken_one_is_explained()
    {
        if (!OperatingSystem.IsWindows()) return;
        var bad = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".evtx");
        var empty = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".evtx");
        try
        {
            await File.WriteAllTextAsync(bad, "this is not an event log");
            Assert.Throws<LogLimitExceededException>(() => EvtxFile.ReadLines(bad).ToList());
            // An export without any event: the machine's own events are never read.
            using var p = Process.Start(new ProcessStartInfo("wevtutil", ["epl", "Application", empty, "/q:*[System[(EventID=64999)]]"]) { UseShellExecute = false, RedirectStandardError = true });
            await p!.WaitForExitAsync();
            if (p.ExitCode == 0)
                Assert.Empty(EvtxFile.ReadLines(empty));
        }
        finally
        {
            File.Delete(bad);
            File.Delete(empty);
        }
    }
}
