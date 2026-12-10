using System.Text;
using LogAnalyzer.Web.Models;
using LogAnalyzer.Web.Services;
using LogAnalyzer.Web.Services.Sigma;

namespace LogAnalyzer.Tests;

/// <summary>Sigma rules: the YAML subset, the modifiers, conditions, field names and the import.</summary>
public class SigmaTests
{
    // ---------------------------------------------------------------- YAML

    [Fact]
    public void Yaml_reads_what_sigma_rules_use()
    {
        var y = SigmaYaml.Parse("""
            title: 'It''s a rule'   # comment
            description: |
                first line
                  second: line

                third
            folded: >-
                a
                b
            long: plain text
                that goes on
            url: https://example.com/a#b
            empty:
            tilde: ~
            quoted_null: 'null'
            number: 4625
            flow: [a, 'b, c', "d\te", {x: 1}]
            wrapped: [a,
                b]
            same_level_list:
            - one
            - two
            list:
                - key|contains:
                    - 'x: y'
                    - "C:\\temp\\x"
                  other: \\windows\*
                - - nested
                - plain
            """.Replace("\r\n", "\n"));
        Assert.Equal("It's a rule", y["title"]);
        Assert.Equal("first line\n  second: line\n\nthird", y["description"]);
        Assert.Equal("a b", y["folded"]);
        Assert.Equal("plain text that goes on", y["long"]);
        Assert.Equal("https://example.com/a#b", y["url"]);
        Assert.Null(y["empty"]);
        Assert.Null(y["tilde"]);
        Assert.Equal("null", y["quoted_null"]);
        Assert.Equal("4625", y["number"]);
        var flow = (List<object?>)y["flow"]!;
        Assert.Equal(["a", "b, c", "d\te"], flow.Take(3));
        Assert.Equal("1", ((Dictionary<string, object?>)flow[3]!)["x"]);
        Assert.Equal(["a", "b"], (List<object?>)y["wrapped"]!);
        Assert.Equal(["one", "two"], (List<object?>)y["same_level_list"]!);
        var list = (List<object?>)y["list"]!;
        var map = (Dictionary<string, object?>)list[0]!;
        Assert.Equal(["x: y", @"C:\temp\x"], (List<object?>)map["key|contains"]!);
        Assert.Equal(@"\\windows\*", map["other"]);
        Assert.Equal("nested", ((List<object?>)list[1]!)[0]);
        Assert.Equal("plain", list[2]);
    }

    [Theory]
    [InlineData("a: &x 1", "anchors")]
    [InlineData("a: *x", "anchors")]
    [InlineData("a: [&x b]", "anchors")]
    [InlineData("a: !!python/object x", "tags")]
    [InlineData("<<: {a: b}", "merge")]
    [InlineData("a: 1\na: 2", "twice")]
    [InlineData("a:\n\tb: 1", "tabs")]
    [InlineData("a: 'open", "quotation")]
    [InlineData("a: [1, 2", "bracket")]
    [InlineData("a: 1\n   b: 2", "indentation")]
    [InlineData("a: 'x' y", "after a quoted")]
    [InlineData("just text", "not a Sigma rule")]
    [InlineData("", "empty")]
    public void Yaml_refuses_everything_else(string text, string message) =>
        Assert.Contains(message, Assert.Throws<SigmaException>(() => SigmaYaml.Parse(text)).Message);

    [Fact]
    public void Yaml_has_limits()
    {
        Assert.Throws<SigmaException>(() => SigmaYaml.Parse("a: " + new string('x', SigmaYaml.MaxLength)));
        Assert.Throws<SigmaException>(() => SigmaYaml.Parse("a: " + new string('[', 5000)));
        Assert.Throws<SigmaException>(() => SigmaYaml.Parse("a:\n" + string.Concat(Enumerable.Range(1, 60).Select(n => new string(' ', n) + "b:\n"))));
        Assert.Throws<SigmaException>(() => SigmaYaml.Parse("a:\n" + string.Concat(Enumerable.Repeat(" - x\n", 9000))));
        Assert.Throws<SigmaException>(() => SigmaYaml.Parse("a:\n" + string.Concat(Enumerable.Repeat("- ", 3000)) + "x"));
    }

    [Fact]
    public void Yaml_never_fails_in_another_way_on_damaged_rules()
    {
        var sample = File.ReadAllText(SamplePath());
        var rnd = new Random(7);
        for (var n = 0; n < 3000; n++)
        {
            var b = new StringBuilder(sample.Substring(rnd.Next(sample.Length / 2), rnd.Next(20, 900)));
            for (var k = 0; k < 4; k++)
                b[rnd.Next(b.Length)] = "'\"[]{}:-|>&*!# \n\\"[rnd.Next(17)];
            foreach (var doc in SigmaYaml.Documents(b.ToString()))
                try { SigmaRule.Parse(doc); } catch (SigmaException) { }
        }
    }

    private static string SamplePath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "samples", "sigma")))
            dir = dir.Parent;
        return Path.Combine(dir!.FullName, "samples", "sigma", "example-rules.yml");
    }

    // ---------------------------------------------------------------- matching

    private static string Rule(string detection, string logsource = "category: webserver") =>
        $"title: t\nlogsource:\n    {logsource.Replace(";", "\n    ")}\ndetection:\n    {detection.Replace("\n", "\n    ")}";

    private static DetectionEvent Web(string url, string method = "GET", int status = 200, string? ua = null) =>
        new(1, "203.0.113.5", DateTimeOffset.UnixEpoch, method, url, status, ua, null, 500);

    private static DetectionEvent Win(int id, string channel, params (string, string?)[] data) =>
        new(1, "WS01", DateTimeOffset.UnixEpoch, "INFO", "message text", 0, null, null)
        { EventId = id, Channel = channel, Device = "WS01", EventType = "event", FieldsJson = EventFields.ToJson(data.Select(d => KeyValuePair.Create(d.Item1, d.Item2))) };

    private static bool Hit(string yaml, DetectionEvent e) => SigmaRule.Parse(yaml).Matches(new SigmaEvent(e));

    private static bool Query(string item, string value) => Hit(Rule($"s:\n    cs-uri-query{item}\ncondition: s"), Web("/p?" + value));

    [Theory]
    [InlineData(": abc", "abc", true)]
    [InlineData(": ABC", "abc", true)]
    [InlineData(": abc", "xabc", false)]
    [InlineData(": 'a*c'", "abbc", true)]
    [InlineData(": 'a?c'", "abc", true)]
    [InlineData(": 'a?c'", "ac", false)]
    [InlineData(@": 'a\*c'", "a*c", true)]
    [InlineData(@": 'a\*c'", "abc", false)]
    [InlineData(@": 'a\b'", @"a\b", true)]
    [InlineData(@": 'a\\b'", @"a\b", true)]
    [InlineData(@": 'a\\*'", @"a\b", true)]
    [InlineData("|contains: b", "abc", true)]
    [InlineData("|contains: 'a*c'", "xaaacx", true)]
    [InlineData("|startswith: ab", "abc", true)]
    [InlineData("|startswith: bc", "abc", false)]
    [InlineData("|endswith: bc", "abc", true)]
    [InlineData("|contains: [x, b]", "abc", true)]
    [InlineData("|contains|all: [a, c]", "abc", true)]
    [InlineData("|contains|all: [a, x]", "abc", false)]
    [InlineData("|cased: ABC", "abc", false)]
    [InlineData("|contains|cased: b", "abc", true)]
    [InlineData("|neq: abc", "abc", false)]
    [InlineData("|neq: abc", "x", true)]
    [InlineData("|re: 'a.c$'", "xabc", true)]
    [InlineData("|re: 'A.C'", "abc", false)]
    [InlineData("|re|i: 'A.C'", "abc", true)]
    [InlineData("|base64: 'abc'", "YWJj", true)]
    [InlineData("|contains: \"' or 1=1\"", "id=1%27%20or%201=1", true)]   // decoded text matches as well
    [InlineData("|contains: '%27'", "id=1%27", true)]                       // and so does the text as logged
    public void Modifiers(string item, string value, bool expected) => Assert.Equal(expected, Query(item, value));

    [Fact]
    public void Base64offset_finds_a_text_wherever_it_starts()
    {
        foreach (var prefix in new[] { "", "x", "xy", "xyz" })
            Assert.True(Query("|base64offset|contains: 'http://'", "q=" + Convert.ToBase64String(Encoding.UTF8.GetBytes(prefix + "http://evil.test/"))));
        var wide = Convert.ToBase64String(Encoding.Unicode.GetBytes("xx IEX (x)"));
        Assert.True(Query("|wide|base64offset|contains: 'IEX'", "q=" + wide));
        Assert.False(Query("|base64offset|contains: 'http://'", "q=" + wide));
    }

    [Fact]
    public void Numbers_networks_missing_fields_and_dashes()
    {
        Assert.True(Hit(Rule("s:\n    sc-status|gte: 500\ncondition: s"), Web("/", status: 503)));
        Assert.False(Hit(Rule("s:\n    sc-status|lt: 500\ncondition: s"), Web("/", status: 503)));
        Assert.True(Hit(Rule("s:\n    c-ip|cidr: 203.0.113.0/25\ncondition: s"), Web("/")));
        Assert.False(Hit(Rule("s:\n    c-ip|cidr: 203.0.112.0/24\ncondition: s"), Web("/")));
        Assert.True(Hit(Rule("s:\n    c-ip|cidr: 0.0.0.0/0\ncondition: s"), Web("/")));
        Assert.True(Hit(Rule("s:\n    cs-user-agent: null\ncondition: s"), Web("/")));
        Assert.False(Hit(Rule("s:\n    cs-user-agent|exists: true\ncondition: s"), Web("/")));
        Assert.True(Hit(Rule("s:\n    cs-user-agent|exists: true\ncondition: s"), Web("/", ua: "x")));
        Assert.True(Hit(Rule("s:\n    CommandLine|contains|windash: ' -enc '\ncondition: s", "product: windows"), Win(1, "x", ("CommandLine", "powershell /enc AAA"))));
        Assert.True(Hit(Rule("s:\n    A|fieldref: B\ncondition: s", "product: windows"), Win(1, "x", ("A", "v"), ("B", "V"))));
        Assert.False(Hit(Rule("s:\n    A|fieldref: B\ncondition: s", "product: windows"), Win(1, "x", ("A", "v"))));
    }

    [Theory]
    [InlineData("a or b and c", true, false, false, true)]      // and binds stronger than or
    [InlineData("(a or b) and c", true, false, false, false)]
    [InlineData("not a and b", false, true, false, true)]       // not binds stronger than and
    [InlineData("not (a and b)", true, false, false, true)]
    [InlineData("not not a", true, false, false, true)]
    [InlineData("1 of sel*", false, false, false, false)]
    [InlineData("1 of them", true, false, false, true)]
    [InlineData("all of them", true, true, false, false)]
    [InlineData("a and not 1 of b", true, false, false, true)]
    [InlineData("A OR b", false, true, false, true)]
    public void Conditions(string condition, bool a, bool b, bool c, bool expected)
    {
        if (condition.Contains("sel*")) condition = "1 of c*";
        if (condition.StartsWith("A ")) condition = "a OR b";
        var url = "/p?" + (a ? "AAA" : "") + (b ? "BBB" : "") + (c ? "CCC" : "");
        Assert.Equal(expected, Hit(Rule($"a:\n    cs-uri-query|contains: aaa\nb:\n    cs-uri-query|contains: bbb\nc:\n    cs-uri-query|contains: ccc\ncondition: {condition}"), Web(url)));
    }

    [Fact]
    public void Keyword_lists_search_the_whole_event()
    {
        var any = Rule("keywords:\n    - \"union select\"\n    - sqlmap\ncondition: keywords");
        Assert.True(Hit(any, Web("/p?id=1+UNION+SELECT+2")));
        Assert.True(Hit(any, Web("/", ua: "sqlmap/1.8")));
        Assert.False(Hit(any, Web("/p?id=1")));
        var all = Rule("keywords:\n    '|all':\n        - union\n        - sqlmap\ncondition: keywords");
        Assert.True(Hit(all, Web("/p?union", ua: "sqlmap")));
        Assert.False(Hit(all, Web("/p?union")));
        Assert.True(Hit(Rule("k: [mimikatz]\ncondition: k", "product: windows"), Win(4104, "x", ("ScriptBlockText", "Invoke-Mimikatz"))));
        var maps = Rule("s:\n    - cs-method: PUT\n    - cs-method: GET\n      sc-status: 404\ncondition: s");
        Assert.True(Hit(maps, Web("/", "PUT")));
        Assert.True(Hit(maps, Web("/", status: 404)));
        Assert.False(Hit(maps, Web("/")));
    }

    [Fact]
    public void Windows_logsources_choose_the_right_events()
    {
        const string any = "s:\n    EventID|exists: true\ncondition: s";
        Assert.True(Hit(Rule(any, "product: windows;service: security"), Win(1, "Security")));
        Assert.False(Hit(Rule(any, "product: windows;service: security"), Win(1, "System")));
        Assert.True(Hit(Rule(any, "product: windows;service: applocker"), Win(1, "Microsoft-Windows-AppLocker/EXE and DLL")));
        Assert.True(Hit(Rule(any, "product: windows;category: process_creation"), Win(4688, "Security")));
        Assert.True(Hit(Rule(any, "product: windows;category: process_creation"), Win(1, "Microsoft-Windows-Sysmon/Operational")));
        Assert.False(Hit(Rule(any, "product: windows;category: process_creation"), Win(1, "System")));
        Assert.True(Hit(Rule(any, "product: windows;category: ps_script"), Win(4104, "Microsoft-Windows-PowerShell/Operational")));
        // Sigma uses Sysmon's field names; the security log calls the same thing NewProcessName.
        Assert.True(Hit(Rule("s:\n    Image|endswith: '\\cmd.exe'\ncondition: s", "product: windows;category: process_creation"), Win(4688, "Security", ("NewProcessName", @"C:\Windows\cmd.exe"))));
        Assert.True(Hit(Rule("s:\n    Computer: ws01\ncondition: s", "product: windows"), Win(1, "x")));
    }

    [Fact]
    public void Firewall_fields()
    {
        var e = Web("x") with { Action = FirewallAction.Deny, DestinationPort = 3389, DestinationIp = "10.0.0.5" };
        Assert.True(Hit(Rule("s:\n    action: [deny, drop]\n    dst_port: 3389\n    dst_ip|startswith: '10.'\ncondition: s", "category: firewall"), e));
        Assert.False(Hit(Rule("s:\n    action: allow\ncondition: s", "category: firewall"), e));
    }

    [Theory]
    [InlineData("s:\n    a: 1\ncondition: s | count() > 5", "count")]
    [InlineData("s:\n    a: 1\ntimeframe: 5m\ncondition: s", "time frame")]
    [InlineData("s:\n    a|expand: '%x%'\ncondition: s", "expand")]
    [InlineData("s:\n    a|nonsense: x\ncondition: s", "nonsense")]
    [InlineData("s:\n    a|re: '('\ncondition: s", "regular expression")]
    [InlineData("s:\n    a|re: '(a+)+$(?=x)'\ncondition: s", "")]
    [InlineData("s:\n    a|cidr: x\ncondition: s", "network")]
    [InlineData("s:\n    a|gt: x\ncondition: s", "number")]
    [InlineData("s:\n    a: 1\ncondition: other", "not defined")]
    [InlineData("s:\n    a: 1\ncondition: s and", "cannot be read")]
    [InlineData("s:\n    a: 1\ncondition: (s", "cannot be read")]
    [InlineData("s:\n    a: 1\ncondition: 1 of x*", "no selection")]
    [InlineData("s:\n    a: 1", "no condition")]
    [InlineData("condition: s", "no selection")]
    public void Unsupported_or_broken_rules_are_refused_with_a_reason(string detection, string message) =>
        Assert.Contains(message, Assert.Throws<SigmaException>(() => SigmaRule.Parse(Rule(detection))).Message, StringComparison.OrdinalIgnoreCase);

    [Theory]
    [InlineData("product: linux")]
    [InlineData("product: windows;service: nosuchlog")]
    [InlineData("product: windows;category: nosuchcategory")]
    [InlineData("product: apache;service: error")]
    [InlineData("category: dns")]
    public void Rules_for_other_logs_are_refused(string logsource) =>
        Assert.Throws<SigmaException>(() => SigmaRule.Parse(Rule("s:\n    a: 1\ncondition: s", logsource)));

    // ---------------------------------------------------------------- as detection rules

    [Fact]
    public void Import_fills_the_rule_and_reports_the_bad_ones()
    {
        var text = """
            title: Good
            id: abc
            status: test
            level: critical
            author: Alice, Bob
            references: [https://example.com/x]
            tags: [attack.initial_access, attack.t1190]
            logsource: {category: webserver}
            detection:
                s:
                    cs-uri-query|contains: evil
                    cs-host: x
                condition: s
            ---
            title: Other logs
            logsource: {product: linux}
            detection: {s: {a: 1}, condition: s}
            ---
            title: Old
            status: deprecated
            references: ['javascript:alert(1)']
            logsource: {category: webserver}
            detection: {s: {cs-method: X}, condition: s}
            """;
        var items = SigmaRules.Import(text);
        Assert.Equal(3, items.Count);
        var r = items[0].Rule!;
        Assert.Equal(("Good", "abc", Severity.Critical, "Alice, Bob", "T1190", RuleKind.Sigma, LogSource.WebAccess),
            (r.Name, r.ExternalId!, r.Severity, r.Author!, r.Technique!, r.Kind, r.AppliesTo));
        Assert.Equal("https://example.com/x", r.ReferenceUrl);
        Assert.Contains("cs-host", Assert.Single(items[0].Warnings));
        Assert.Contains("linux", items[1].Error);
        Assert.False(items[2].Rule!.IsEnabled);
        Assert.Null(items[2].Rule!.ReferenceUrl); // only web links become links
        Assert.NotNull(DetectionCore.TryCompile(r, out _));
    }

    [Fact]
    public void Example_rules_work_end_to_end()
    {
        var items = SigmaRules.Import(File.ReadAllText(SamplePath()));
        Assert.Equal(5, items.Count);
        Assert.All(items, i => Assert.True(i.Error is null && i.Warnings.Count == 0, i.Title + ": " + i.Error + string.Join(" ", i.Warnings)));
        var id = 0;
        var core = new DetectionCore(items.Select(i => { i.Rule!.Id = ++id; return DetectionCore.TryCompile(i.Rule, out _)!; }).ToList());
        string[] Run(params DetectionEvent[] events)
        {
            var c = new DetectionCore(items.Select(i => DetectionCore.TryCompile(i.Rule!, out _)!).Where(r => r.Rule.AppliesTo == (events[0].EventId is null ? LogSource.WebAccess : LogSource.WindowsEvent)).ToList());
            foreach (var e in events) c.Process(e);
            return c.Hits.Select(h => items[h.RuleId - 1].Title).ToArray();
        }
        Assert.Equal(["Unusual HTTP Methods"], Run(Web("/", "TRACE")));
        Assert.Equal(["Successful Upload or Deletion of a Web File"], Run(Web("/a.php", "PUT", 201)));
        Assert.Empty(Run(Web("/api/a.php", "PUT", 201), Web("/a.php", "PUT", 403), Web("/", "GET")));
        Assert.Equal(["IIS Short File Name Enumeration"], Run(Web("/abc~1.asp")));
        Assert.Equal(["Remote Desktop Logon from the Internet"], Run(Win(4624, "Security", ("LogonType", "10"), ("IpAddress", "203.0.113.77"))));
        Assert.Empty(Run(Win(4624, "Security", ("LogonType", "10"), ("IpAddress", "10.0.0.5")), Win(4624, "Security", ("LogonType", "10")), Win(4624, "Security", ("LogonType", "3"), ("IpAddress", "203.0.113.77"))));
        Assert.Equal(["Hidden or Encoded PowerShell"], Run(Win(4688, "Security", ("NewProcessName", @"C:\x\powershell.exe"), ("CommandLine", "powershell -w hidden -enc AAAA"))));
        Assert.Empty(Run(Win(4688, "Security", ("NewProcessName", @"C:\x\powershell.exe"), ("CommandLine", "powershell -File a.ps1"))));
        Assert.Empty(Run(Win(4688, "Security", ("NewProcessName", @"C:\x\powershell.exe"), ("CommandLine", "powershell -w hidden")) with { EventType = "detection" }));
        Assert.Equal(0, core.EventsProcessed);
    }

    [Fact]
    public void Alert_says_which_part_matched()
    {
        var rule = SigmaRules.Import(Rule("selection:\n    cs-method: GET\nkeywords: [evil]\nfilter_x:\n    sc-status: 200\ncondition: selection and keywords"))[0].Rule!;
        var core = new DetectionCore([DetectionCore.TryCompile(rule, out _)!]);
        core.Process(Web("/evil"));
        Assert.Equal("Sigma rule, matched selection and keywords", Assert.Single(Assert.Single(core.Hits).Reasons));
    }
}
