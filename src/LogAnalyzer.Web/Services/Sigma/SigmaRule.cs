using System.Buffers;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Services.Sigma;

/// <summary>
/// One Sigma detection rule (sigmahq.io, specification 2.1), ready to run on the app's events. Supported: selections,
/// keyword lists, wildcards, the modifiers below, and / or / not / "1 of x*" / "all of them". Not supported, and said
/// so: correlation and filter documents, "| count()" conditions, placeholders (expand) and time modifiers.
/// </summary>
public sealed class SigmaRule
{
    public required string Title { get; init; }
    public string? Id { get; init; }
    public string? Status { get; init; }
    public string? Level { get; init; }
    public string? Author { get; init; }
    public string? Description { get; init; }
    public string? Reference { get; init; }
    public IReadOnlyList<string> Tags { get; init; } = [];
    public LogSource Source { get; init; }
    /// <summary>Things that will never match in this app's logs (the rule still runs).</summary>
    public IReadOnlyList<string> Warnings { get; init; } = [];

    private readonly Dictionary<string, Func<SigmaEvent, bool>> _selections = new(StringComparer.Ordinal);
    private Func<SigmaEvent, bool> _condition = _ => false;
    private Func<DetectionEvent, bool>? _applies;

    public bool Matches(SigmaEvent e) => (_applies is null || _applies(e.Event)) && _condition(e);

    /// <summary>The parts of the rule that matched, for the alert's "Why".</summary>
    public string Explain(SigmaEvent e) =>
        "Sigma rule, matched " + string.Join(" and ", _selections.Where(s => !s.Key.StartsWith("filter", StringComparison.OrdinalIgnoreCase) && s.Value(e)).Select(s => s.Key).Take(4));

    public static SigmaRule Parse(string yaml)
    {
        var doc = SigmaYaml.Parse(yaml);
        if (doc.ContainsKey("correlation"))
            throw new SigmaException("Correlation rules are not supported.");
        if (doc.ContainsKey("filter") || doc.ContainsKey("action"))
            throw new SigmaException("Filter and collection documents are not supported, only single detection rules.");
        var title = Text(doc, "title") ?? throw new SigmaException("The rule has no title.");
        if (doc.GetValueOrDefault("logsource") is not Dictionary<string, object?> logsource)
            throw new SigmaException("The rule has no logsource.");
        if (doc.GetValueOrDefault("detection") is not Dictionary<string, object?> detection)
            throw new SigmaException("The rule has no detection.");

        var (source, applies) = SigmaLogSource.Resolve(Text(logsource, "product"), Text(logsource, "category"), Text(logsource, "service"));
        var warnings = new List<string>();
        var rule = new SigmaRule
        {
            Title = title.Trim(), Id = Text(doc, "id"), Status = Text(doc, "status"), Level = Text(doc, "level"),
            Author = doc.GetValueOrDefault("author") is List<object?> authors ? string.Join(", ", authors.OfType<string>()) : Text(doc, "author"),
            Description = Text(doc, "description"),
            Reference = Strings(doc.GetValueOrDefault("references")).FirstOrDefault(r => Uri.TryCreate(r, UriKind.Absolute, out var u) && u.Scheme is "http" or "https"),
            Tags = Strings(doc.GetValueOrDefault("tags")).ToList(), Source = source, Warnings = warnings, _applies = applies
        };

        if (detection.ContainsKey("timeframe"))
            throw new SigmaException("Rules that count events in a time frame are not supported.");
        var compiler = new SigmaCompiler(source, warnings);
        foreach (var (name, value) in detection.Where(d => d.Key != "condition"))
            rule._selections[name] = compiler.Selection(name, value);
        if (rule._selections.Count == 0)
            throw new SigmaException("The detection has no selection.");
        var conditions = Strings(detection.GetValueOrDefault("condition")).ToList();
        if (conditions.Count == 0)
            throw new SigmaException("The detection has no condition.");
        var compiled = conditions.Select(c => new SigmaCondition(c, rule._selections).Compile()).ToList();
        rule._condition = compiled.Count == 1 ? compiled[0] : e => compiled.Any(c => c(e));
        return rule;
    }

    private static string? Text(Dictionary<string, object?> map, string key) => map.GetValueOrDefault(key) as string;

    private static IEnumerable<string> Strings(object? value) =>
        value switch { string s => [s], List<object?> list => list.OfType<string>(), _ => [] };
}

/// <summary>Which of the app's logs a rule belongs to, and which events of it.</summary>
internal static class SigmaLogSource
{
    private static readonly Dictionary<string, string> Channels = new(StringComparer.OrdinalIgnoreCase)
    {
        ["security"] = "Security", ["system"] = "System", ["application"] = "Application",
        ["sysmon"] = "Microsoft-Windows-Sysmon/Operational", ["powershell"] = "Microsoft-Windows-PowerShell/Operational",
        ["powershell-classic"] = "Windows PowerShell", ["windefend"] = "Microsoft-Windows-Windows Defender/Operational",
        ["taskscheduler"] = "Microsoft-Windows-TaskScheduler/Operational", ["wmi"] = "Microsoft-Windows-WMI-Activity/Operational",
        ["terminalservices-localsessionmanager"] = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        ["bits-client"] = "Microsoft-Windows-Bits-Client/Operational", ["ntlm"] = "Microsoft-Windows-NTLM/Operational",
        ["firewall-as"] = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", ["applocker"] = "Microsoft-Windows-AppLocker/",
        ["codeintegrity-operational"] = "Microsoft-Windows-CodeIntegrity/Operational", ["printservice-admin"] = "Microsoft-Windows-PrintService/Admin",
        ["printservice-operational"] = "Microsoft-Windows-PrintService/Operational", ["smbclient-security"] = "Microsoft-Windows-SmbClient/Security",
        ["openssh"] = "OpenSSH/Operational", ["dns-server"] = "DNS Server", ["msexchange-management"] = "MSExchange Management",
        ["appxdeployment-server"] = "Microsoft-Windows-AppXDeploymentServer/Operational", ["security-mitigations"] = "Microsoft-Windows-Security-Mitigations/"
    };

    /// <summary>Sysmon event ids per Sigma category.</summary>
    private static readonly Dictionary<string, int[]> Sysmon = new(StringComparer.OrdinalIgnoreCase)
    {
        ["process_creation"] = [1], ["file_change"] = [2], ["network_connection"] = [3], ["sysmon_status"] = [4, 16], ["process_termination"] = [5],
        ["driver_load"] = [6], ["image_load"] = [7], ["create_remote_thread"] = [8], ["raw_access_thread"] = [9], ["process_access"] = [10],
        ["file_event"] = [11], ["registry_add"] = [12], ["registry_delete"] = [12], ["registry_set"] = [13], ["registry_rename"] = [14],
        ["registry_event"] = [12, 13, 14], ["create_stream_hash"] = [15], ["pipe_created"] = [17, 18], ["wmi_event"] = [19, 20, 21],
        ["dns_query"] = [22], ["file_delete"] = [23, 26], ["clipboard_capture"] = [24], ["process_tampering"] = [25]
    };

    private static readonly Dictionary<string, int> PowerShell = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ps_script"] = 4104, ["ps_module"] = 4103, ["ps_classic_start"] = 400, ["ps_classic_provider_start"] = 600
    };

    public static (LogSource Source, Func<DetectionEvent, bool>? Applies) Resolve(string? product, string? category, string? service)
    {
        var p = product?.ToLowerInvariant();
        var c = category?.ToLowerInvariant();
        var s = service?.ToLowerInvariant();
        if (p == "windows")
            return (LogSource.WindowsEvent, Windows(c, s));
        if (c is "webserver" or "proxy" || c is null && (p ?? s) is "apache" or "nginx" or "iis" or "modsecurity")
            return s == "error" || p == "modsecurity" || s == "modsecurity"
                ? throw new SigmaException("The rule is for web server error logs; the app reads access logs.")
                : (LogSource.WebAccess, null);
        if (c == "firewall" || c is null && p is "paloalto" or "cisco" or "fortinet" or "fortigate" or "checkpoint" or "juniper")
            return (LogSource.Firewall, null);
        throw new SigmaException($"The rule is for {string.Join(" / ", new[] { product, category, service }.Where(x => x is not null))} logs, which the app does not read (web, firewall and Windows logs only).");
    }

    private static Func<DetectionEvent, bool>? Windows(string? category, string? service)
    {
        if (service is not null)
        {
            if (!Channels.TryGetValue(service, out var channel))
                throw new SigmaException($"The Windows log \"{service}\" is not supported.");
            var byPrefix = channel.EndsWith('/');
            return e => e.Channel is null || (byPrefix ? e.Channel.StartsWith(channel, StringComparison.OrdinalIgnoreCase) : e.Channel.Equals(channel, StringComparison.OrdinalIgnoreCase));
        }
        if (category is null)
            return null;
        if (category == "process_creation") // Sysmon 1 or the security log's 4688
            return e => e.EventId == 4688 || e.EventId == 1 && IsSysmon(e);
        if (Sysmon.TryGetValue(category, out var ids))
            return e => e.EventId is int id && ids.Contains(id) && IsSysmon(e);
        if (PowerShell.TryGetValue(category, out var ps))
            return e => e.EventId == ps && (e.Channel is null || e.Channel.Contains("PowerShell", StringComparison.OrdinalIgnoreCase));
        if (category == "antivirus")
            return e => e.EventId is 1006 or 1007 or 1015 or 1116 or 1117 or 1118 or 1119;
        throw new SigmaException($"The Windows category \"{category}\" is not supported.");
    }

    private static bool IsSysmon(DetectionEvent e) => e.Channel is null || e.Channel.Contains("Sysmon", StringComparison.OrdinalIgnoreCase);
}

/// <summary>An event as Sigma sees it; computed once per event for all rules (<see cref="EventContext.Get{T}"/>).</summary>
public sealed class SigmaEvent(DetectionEvent e)
{
    public DetectionEvent Event => e;

    private (string Path, string? Query, string DecodedPath, string? DecodedQuery, string DecodedUrl, string? DecodedReferrer)? _web;

    internal (string Path, string? Query, string DecodedPath, string? DecodedQuery, string DecodedUrl, string? DecodedReferrer) Web
    {
        get
        {
            if (_web is { } w)
                return w;
            var q = e.Url.IndexOf('?');
            var path = q < 0 ? e.Url : e.Url[..q];
            var query = q < 0 ? null : e.Url[(q + 1)..];
            w = (path, query, UrlDecoder.Decode(path), query is null ? null : UrlDecoder.Decode(query), UrlDecoder.Decode(e.Url), e.Referrer is null ? null : UrlDecoder.Decode(e.Referrer));
            _web = w;
            return w;
        }
    }

    /// <summary>Everything a keyword (value without a field) is searched in.</summary>
    internal IEnumerable<string> AllText(LogSource source)
    {
        yield return e.Url;
        switch (source)
        {
            case LogSource.WebAccess:
                if (!ReferenceEquals(Web.DecodedUrl, e.Url))
                    yield return Web.DecodedUrl;
                if (e.UserAgent is not null)
                    yield return e.UserAgent;
                if (Web.DecodedReferrer is { } referrer)
                    yield return referrer;
                break;
            case LogSource.Firewall:
                if (e.ThreatName is not null)
                    yield return e.ThreatName;
                if (e.RuleName is not null)
                    yield return e.RuleName;
                break;
            default:
                if (e.Provider is not null)
                    yield return e.Provider;
                foreach (var v in e.Fields.Values)
                    yield return v;
                break;
        }
    }
}

/// <summary>A field's value; web text has two forms (as logged and decoded) and either may match.</summary>
internal readonly record struct SigmaValue(string? A, string? B = null)
{
    public bool Any(Func<string?, bool> test) => test(A) || B is not null && !string.Equals(A, B, StringComparison.Ordinal) && test(B);
}

/// <summary>Sigma field names to the app's fields.</summary>
internal static class SigmaFields
{
    /// <summary>Null when this kind of log has no such field.</summary>
    public static Func<SigmaEvent, SigmaValue>? Find(LogSource source, string name) => source switch
    {
        LogSource.WebAccess => Web(name.ToLowerInvariant()),
        LogSource.Firewall => Firewall(name.ToLowerInvariant()),
        _ => Windows(name)
    };

    private static Func<SigmaEvent, SigmaValue>? Web(string name) => name switch
    {
        "c-ip" or "src_ip" or "clientip" => e => new(e.Event.ClientIp),
        "cs-method" => e => new(e.Event.Method),
        "cs-uri-stem" or "c-uri-stem" => e => new(e.Web.Path, e.Web.DecodedPath),
        "cs-uri-query" or "c-uri-query" => e => new(e.Web.Query, e.Web.DecodedQuery),
        "cs-uri" or "c-uri" or "uri" or "url" => e => new(e.Event.Url, e.Web.DecodedUrl),
        "c-uri-extension" => e => new(Path.GetExtension(e.Web.Path.Length > 300 ? e.Web.Path[^300..] : e.Web.Path).TrimStart('.')),
        "sc-status" => e => new(e.Event.StatusCode.ToString(CultureInfo.InvariantCulture)),
        "sc-bytes" => e => new(e.Event.ResponseSize?.ToString(CultureInfo.InvariantCulture)),
        "cs-user-agent" or "c-useragent" or "cs(user-agent)" or "useragent" => e => new(e.Event.UserAgent),
        "cs-referer" or "cs-referrer" or "cs(referer)" or "referer" => e => new(e.Event.Referrer, e.Web.DecodedReferrer),
        _ => null
    };

    private static Func<SigmaEvent, SigmaValue>? Firewall(string name) => name switch
    {
        "src_ip" or "srcip" or "sourceip" => e => new(e.Event.ClientIp),
        "dst_ip" or "dstip" or "destinationip" => e => new(e.Event.DestinationIp),
        "src_port" or "srcport" or "sourceport" => e => new(e.Event.SourcePort?.ToString(CultureInfo.InvariantCulture)),
        "dst_port" or "dstport" or "destinationport" => e => new(e.Event.DestinationPort?.ToString(CultureInfo.InvariantCulture)),
        "protocol" or "proto" => e => new(e.Event.Transport),
        "rule" or "rulename" => e => new(e.Event.RuleName),
        "threat" or "signature" => e => new(e.Event.ThreatName),
        "message" => e => new(e.Event.Url),
        "action" => e => e.Event.Action switch
        {
            FirewallAction.Allow => new("allow", "accept"),
            FirewallAction.Deny => new("deny", "block"),
            FirewallAction.Drop => new("drop", "blocked"),
            FirewallAction.Reject => new("reject", "blocked"),
            FirewallAction.Alert => new("alert"),
            _ => new(null)
        },
        _ => null
    };

    private static Func<SigmaEvent, SigmaValue> Windows(string name) => name switch
    {
        "EventID" or "EventId" => e => new(e.Event.EventId?.ToString(CultureInfo.InvariantCulture)),
        "Channel" => e => new(e.Event.Channel),
        "Provider_Name" or "ProviderName" => e => new(e.Event.Provider),
        "Computer" or "ComputerName" => e => new(e.Event.Device),
        // The security log (4688) calls these fields differently from Sysmon, whose names Sigma uses.
        "Image" => e => Data(e, "Image", "NewProcessName"),
        "ParentImage" => e => Data(e, "ParentImage", "ParentProcessName"),
        "User" => e => Data(e, "User", "SubjectUserName"),
        _ => e => Data(e, name, null)
    };

    private static SigmaValue Data(SigmaEvent e, string name, string? other) =>
        new(e.Event.Fields.TryGetValue(name, out var v) ? v : other is not null && e.Event.Fields.TryGetValue(other, out v) ? v : null);
}

/// <summary>Compiles selections (field conditions and keyword lists).</summary>
internal sealed class SigmaCompiler(LogSource source, List<string> warnings)
{
    private static readonly HashSet<string> Known =
    [
        "all", "contains", "startswith", "endswith", "re", "i", "m", "s", "cased", "base64", "base64offset", "utf16le", "utf16be", "utf16", "wide",
        "windash", "cidr", "lt", "lte", "gt", "gte", "exists", "neq", "fieldref"
    ];

    public Func<SigmaEvent, bool> Selection(string name, object? value)
    {
        switch (value)
        {
            case Dictionary<string, object?> map:
                if (map.Count == 0)
                    throw new SigmaException($"\"{name}\" is empty.");
                var all = map.Select(p => Item(p.Key, p.Value)).ToArray();
                return e => Array.TrueForAll(all, t => t(e));
            case List<object?> list when list.Count > 0 && list.All(v => v is Dictionary<string, object?>):
                var any = list.Select(v => Selection(name, v)).ToArray();
                return e => Array.Exists(any, t => t(e));
            case List<object?> list when list.Count > 0 && list.All(v => v is string):
                return Item("", list);
            case string:
                return Item("", value);
            default:
                throw new SigmaException($"\"{name}\" is neither a list of words nor field conditions.");
        }
    }

    private Func<SigmaEvent, bool> Item(string key, object? value)
    {
        var parts = key.Split('|');
        var field = parts[0];
        var mods = parts.Skip(1).Select(m => m.ToLowerInvariant()).ToHashSet();
        if (mods.FirstOrDefault(m => !Known.Contains(m)) is { } unknown)
            throw new SigmaException($"The modifier \"{unknown}\" is not supported.");
        if (value is Dictionary<string, object?>)
            throw new SigmaException($"\"{key}\" has nested conditions, which Sigma does not allow.");
        var values = value is List<object?> list ? list : [value];
        if (values.Any(v => v is not (string or null)))
            throw new SigmaException($"\"{key}\" has a nested list.");
        if (values.Count == 0)
            throw new SigmaException($"\"{key}\" has no value.");

        if (field.Length == 0) // keywords: anywhere in the event
        {
            mods.Add("contains");
            var words = Tests(values.Select(v => (string?)v ?? throw new SigmaException("A keyword is empty.")).ToList(), mods);
            return mods.Contains("all")
                ? e => Array.TrueForAll(words, w => e.AllText(source).Any(w))
                : e =>
                {
                    foreach (var text in e.AllText(source))
                        foreach (var w in words)
                            if (w(text))
                                return true;
                    return false;
                };
        }

        var read = SigmaFields.Find(source, field);
        if (read is null)
        {
            var warning = $"These logs have no field \"{field}\".";
            if (!warnings.Contains(warning))
                warnings.Add(warning);
            read = _ => new SigmaValue(null);
        }
        if (mods.Contains("exists"))
        {
            var wanted = values[0] is string s && s.Equals("true", StringComparison.OrdinalIgnoreCase);
            return e => read(e).A is not null == wanted;
        }
        if (mods.Contains("fieldref"))
        {
            var others = values.Select(v => SigmaFields.Find(source, (string?)v ?? "") ?? throw new SigmaException($"These logs have no field \"{v}\".")).ToArray();
            return Negated(mods, e => others.Any(o => Compare(read(e).A, o(e).A, mods)));
        }

        var tests = Tests(values.Select(v => (string?)v).ToList(), mods);
        Func<SigmaEvent, bool> test = mods.Contains("all")
            ? e => { var v = read(e); return Array.TrueForAll(tests, t => v.Any(t)); }
            : e => { var v = read(e); return Array.Exists(tests, t => v.Any(t)); };
        return Negated(mods, test);
    }

    private static Func<SigmaEvent, bool> Negated(HashSet<string> mods, Func<SigmaEvent, bool> test) => mods.Contains("neq") ? e => !test(e) : test;

    private static bool Compare(string? a, string? b, HashSet<string> mods)
    {
        if (a is null || string.IsNullOrEmpty(b))
            return false;
        return mods.Contains("contains") ? a.Contains(b, StringComparison.OrdinalIgnoreCase)
            : mods.Contains("startswith") ? a.StartsWith(b, StringComparison.OrdinalIgnoreCase)
            : mods.Contains("endswith") ? a.EndsWith(b, StringComparison.OrdinalIgnoreCase)
            : a.Equals(b, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>One test per value; plain "contains" words are searched for all at once (one pass over the text).</summary>
    private static Func<string?, bool>[] Tests(List<string?> values, HashSet<string> mods)
    {
        var tests = new List<Func<string?, bool>>();
        var plain = mods.Contains("contains") && mods.All(m => m is "contains" or "neq")
            ? values.Where(v => !string.IsNullOrEmpty(v) && v.IndexOfAny(['*', '?', '\\']) < 0).Select(v => v!).ToArray()
            : [];
        if (plain.Length > 1)
        {
            var search = SearchValues.Create(plain, StringComparison.OrdinalIgnoreCase);
            tests.Add(v => v is not null && v.AsSpan().ContainsAny(search));
            values = values.Except(plain).ToList();
        }
        tests.AddRange(values.Select(v => v is null ? (Func<string?, bool>)string.IsNullOrEmpty : Test(v, mods)));
        return [.. tests];
    }

    /// <summary>The test for one value.</summary>
    private static Func<string?, bool> Test(string value, HashSet<string> mods)
    {
        if (mods.Contains("re"))
        {
            var flags = (mods.Contains("i") ? "i" : "") + (mods.Contains("m") ? "m" : "") + (mods.Contains("s") ? "s" : "");
            var errors = new List<string>();
            RuleValidator.CheckBacktracking(value, "Regular expression", errors);
            if (errors.Count > 0)
                throw new SigmaException(errors[0]);
            try
            {
                var regex = DetectionCore.Build(flags.Length > 0 ? $"(?{flags}){value}" : value, out _) ?? throw new SigmaException("A regular expression is empty.");
                return v => v is not null && regex.IsMatch(v);
            }
            catch (ArgumentException ex)
            {
                throw new SigmaException("Invalid regular expression: " + ex.Message);
            }
        }
        if (mods.Contains("cidr"))
            return Cidr(value);
        foreach (var (name, compare) in new (string, Func<double, double, bool>)[] { ("lte", (a, b) => a <= b), ("gte", (a, b) => a >= b), ("lt", (a, b) => a < b), ("gt", (a, b) => a > b) })
            if (mods.Contains(name))
            {
                if (!double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var limit))
                    throw new SigmaException($"\"{value}\" is not a number.");
                return v => double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var n) && compare(n, limit);
            }

        IEnumerable<string> variants = mods.Contains("windash") ? Dashes(value) : [value];
        var encoding = mods.Contains("utf16be") ? Encoding.BigEndianUnicode : mods.Contains("wide") || mods.Contains("utf16le") || mods.Contains("utf16") ? Encoding.Unicode : null;
        if (mods.Contains("base64offset"))
            variants = variants.SelectMany(v => Offsets((encoding ?? Encoding.UTF8).GetBytes(v)));
        else if (mods.Contains("base64"))
            variants = variants.Select(v => Convert.ToBase64String((encoding ?? Encoding.UTF8).GetBytes(v)));
        else if (encoding is not null)
            throw new SigmaException("wide / utf16 only work together with base64.");
        var tests = variants.Select(v => Wildcards(v, mods)).ToArray();
        return tests.Length == 1 ? tests[0] : v => Array.Exists(tests, t => t(v));
    }

    /// <summary>"-enc" also written with / or a typographic dash.</summary>
    private static IEnumerable<string> Dashes(string value) =>
        new[] { '-', '/', '–', '—', '―' }.Select(d => Regex.Replace(value, @"(^|(?<=\s))[-/](?=\w)", d.ToString())).Distinct();

    /// <summary>The three ways a text can appear inside a longer base64 string.</summary>
    private static IEnumerable<string> Offsets(byte[] bytes)
    {
        for (var shift = 0; shift < 3; shift++)
        {
            var encoded = Convert.ToBase64String([.. new byte[shift], .. bytes]);
            var start = shift switch { 0 => 0, 1 => 2, _ => 3 };
            var end = encoded.Length - ((bytes.Length + shift) % 3) switch { 0 => 0, 1 => 3, _ => 2 };
            if (end > start)
                yield return encoded[start..end];
        }
    }

    /// <summary>Text with * and ? as wildcards; "\*" is a real star, "\\" a real backslash.</summary>
    private static Func<string?, bool> Wildcards(string value, HashSet<string> mods)
    {
        var cased = mods.Contains("cased");
        var parts = new List<(char Char, bool Wild)>();
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '\\' && i + 1 < value.Length && value[i + 1] is '*' or '?' or '\\')
                parts.Add((value[++i], false));
            else
                parts.Add((value[i], value[i] is '*' or '?'));
        }
        bool leading = mods.Contains("contains") || mods.Contains("endswith") || mods.Contains("base64offset"),
            trailing = mods.Contains("contains") || mods.Contains("startswith") || mods.Contains("base64offset");
        while (parts.Count > 0 && parts[0] is { Wild: true, Char: '*' })
        {
            parts.RemoveAt(0);
            leading = true;
        }
        while (parts.Count > 0 && parts[^1] is { Wild: true, Char: '*' })
        {
            parts.RemoveAt(parts.Count - 1);
            trailing = true;
        }
        if (!parts.Exists(p => p.Wild))
        {
            var text = string.Concat(parts.Select(p => p.Char));
            var mode = cased ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
            if (text.Length == 0)
                return leading || trailing ? v => v is not null : string.IsNullOrEmpty;
            return (leading, trailing) switch
            {
                (true, true) => v => v is not null && v.Contains(text, mode),
                (true, false) => v => v is not null && v.EndsWith(text, mode),
                (false, true) => v => v is not null && v.StartsWith(text, mode),
                _ => v => v is not null && v.Equals(text, mode)
            };
        }
        var pattern = new StringBuilder(cased ? "(?s)" : "(?is)").Append(leading ? "" : @"\A");
        foreach (var (c, wild) in parts)
            pattern.Append(!wild ? Regex.Escape(c.ToString()) : c == '*' ? ".*" : ".");
        pattern.Append(trailing ? "" : @"\z");
        var regex = new Regex(pattern.ToString(), RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, DetectionCore.RegexTimeout);
        return v => v is not null && regex.IsMatch(v);
    }

    private static Func<string?, bool> Cidr(string value)
    {
        var slash = value.IndexOf('/');
        if (slash < 0 || !IPAddress.TryParse(value.AsSpan(0, slash), out var network) || !int.TryParse(value.AsSpan(slash + 1), out var length)
            || length < 0 || length > network.GetAddressBytes().Length * 8)
            throw new SigmaException($"\"{value}\" is not a network like 10.0.0.0/8.");
        var prefix = network.GetAddressBytes();
        return v =>
        {
            if (v is null || !IPAddress.TryParse(v, out var ip))
                return false;
            var bytes = ip.GetAddressBytes();
            if (bytes.Length != prefix.Length)
                return false;
            for (var bit = 0; bit < length; bit += 8)
            {
                var mask = length - bit >= 8 ? 0xff : 0xff << (8 - (length - bit)) & 0xff;
                if ((bytes[bit / 8] & mask) != (prefix[bit / 8] & mask))
                    return false;
            }
            return true;
        };
    }
}

/// <summary>"selection and not 1 of filter_*": or binds weakest, then and, then not.</summary>
internal sealed class SigmaCondition
{
    private readonly List<string> _tokens;
    private readonly Dictionary<string, Func<SigmaEvent, bool>> _selections;
    private readonly string _text;
    private int _p;
    private int _depth;

    public SigmaCondition(string text, Dictionary<string, Func<SigmaEvent, bool>> selections)
    {
        if (text.Contains('|'))
            throw new SigmaException("Conditions that count (\"| count() ...\") are not supported.");
        _text = text;
        _selections = selections;
        _tokens = Regex.Matches(text, @"\(|\)|[^\s()]+").Select(m => m.Value).ToList();
    }

    public Func<SigmaEvent, bool> Compile()
    {
        var result = Or();
        return _p == _tokens.Count ? result : throw Wrong();
    }

    private SigmaException Wrong() => new($"The condition \"{(_text.Length > 120 ? _text[..120] : _text)}\" cannot be read{(_p < _tokens.Count ? $" at \"{_tokens[_p]}\"" : "")}.");

    private bool Take(string word)
    {
        if (_p >= _tokens.Count || !_tokens[_p].Equals(word, StringComparison.OrdinalIgnoreCase))
            return false;
        _p++;
        return true;
    }

    private Func<SigmaEvent, bool> Or()
    {
        var left = And();
        while (Take("or"))
        {
            var (a, b) = (left, And());
            left = e => a(e) || b(e);
        }
        return left;
    }

    private Func<SigmaEvent, bool> And()
    {
        var left = Not();
        while (Take("and"))
        {
            var (a, b) = (left, Not());
            left = e => a(e) && b(e);
        }
        return left;
    }

    private Func<SigmaEvent, bool> Not()
    {
        if (++_depth > 50)
            throw Wrong();
        try
        {
            if (Take("not"))
            {
                var inner = Not();
                return e => !inner(e);
            }
            if (Take("("))
            {
                var inner = Or();
                return Take(")") ? inner : throw Wrong();
            }
        }
        finally
        {
            _depth--;
        }
        if (_p + 2 < _tokens.Count && _tokens[_p + 1].Equals("of", StringComparison.OrdinalIgnoreCase))
        {
            var every = _tokens[_p].Equals("all", StringComparison.OrdinalIgnoreCase);
            if (!every && _tokens[_p] != "1" && !_tokens[_p].Equals("any", StringComparison.OrdinalIgnoreCase))
                throw Wrong();
            var pattern = _tokens[_p + 2];
            var chosen = _selections.Where(s => pattern.Equals("them", StringComparison.OrdinalIgnoreCase)
                    ? !s.Key.StartsWith('_')
                    : Regex.IsMatch(s.Key, "^" + Regex.Escape(pattern).Replace(@"\*", ".*") + "$", RegexOptions.NonBacktracking))
                .Select(s => s.Value).ToArray();
            if (chosen.Length == 0)
                throw new SigmaException($"The condition uses \"{pattern}\", but no selection has such a name.");
            _p += 3;
            return every ? e => Array.TrueForAll(chosen, c => c(e)) : e => Array.Exists(chosen, c => c(e));
        }
        if (_p < _tokens.Count && _selections.TryGetValue(_tokens[_p], out var selection))
        {
            _p++;
            return selection;
        }
        throw _p < _tokens.Count && _tokens[_p] is not ("(" or ")") ? new SigmaException($"The condition uses \"{_tokens[_p]}\", which is not defined.") : Wrong();
    }
}
