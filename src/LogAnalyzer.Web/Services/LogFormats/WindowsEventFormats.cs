using System.Globalization;
using System.Text;
using System.Text.Json;
using LogAnalyzer.Web.Models;
using LogAnalyzer.Web.Services.Windows;

namespace LogAnalyzer.Web.Services.LogFormats;

/// <summary>
/// Windows events with one JSON object per line: .evtx files read by the app, EvtxECmd --json (Eric Zimmerman),
/// Chainsaw hunt (--json / --jsonl) and Hayabusa json-timeline. Chainsaw and Hayabusa lines are detections.
/// </summary>
public sealed class WindowsEventJsonFormat : ILogFormat
{
    public string Id => "windows-events";
    public string DisplayName => "Windows events (.evtx, EvtxECmd, Chainsaw, Hayabusa JSON)";
    public LogSource Source => LogSource.WindowsEvent;
    public int Specificity => 100;
    public ILineParser CreateParser(LogParseContext context) => new Parser();

    private sealed class Parser : ILineParser
    {
        public ParseOutcome Parse(string line, out ParsedLine? result)
        {
            result = null;
            var text = line.AsSpan().Trim().TrimEnd(',');
            if (text.Length < 20 || text[0] != '{' || text[^1] != '}' || !text.Contains("\"", StringComparison.Ordinal))
                return ParseOutcome.Failed;
            try
            {
                using var doc = JsonDocument.Parse(Encoding.UTF8.GetBytes(text.ToString()), new JsonDocumentOptions { MaxDepth = 32 });
                var e = Read(doc.RootElement);
                if (e is null)
                    return ParseOutcome.Failed;
                result = e.ToLine();
                return ParseOutcome.Parsed;
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException)
            {
                return ParseOutcome.Failed;
            }
        }

        private static WindowsEvent? Read(JsonElement r)
        {
            if (Text(r, "LogAnalyzerEvent") is not null)
                return Own(r);
            if (r.TryGetProperty("document", out var document) || r.TryGetProperty("documents", out document))
                return Chainsaw(r, document);
            if (Text(r, "RuleTitle") is not null && Text(r, "Timestamp") is not null)
                return Hayabusa(r);
            if (Text(r, "EventId") is not null && Text(r, "TimeCreated") is not null)
                return EvtxECmd(n => Text(r, n));
            return null;
        }

        private static WindowsEvent? Own(JsonElement r)
        {
            if (!int.TryParse(Text(r, "EventId"), out var id) || !WindowsEventText.Time(Text(r, "Time"), out var time))
                return null;
            var e = new WindowsEvent
            {
                EventId = id, Channel = Text(r, "Channel"), Provider = Text(r, "Provider"), Computer = Text(r, "Computer"),
                Time = time, Level = Text(r, "Level"), Message = Text(r, "Message")
            };
            if (r.TryGetProperty("Data", out var data) && data.ValueKind == JsonValueKind.Object)
                foreach (var p in data.EnumerateObject())
                    e.Data.TryAdd(p.Name, Scalar(p.Value));
            return e;
        }

        private static WindowsEvent? Chainsaw(JsonElement r, JsonElement document)
        {
            if (Text(r, "name") is not { } rule || !WindowsEventText.Time(Text(r, "timestamp"), out var time))
                return null;
            if (document.ValueKind == JsonValueKind.Array)
                document = document.EnumerateArray().FirstOrDefault();
            var e = new WindowsEvent { Data = new(StringComparer.OrdinalIgnoreCase) };
            if (document.ValueKind == JsonValueKind.Object && document.TryGetProperty("data", out var data)
                && data.ValueKind == JsonValueKind.Object && data.TryGetProperty("Event", out var ev) && ev.ValueKind == JsonValueKind.Object)
            {
                if (ev.TryGetProperty("System", out var sys) && sys.ValueKind == JsonValueKind.Object)
                {
                    // <EventID Qualifiers="0">4625</EventID> becomes a number or {"#text": 4625, ...}
                    var idText = sys.TryGetProperty("EventID", out var id) && id.ValueKind == JsonValueKind.Object ? Text(id, "#text") : Text(sys, "EventID");
                    e = e with
                    {
                        EventId = int.TryParse(idText, out var n) ? n : 0,
                        Channel = Text(sys, "Channel"), Computer = Text(sys, "Computer"),
                        Provider = sys.TryGetProperty("Provider_attributes", out var pa) && pa.ValueKind == JsonValueKind.Object ? Text(pa, "Name")
                            : sys.TryGetProperty("Provider", out var pr) && pr.ValueKind == JsonValueKind.Object ? Text(pr, "Name") : null
                    };
                }
                foreach (var section in new[] { "EventData", "UserData" })
                    if (ev.TryGetProperty(section, out var sectionData))
                        Flatten(sectionData, e.Data);
            }
            Meta(r, e.Data, "authors", "tags", "id");
            return e with { Time = time, Level = Text(r, "level") ?? "medium", Tool = "chainsaw", ToolRule = rule };
        }

        private static WindowsEvent? Hayabusa(JsonElement r)
        {
            if (!WindowsEventText.Time(Text(r, "Timestamp"), out var time))
                return null;
            var e = new WindowsEvent
            {
                Time = time, EventId = int.TryParse(Text(r, "EventID"), out var id) ? id : 0, Channel = WindowsEventText.ChannelName(Text(r, "Channel")),
                Computer = Text(r, "Computer"), Level = Text(r, "Level"), Tool = "hayabusa", ToolRule = Text(r, "RuleTitle")
            };
            foreach (var section in new[] { "Details", "ExtraFieldInfo" })
                if (r.TryGetProperty(section, out var d))
                    if (d.ValueKind == JsonValueKind.String)
                        WindowsEventText.SplitDetails(d.GetString(), e.Data);
                    else
                        Flatten(d, e.Data);
            Meta(r, e.Data, "RuleAuthor", "MitreTags", "RuleID");
            return e;
        }

        /// <summary>Rule author and ATT&amp;CK tags travel with the event so the alert can show them.</summary>
        private static void Meta(JsonElement r, Dictionary<string, string?> data, string author, string tags, string id)
        {
            string? Join(string name) => r.TryGetProperty(name, out var v)
                ? v.ValueKind == JsonValueKind.Array ? string.Join(", ", v.EnumerateArray().Select(Scalar)) : Scalar(v)
                : null;
            data["_author"] = Join(author);
            data["_tags"] = Join(tags);
            data["_id"] = Join(id);
        }

        private static void Flatten(JsonElement e, Dictionary<string, string?> data)
        {
            if (e.ValueKind != JsonValueKind.Object)
                return;
            foreach (var p in e.EnumerateObject())
                if (p.Value.ValueKind == JsonValueKind.Object)
                    Flatten(p.Value, data);
                else if (!p.Name.EndsWith("_attributes", StringComparison.Ordinal))
                    data.TryAdd(p.Name, Scalar(p.Value));
        }
    }

    /// <summary>One row of EvtxECmd output (JSON or CSV), given a way to look up a column.</summary>
    internal static WindowsEvent? EvtxECmd(Func<string, string?> column)
    {
        if (!int.TryParse(column("EventId"), out var id) || !WindowsEventText.Time(column("TimeCreated"), out var time))
            return null;
        var e = new WindowsEvent
        {
            EventId = id, Time = time, Channel = column("Channel"), Provider = column("Provider"), Computer = column("Computer"),
            Level = WindowsEvent.LevelName(column("Level") switch { "LogAlways" or "Info" => "4", var l => l }, column("Keywords") ?? "")
        };
        WindowsEventText.Payload(column("Payload"), e.Data);
        // "WS01 (203.0.113.5)"
        if (column("RemoteHost") is { } host && host.LastIndexOf('(') is var open and >= 0 && host.TrimEnd().EndsWith(')'))
            e.Data.TryAdd("IpAddress", host[(open + 1)..].Trim().TrimEnd(')'));
        if (column("ExecutableInfo") is { Length: > 0 } exe)
            e.Data.TryAdd("ExecutableInfo", exe);
        var extra = new[] { "PayloadData1", "PayloadData2", "PayloadData3" }.Select(column).Where(v => !string.IsNullOrWhiteSpace(v));
        var summary = string.Join(", ", new[] { column("MapDescription"), column("UserName") }.Concat(extra).Append(column("ExecutableInfo")).Where(v => !string.IsNullOrWhiteSpace(v)));
        return e with { Message = summary.Length == 0 ? null : summary };
    }

    internal static string? Text(JsonElement r, string name) =>
        r.ValueKind == JsonValueKind.Object && r.TryGetProperty(name, out var v) ? Scalar(v) : null;

    internal static string? Scalar(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.String => v.GetString(),
        JsonValueKind.Null or JsonValueKind.Undefined => null,
        _ => v.GetRawText()
    };
}

/// <summary>EvtxECmd --csv, Hayabusa csv-timeline and Chainsaw hunt --csv. A quoted value may continue on the next line.</summary>
public sealed class WindowsEventCsvFormat : ILogFormat
{
    public string Id => "windows-events-csv";
    public string DisplayName => "Windows events (EvtxECmd, Hayabusa, Chainsaw CSV)";
    public LogSource Source => LogSource.WindowsEvent;
    public int Specificity => 90;
    public ILineParser CreateParser(LogParseContext context) => new Parser();

    private sealed class Parser : ILineParser
    {
        private const int MaxRecord = 200_000;
        private Dictionary<string, int>? _columns;
        private readonly StringBuilder _pending = new();

        public ParseOutcome Parse(string line, out ParsedLine? result)
        {
            result = null;
            if (_columns is null)
                return Header(line);

            _pending.Append(line);
            if (_pending.Length > MaxRecord)
            {
                _pending.Clear();
                return ParseOutcome.Failed;
            }
            var record = _pending.ToString();
            if (record.Count(c => c == '"') % 2 != 0) // an open quote: the record goes on in the next line
            {
                _pending.Append('\n');
                return ParseOutcome.Skipped;
            }
            _pending.Clear();

            var cells = Split(record);
            string? Cell(string name) => _columns.TryGetValue(name, out var i) && i < cells.Count && cells[i].Length > 0 ? cells[i] : null;
            var e = _columns.ContainsKey("RuleTitle") ? Hayabusa(Cell)
                : _columns.ContainsKey("detections") ? Chainsaw(Cell)
                : WindowsEventJsonFormat.EvtxECmd(Cell);
            if (e is null)
                return ParseOutcome.Failed;
            result = e.ToLine();
            return ParseOutcome.Parsed;
        }

        private ParseOutcome Header(string line)
        {
            var names = line.Length < 4000 && line.Contains(',') ? Split(line.TrimStart('﻿')) : [];
            bool Has(string n) => names.Contains(n, StringComparer.OrdinalIgnoreCase);
            if (!(Has("EventId") && Has("TimeCreated") && Has("Channel")) && !(Has("RuleTitle") && Has("Timestamp")) && !(Has("timestamp") && Has("detections")))
                return ParseOutcome.Failed;
            _columns = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (var i = 0; i < names.Count; i++)
                _columns.TryAdd(names[i], i);
            return ParseOutcome.Skipped;
        }

        private static WindowsEvent? Hayabusa(Func<string, string?> cell)
        {
            if (!WindowsEventText.Time(cell("Timestamp"), out var time) || cell("RuleTitle") is not { } rule)
                return null;
            var e = new WindowsEvent
            {
                Time = time, EventId = int.TryParse(cell("EventID"), out var id) ? id : 0, Channel = WindowsEventText.ChannelName(cell("Channel")),
                Computer = cell("Computer"), Level = cell("Level"), Tool = "hayabusa", ToolRule = rule
            };
            WindowsEventText.SplitDetails(cell("Details"), e.Data);
            WindowsEventText.SplitDetails(cell("ExtraFieldInfo"), e.Data);
            e.Data["_author"] = cell("RuleAuthor");
            e.Data["_tags"] = cell("MitreTags");
            e.Data["_id"] = cell("RuleID");
            return e;
        }

        private static WindowsEvent? Chainsaw(Func<string, string?> cell)
        {
            if (!WindowsEventText.Time(cell("timestamp"), out var time) || cell("detections") is not { } rules)
                return null;
            var e = new WindowsEvent
            {
                Time = time, EventId = int.TryParse(cell("Event ID"), out var id) ? id : 0, Computer = cell("Computer"),
                Channel = cell("Channel"), Level = "medium", Tool = "chainsaw",
                ToolRule = rules.Split(';')[0].Trim().TrimStart('+', '‣', ' ')
            };
            WindowsEventText.SplitDetails(cell("Event Data")?.Replace("\n", " ¦ "), e.Data);
            return e;
        }

        private static List<string> Split(string record)
        {
            var cells = new List<string>();
            var cell = new StringBuilder();
            var quoted = false;
            for (var i = 0; i < record.Length; i++)
            {
                var c = record[i];
                if (quoted)
                {
                    if (c != '"') cell.Append(c);
                    else if (i + 1 < record.Length && record[i + 1] == '"') { cell.Append('"'); i++; }
                    else quoted = false;
                }
                else if (c == '"') quoted = true;
                else if (c == ',') { cells.Add(cell.ToString()); cell.Clear(); }
                else cell.Append(c);
            }
            cells.Add(cell.ToString());
            return cells;
        }
    }
}

/// <summary>Text helpers of the Windows formats.</summary>
internal static class WindowsEventText
{
    public static bool Time(string? value, out DateTimeOffset time)
    {
        time = default;
        return !string.IsNullOrWhiteSpace(value)
               && DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out time)
               && time.Year is >= 1970 and <= 2100;
    }

    /// <summary>Hayabusa abbreviations.</summary>
    public static string? ChannelName(string? channel) => channel switch
    {
        "Sec" => "Security", "Sys" => "System", "App" => "Application", "PwSh" => "Microsoft-Windows-PowerShell/Operational",
        "PwShClassic" => "Windows PowerShell", "Sysmon" => "Microsoft-Windows-Sysmon/Operational",
        "Defender" => "Microsoft-Windows-Windows Defender/Operational", "TaskSch" => "Microsoft-Windows-TaskScheduler/Operational",
        _ => channel
    };

    /// <summary>Hayabusa "TgtUser: alice ¦ SrcIP: 203.0.113.5" into fields, with the usual names for the important ones.</summary>
    public static void SplitDetails(string? details, Dictionary<string, string?> data)
    {
        if (string.IsNullOrWhiteSpace(details))
            return;
        data.TryAdd("Details", details);
        foreach (var part in details.Split('¦'))
        {
            var colon = part.IndexOf(':');
            if (colon is <= 0 or > 60)
                continue;
            var name = part[..colon].Trim();
            data.TryAdd(name switch
            {
                "SrcIP" => "IpAddress", "TgtUser" => "TargetUserName", "SrcUser" => "SubjectUserName", "Cmdline" or "CmdLine" => "CommandLine",
                "Proc" => "NewProcessName", "Svc" => "ServiceName", "Path" => "ImagePath", "Type" => "LogonType", "ScriptBlock" => "ScriptBlockText",
                _ => name
            }, part[(colon + 1)..].Trim());
        }
    }

    /// <summary>EvtxECmd "Payload": {"EventData":{"Data":[{"@Name":"TargetUserName","#text":"alice"}, ...]}} into fields.</summary>
    public static void Payload(string? payload, Dictionary<string, string?> data)
    {
        if (string.IsNullOrWhiteSpace(payload) || payload[0] != '{')
            return;
        try
        {
            using var doc = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 32 });
            Walk(doc.RootElement);
        }
        catch (JsonException)
        {
            // not JSON (older versions): the summary columns are enough
        }

        void Walk(JsonElement e)
        {
            switch (e.ValueKind)
            {
                case JsonValueKind.Array:
                    foreach (var item in e.EnumerateArray())
                        Walk(item);
                    break;
                case JsonValueKind.Object when WindowsEventJsonFormat.Text(e, "@Name") is { } name:
                    data.TryAdd(name, WindowsEventJsonFormat.Text(e, "#text"));
                    break;
                case JsonValueKind.Object:
                    foreach (var p in e.EnumerateObject())
                        if (p.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
                            Walk(p.Value);
                        else if (!p.Name.StartsWith('@') && p.Name != "#text")
                            data.TryAdd(p.Name, WindowsEventJsonFormat.Scalar(p.Value));
                    break;
            }
        }
    }
}
