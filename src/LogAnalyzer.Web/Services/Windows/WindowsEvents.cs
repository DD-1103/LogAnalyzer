using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;

namespace LogAnalyzer.Web.Services.Windows;

/// <summary>One Windows event, independent of where it came from (.evtx, EvtxECmd, Chainsaw, Hayabusa).</summary>
public sealed record WindowsEvent
{
    public int EventId { get; init; }
    public string? Channel { get; init; }
    public string? Provider { get; init; }
    public string? Computer { get; init; }
    public DateTimeOffset Time { get; init; }
    public string? Level { get; init; }
    public string? Message { get; init; }
    /// <summary>Event data by the names used in the event XML (TargetUserName, CommandLine, ...).</summary>
    public Dictionary<string, string?> Data { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    // Only for detections reported by a tool
    public string? Tool { get; init; }
    public string? ToolRule { get; init; }

    private static readonly string[] SummaryFields =
        ["TargetUserName", "SubjectUserName", "IpAddress", "LogonType", "CommandLine", "NewProcessName", "Image", "ServiceName", "ImagePath",
         "TaskName", "ScriptBlockText", "MemberName", "Threat Name", "Details"];

    /// <summary>The event in the shape the import pipeline stores.</summary>
    public ParsedLine ToLine()
    {
        string? Field(params ReadOnlySpan<string> names)
        {
            foreach (var n in names)
                if (Data.TryGetValue(n, out var v) && !string.IsNullOrWhiteSpace(v) && v != "-")
                    return v.Trim();
            return null;
        }

        var remote = Field("IpAddress", "SourceAddress", "SourceIp", "ClientAddress", "Source Network Address", "SrcIP");
        if (remote is not null && remote.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase))
            remote = remote[7..];
        // The attacker's address when the event has one (a logon over the network), otherwise the computer itself.
        var source = remote is not null && ParsedLine.IsIpLiteral(remote) && remote is not ("127.0.0.1" or "::1" or "0.0.0.0")
            ? IpAddressPolicy.Canonical(remote)
            : string.IsNullOrWhiteSpace(Computer) ? "-" : Computer!.Length > 45 ? Computer[..45] : Computer;

        var text = Message;
        if (string.IsNullOrWhiteSpace(text))
        {
            var parts = SummaryFields.Select(n => (n, v: Field(n))).Where(x => x.v is not null).Take(4).Select(x => $"{x.n}: {Cut(x.v!, 300)}");
            text = string.Join(", ", parts);
        }
        if (ToolRule is not null && !text.StartsWith(ToolRule, StringComparison.Ordinal))
            text = text.Length == 0 ? ToolRule : ToolRule + " - " + text;
        if (text.Length == 0)
            text = $"Event {EventId}";
        text = Cut(new string(text.Select(c => char.IsControl(c) ? ' ' : c).ToArray()).Trim(), 2000);

        return new ParsedLine(source, Time, Cut((Level ?? "INFO").ToUpperInvariant(), 16), text, null, 0, null, null, null)
        {
            EventType = ToolRule is null ? "event" : "detection",
            ThreatName = ToolRule is null ? null : Cut(ToolRule, 300),
            RuleName = Tool,
            Device = Computer,
            EventId = EventId,
            Channel = Channel,
            Provider = Provider,
            UserName = Field("TargetUserName", "User", "SubjectUserName", "AccountName", "TgtUser"),
            FieldsJson = EventFields.ToJson(Data)
        };
    }

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];

    /// <summary>Reads the XML of one event. External entities and document types are not allowed. Null when it is not an event.</summary>
    public static WindowsEvent? FromXml(string xml)
    {
        XElement root;
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, CheckCharacters = false, MaxCharactersInDocument = 4_000_000
            });
            root = XElement.Load(reader);
        }
        catch (XmlException)
        {
            return null;
        }
        XElement? Child(XElement? e, string name) => e?.Elements().FirstOrDefault(x => x.Name.LocalName == name);
        var system = Child(root, "System");
        if (system is null || !int.TryParse(Child(system, "EventID")?.Value, out var id)
            || !DateTimeOffset.TryParse(Child(system, "TimeCreated")?.Attribute("SystemTime")?.Value, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time))
            return null;

        var data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var n = 0;
        foreach (var d in Child(root, "EventData")?.Elements() ?? [])
            data.TryAdd(d.Attribute("Name")?.Value ?? "Data" + ++n, d.Value);
        foreach (var d in (Child(root, "UserData")?.Descendants() ?? []).Where(d => !d.HasElements))
            data.TryAdd(d.Name.LocalName, d.Value);
        var keywords = Child(system, "Keywords")?.Value ?? "";
        return new WindowsEvent
        {
            EventId = id,
            Channel = Child(system, "Channel")?.Value,
            Provider = Child(system, "Provider")?.Attribute("Name")?.Value,
            Computer = Child(system, "Computer")?.Value,
            Time = time,
            Level = LevelName(Child(system, "Level")?.Value, keywords),
            Data = data
        };
    }

    /// <summary>Windows level number or audit keyword as a word.</summary>
    public static string LevelName(string? level, string keywords) =>
        keywords.Contains("8020000000000000", StringComparison.Ordinal) || keywords.Contains("Audit success", StringComparison.OrdinalIgnoreCase) ? "AUDIT SUCCESS"
        : keywords.Contains("8010000000000000", StringComparison.Ordinal) || keywords.Contains("Audit failure", StringComparison.OrdinalIgnoreCase) ? "AUDIT FAILURE"
        : level switch { "1" => "CRITICAL", "2" => "ERROR", "3" => "WARNING", "5" => "VERBOSE", "0" or "4" or null or "" => "INFO", _ => level };

    /// <summary>One line of JSON for the import pipeline (see <see cref="FromJson"/>).</summary>
    public string ToJson() => JsonSerializer.Serialize(new
    {
        LogAnalyzerEvent = 1, EventId, Channel, Provider, Computer, Time = Time.ToString("o"), Level, Message,
        Data = Data.ToDictionary(p => p.Key, p => p.Value is { Length: > 4000 } v ? v[..4000] : p.Value)
    });
}

/// <summary>Opens Windows event logs (.evtx) as text: one JSON line per event, read on demand.</summary>
public static class EvtxFile
{
    public static bool IsEvtx(string fileName) => fileName.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase);

    public static IEnumerable<string> ReadLines(string path)
    {
        if (!OperatingSystem.IsWindows())
            throw new LogLimitExceededException(".evtx files can only be read when the app runs on Windows. Convert the file with EvtxECmd (--csv or --json) and upload the result.");
        return ReadWindows(path);
    }

    [SupportedOSPlatform("windows")]
    private static IEnumerable<string> ReadWindows(string path)
    {
        EventLogReader reader;
        try
        {
            reader = new EventLogReader(new EventLogQuery(path, PathType.FilePath));
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
        {
            throw new LogLimitExceededException("This is not a readable .evtx file (it may be damaged). Try converting it with EvtxECmd first.");
        }
        using (reader)
        {
            while (true)
            {
                string? line = null;
                try
                {
                    using var record = reader.ReadEvent();
                    if (record is null)
                        yield break;
                    line = WindowsEvent.FromXml(record.ToXml())?.ToJson();
                }
                catch (EventLogException)
                {
                    line = "{\"damaged record\":1}"; // counted as a line that could not be read
                }
                if (line is not null)
                    yield return line;
            }
        }
    }
}

/// <summary>Reads lines produced on demand as a text stream (event logs and JSON arrays become "one JSON object per line").</summary>
public sealed class LinesReader(IEnumerable<string> lines) : TextReader
{
    private readonly IEnumerator<string> _lines = lines.GetEnumerator();
    private string _current = "";
    private int _pos;

    public override int Read(char[] buffer, int index, int count)
    {
        while (_pos >= _current.Length)
        {
            if (!_lines.MoveNext())
                return 0;
            _current = _lines.Current.ReplaceLineEndings(" ") + "\n";
            _pos = 0;
        }
        var n = Math.Min(count, _current.Length - _pos);
        _current.CopyTo(_pos, buffer, index, n);
        _pos += n;
        return n;
    }

    public override int Peek() => -1;

    public override ValueTask<int> ReadAsync(Memory<char> buffer, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var chars = new char[buffer.Length];
        var n = Read(chars, 0, chars.Length);
        chars.AsMemory(0, n).CopyTo(buffer);
        return ValueTask.FromResult(n);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            _lines.Dispose();
        base.Dispose(disposing);
    }

    /// <summary>True when the file starts with "[" (a JSON array such as "chainsaw hunt --json").</summary>
    public static bool IsJsonArray(Stream stream)
    {
        var buffer = new byte[64];
        var n = stream.Read(buffer);
        stream.Position = 0;
        foreach (var b in buffer.AsSpan(0, n))
            if (b is not ((byte)' ' or (byte)'\n' or (byte)'\r' or (byte)'\t' or 0xEF or 0xBB or 0xBF))
                return b == (byte)'[';
        return false;
    }

    public static IEnumerable<string> JsonArray(Stream stream)
    {
        using var items = JsonSerializer.DeserializeAsyncEnumerable<JsonElement>(stream, new JsonSerializerOptions { MaxDepth = 32 })
            .ToBlockingEnumerable().GetEnumerator();
        while (true)
        {
            string line;
            try
            {
                if (!items.MoveNext())
                    yield break;
                line = JsonSerializer.Serialize(items.Current);
            }
            catch (JsonException)
            {
                yield break; // damaged rest of the file
            }
            yield return line;
        }
    }
}
