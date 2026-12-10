using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Services.LogFormats;

/// <summary>Small helpers shared by the web log formats.</summary>
public static class WebLog
{
    /// <summary>
    /// The real client behind a load balancer: when the logged address is internal, the RIGHT-most outside address of
    /// X-Forwarded-For. The left part of that header is sent by the client itself and can be forged.
    /// </summary>
    public static string Client(string logged, string? forwardedFor)
    {
        if (string.IsNullOrWhiteSpace(forwardedFor) || ParsedLine.IsIpLiteral(logged) && !InternalAddress.IsInternal(logged))
            return IpAddressPolicy.Canonical(logged);
        foreach (var part in forwardedFor.Split(',').Reverse())
        {
            var ip = part.Trim().Trim('"');
            if (ParsedLine.IsIpLiteral(ip) && !InternalAddress.IsInternal(ip))
                return IpAddressPolicy.Canonical(ip);
        }
        return IpAddressPolicy.Canonical(ParsedLine.IsIpLiteral(logged) ? logged : forwardedFor.Split(',')[^1].Trim());
    }

    /// <summary>"203.0.113.5:443" / "[2001:db8::1]:443" without the port.</summary>
    public static string WithoutPort(string address)
    {
        if (address.StartsWith('['))
            return address.IndexOf(']') is var close and > 0 ? address[1..close] : address;
        return address.Count(c => c == ':') == 1 ? address[..address.IndexOf(':')] : address;
    }

    /// <summary>Path and query of an absolute URL; anything else unchanged.</summary>
    public static string PathAndQuery(string url)
    {
        var scheme = url.IndexOf("://", StringComparison.Ordinal);
        if (scheme is < 3 or > 6)
            return url;
        var slash = url.AsSpan(scheme + 3).IndexOfAny('/', '?');
        return slash < 0 ? "/" : url[(scheme + 3 + slash)..];
    }

    /// <summary>"GET /a b HTTP/1.1": method, URL (raw spaces kept: broken requests are often attacks) and protocol.</summary>
    public static (string Method, string Url, string? Protocol) SplitRequest(string request)
    {
        var first = request.IndexOf(' ');
        if (first <= 0)
            return ("-", request, null);
        var last = request.LastIndexOf(' ');
        var protocol = last > first && request.AsSpan(last + 1).StartsWith("HTTP/") ? request[(last + 1)..] : null;
        var url = (protocol is null ? request[(first + 1)..] : request[(first + 1)..last]).Trim();
        return (request[..first], url, protocol);
    }

    public static bool Time(string? value, LogParseContext context, out DateTimeOffset time) =>
        LogTime.TryParse(value, context, out time)
        || DateTimeOffset.TryParseExact(value, ["dd/MMM/yyyy:HH:mm:ss zzz", "dd/MMM/yyyy:HH:mm:ss zz00"], CultureInfo.InvariantCulture, DateTimeStyles.None, out time)
        || value is { Length: > 5 } v && v[^5] is '+' or '-'
            && DateTimeOffset.TryParseExact(v[..^2] + ":" + v[^2..], "dd/MMM/yyyy:HH:mm:ss zzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out time);

    public static string? Text(string? value) => string.IsNullOrWhiteSpace(value) || value == "-" ? null : value;
}

/// <summary>
/// Microsoft IIS (W3C extended) and Amazon CloudFront: "#Fields" names the columns (it can come again after a restart).
/// The query string is its own column (cs-uri-query) and is joined to the path. Times are UTC; IIS writes "+" for spaces.
/// </summary>
public sealed class W3cWebFormat : ILogFormat
{
    public string Id => "iis";
    public string DisplayName => "Microsoft IIS / W3C access log";
    public LogSource Source => LogSource.WebAccess;
    public int Specificity => 100;
    public ILineParser CreateParser(LogParseContext context) => new Parser();

    private sealed class Parser : ILineParser
    {
        private Dictionary<string, int>? _columns;
        private int _count;

        public ParseOutcome Parse(string line, out ParsedLine? result)
        {
            result = null;
            var l = line.TrimStart('﻿').Trim();
            if (l.Length == 0)
                return ParseOutcome.Failed;
            if (l[0] == '#')
                return Header(l);
            if (_columns is null || !char.IsAsciiDigit(l[0]))
                return ParseOutcome.Failed;

            var tabs = l.Contains('\t');
            var t = l.Split(tabs ? '\t' : ' ');
            if (t.Length < _count - 2 || t.Length > _count + 2)
                return ParseOutcome.Failed;
            string? Get(params ReadOnlySpan<string> names)
            {
                foreach (var n in names)
                    if (_columns.TryGetValue(n, out var i) && i < t.Length && t[i] is not ("-" or ""))
                        return t[i];
                return null;
            }

            var stem = Get("cs-uri-stem");
            if (stem is null || Get("cs-method") is not { } method
                || !DateTime.TryParse(Get("date") + " " + Get("time"), CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time))
                return ParseOutcome.Failed;
            var client = Get("c-ip") ?? "-";
            var forwarded = Get("x-forwarded-for", "cs(x-forwarded-for)", "x_forwarded_for")?.Replace('+', ' ');
            string? Spaces(string? v) => v is null ? null : tabs ? Uri.UnescapeDataString(v) : v.Replace('+', ' ');
            var query = Get("cs-uri-query");
            // CloudFront encodes the query once more ("%27" is logged as "%2527").
            if (tabs && query is not null)
                query = query.Replace("%25", "%");
            result = new ParsedLine(
                ClientIp: WebLog.Client(client, forwarded),
                Timestamp: new DateTimeOffset(time, TimeSpan.Zero),
                Method: method,
                Url: query is null ? stem : stem + "?" + query,
                Protocol: Get("cs-version", "cs-protocol-version"),
                StatusCode: int.TryParse(Get("sc-status"), out var status) ? status : 0,
                ResponseSize: long.TryParse(Get("sc-bytes"), out var bytes) ? bytes : null,
                Referrer: Spaces(Get("cs(referer)")),
                UserAgent: Spaces(Get("cs(user-agent)")));
            return ParseOutcome.Parsed;
        }

        private ParseOutcome Header(string l)
        {
            if (l.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase))
            {
                var names = l[8..].Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                var columns = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                for (var i = 0; i < names.Length; i++)
                    columns.TryAdd(names[i], i);
                if (!columns.ContainsKey("cs-uri-stem") || !columns.ContainsKey("cs-method"))
                    return ParseOutcome.Failed; // another W3C log, e.g. Windows Firewall
                _columns = columns;
                _count = names.Length;
                return ParseOutcome.Skipped;
            }
            return l.StartsWith("#Software:", StringComparison.OrdinalIgnoreCase) || l.StartsWith("#Version:", StringComparison.OrdinalIgnoreCase)
                   || l.StartsWith("#Date:", StringComparison.OrdinalIgnoreCase) || l.StartsWith("#Remark:", StringComparison.OrdinalIgnoreCase)
                ? ParseOutcome.Skipped
                : ParseOutcome.Failed;
        }
    }
}

/// <summary>AWS Application Load Balancer access log.</summary>
public sealed partial class AwsAlbFormat : ILogFormat
{
    public string Id => "aws-alb";
    public string DisplayName => "AWS Application Load Balancer";
    public LogSource Source => LogSource.WebAccess;
    public int Specificity => 100;
    public ILineParser CreateParser(LogParseContext context) => new Parser(context);

    [GeneratedRegex(@"^(?:https?|h2|grpcs|wss?) (?<time>\S+Z) \S+ (?<client>\S+) \S+ \S+ \S+ \S+ (?<status>\d{3}|-) \S+ \d+ (?<sent>\d+) ""(?<req>(?:[^""\\]|\\.)*)"" ""(?<ua>(?:[^""\\]|\\.)*)""",
        RegexOptions.CultureInvariant)]
    private static partial Regex Line();

    private sealed class Parser(LogParseContext context) : ILineParser
    {
        public ParseOutcome Parse(string line, out ParsedLine? result)
        {
            result = null;
            var m = Line().Match(line);
            if (!m.Success || !LogTime.TryParse(m.Groups["time"].Value, context, out var time))
                return ParseOutcome.Failed;
            var (method, url, protocol) = WebLog.SplitRequest(m.Groups["req"].Value);
            url = WebLog.PathAndQuery(url);
            result = new ParsedLine(IpAddressPolicy.Canonical(WebLog.WithoutPort(m.Groups["client"].Value)), time, method, url, protocol,
                int.TryParse(m.Groups["status"].Value, out var s) ? s : 0, long.Parse(m.Groups["sent"].Value, CultureInfo.InvariantCulture),
                null, WebLog.Text(m.Groups["ua"].Value));
            return ParseOutcome.Parsed;
        }
    }
}

/// <summary>
/// Web access logs with one JSON object per line: nginx (escape=json), Traefik, Caddy, Elastic Common Schema, Azure
/// Application Gateway / Front Door and Google Cloud load balancers. A line needs a method, a URL, a status and a time.
/// </summary>
public sealed class JsonWebFormat : ILogFormat
{
    public string Id => "web-json";
    public string DisplayName => "JSON web access log (nginx, Traefik, Caddy, Azure, Google Cloud)";
    public LogSource Source => LogSource.WebAccess;
    public int Specificity => 60; // above the firewall JSON reader
    public ILineParser CreateParser(LogParseContext context) => new Parser(context);

    private static readonly string[]
        Methods = ["http.request.method", "httprequest.requestmethod", "request_method", "requestmethod", "httpmethod", "request.method", "method", "verb"],
        Urls = ["originalrequesturiwithargs", "httprequest.requesturl", "request_uri", "url.original", "requesturi", "requesturl", "requestpath", "request.uri", "uri", "url.full", "url.path", "url", "path"],
        Queries = ["url.query", "requestquery", "query_string", "args", "querystring"],
        Statuses = ["http.response.status_code", "httprequest.status", "downstreamstatus", "httpstatuscode", "httpstatus", "status_code", "response.status", "status"],
        Clients = ["httprequest.remoteip", "source.ip", "client.ip", "clientip", "client_ip", "remote_addr", "remote_ip", "remoteip", "clienthost", "clientaddr", "source.address", "ip"],
        Forwarded = ["http_x_forwarded_for", "x_forwarded_for", "x-forwarded-for", "xff"],
        Agents = ["user_agent.original", "http_user_agent", "request_user-agent", "user_agent", "useragent", "headers.user-agent", "user-agent"],
        Referrers = ["http.request.referrer", "http_referer", "http_referrer", "request_referer", "headers.referer", "referer", "referrer"],
        Times = ["@timestamp", "time_iso8601", "timestamp", "startutc", "startlocal", "time", "time_local", "datetime", "ts", "msec", "date"],
        Sizes = ["http.response.body.bytes", "body_bytes_sent", "bytes_sent", "sentbytes", "downstreamcontentsize", "responsesize", "responsebytes", "size", "bytes"];

    private sealed class Parser(LogParseContext context) : ILineParser
    {
        private readonly Dictionary<string, string> _fields = new(StringComparer.OrdinalIgnoreCase);

        public ParseOutcome Parse(string line, out ParsedLine? result)
        {
            result = null;
            var json = line.AsSpan().Trim().TrimEnd(',');
            if (json.Length < 20 || json[0] != '{' || json[^1] != '}')
                return ParseOutcome.Failed;
            _fields.Clear();
            try
            {
                using var doc = JsonDocument.Parse(System.Text.Encoding.UTF8.GetBytes(json.ToString()), new JsonDocumentOptions { MaxDepth = 16 });
                Flatten(doc.RootElement, "");
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException) // not JSON, or unpaired surrogates
            {
                return ParseOutcome.Failed;
            }

            var method = Get(Methods);
            var url = Get(Urls);
            string? protocol = null;
            if (Get(["request"]) is { } request && request.Contains(' ') && (method is null || url is null))
                (method, url, protocol) = WebLog.SplitRequest(request);
            // A firewall / IDS that logs HTTP has a verdict as well: leave it to the firewall formats.
            if (method is null || url is null || method.Length > 16 || !method.All(char.IsAsciiLetter)
                || Get(["alert.signature", "firewall_name", "disposition", "rule_group"]) is not null
                || !int.TryParse(Get(Statuses), out var status) || !WebLog.Time(Get(Times), context, out var time))
                return ParseOutcome.Failed;
            url = WebLog.PathAndQuery(url);
            if (!url.Contains('?') && Get(Queries) is { } query)
                url += "?" + query.TrimStart('?');
            var client = WebLog.WithoutPort(Get(Clients) ?? "-");
            result = new ParsedLine(WebLog.Client(client, Get(Forwarded)), time, method, url, protocol, status,
                long.TryParse(Get(Sizes), out var size) ? size : null, Get(Referrers), Get(Agents));
            return ParseOutcome.Parsed;
        }

        private string? Get(string[] names)
        {
            foreach (var n in names)
                if (_fields.TryGetValue(n, out var v) && v is not ("" or "-"))
                    return v;
            return null;
        }

        /// <summary>Every value under its full path, its last two and its last path segment (the first one wins).</summary>
        private void Flatten(JsonElement e, string path)
        {
            switch (e.ValueKind)
            {
                case JsonValueKind.Object:
                    foreach (var p in e.EnumerateObject())
                        Flatten(p.Value, path.Length == 0 ? p.Name : path + "\u0001" + p.Name);
                    break;
                case JsonValueKind.Array:
                    if (e.GetArrayLength() > 0)
                        Flatten(e[0], path);
                    break;
                case JsonValueKind.String or JsonValueKind.Number:
                    var value = e.ValueKind == JsonValueKind.String ? e.GetString()! : e.GetRawText();
                    var parts = path.Split('\u0001');
                    _fields.TryAdd(string.Join('.', parts), value);
                    if (parts.Length > 2)
                        _fields.TryAdd(parts[^2] + "." + parts[^1], value);
                    _fields.TryAdd(parts[^1], value);
                    break;
            }
        }
    }
}
