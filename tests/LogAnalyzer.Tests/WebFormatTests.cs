using LogAnalyzer.Web.Models;
using LogAnalyzer.Web.Services;
using LogAnalyzer.Web.Services.LogFormats;

namespace LogAnalyzer.Tests;

/// <summary>Web server formats besides Apache / Nginx combined: IIS, CloudFront, ALB, JSON, vhost, proxies.</summary>
public class WebFormatTests
{
    private static readonly LogParseContext Context = LogParseContext.Default;

    private static string SamplePath(string name)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "samples", "web")))
            dir = dir.Parent;
        return Path.Combine(dir!.FullName, "samples", "web", name);
    }

    [Theory]
    [InlineData("iis.log", "iis")]
    [InlineData("iis-forwarded-for.log", "iis")]
    [InlineData("cloudfront.log", "iis")]
    [InlineData("aws-alb.log", "aws-alb")]
    [InlineData("nginx-json.log", "web-json")]
    [InlineData("traefik-json.log", "web-json")]
    [InlineData("caddy-json.log", "web-json")]
    [InlineData("azure-appgw.log", "web-json")]
    [InlineData("azure-frontdoor.log", "web-json")]
    [InlineData("google-cloud-lb.log", "web-json")]
    [InlineData("apache-vhost.log", "combined")]
    [InlineData("apache-forwarded-first.log", "combined")]
    public async Task Sample_is_recognised_read_completely_and_its_attacks_are_found(string file, string format)
    {
        using var reader = new BoundedLineReader(new StreamReader(SamplePath(file)), 16384);
        var detected = (await LogImport.DetectAsync(reader, Context, default)).Format;
        Assert.Equal(format, detected?.Id);
        Assert.Equal(LogSource.WebAccess, detected!.Source);

        var id = 0;
        var core = new DetectionCore(LogAnalyzer.Web.Data.DbSeeder.DefaultRules().Select(r => { r.Id = ++id; return DetectionCore.TryCompile(r, out _)!; }).ToList());
        var types = LogAnalyzer.Web.Data.DbSeeder.DefaultRules().Select(r => r.AttackType).ToList();
        var parser = new MultiFormatParser(detected, Context);
        int parsed = 0, failed = 0;
        long line = 0;
        foreach (var l in File.ReadLines(SamplePath(file)).Where(l => l.Length > 0))
        {
            line++;
            var outcome = parser.Parse(l, out var p);
            if (outcome == ParseOutcome.Failed) failed++;
            if (outcome != ParseOutcome.Parsed) continue;
            parsed++;
            Assert.StartsWith("/", p!.Url);
            Assert.True(p.ClientIp == "-" || ParsedLine.IsIpLiteral(p.ClientIp), p.ClientIp);
            Assert.InRange(p.StatusCode, 100, 599);
            core.Process(new DetectionEvent(line, p.ClientIp, p.Timestamp, p.Method, p.Url, p.StatusCode, p.UserAgent, p.Referrer, p.ResponseSize));
        }
        Assert.Equal(0, failed);
        Assert.Equal(45, parsed);
        var found = core.Hits.Select(h => types[h.RuleId - 1]).ToHashSet();
        Assert.Contains(AttackType.SqlInjection, found);
        Assert.Contains(AttackType.PathTraversal, found);
        Assert.Contains(AttackType.Xss, found);
    }

    private static ParsedLine? Read(ILogFormat format, params string[] lines)
    {
        var parser = format.CreateParser(Context);
        ParsedLine? last = null;
        foreach (var l in lines)
            parser.Parse(l, out last);
        return last;
    }

    [Fact]
    public void Iis_joins_path_and_query_and_undoes_the_plus_signs()
    {
        var p = Read(new W3cWebFormat(),
            "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken",
            "2026-12-10 08:00:01 10.0.0.5 GET /p.aspx id=1%27+or+1=1-- 443 - 203.0.113.9 Mozilla/5.0+(X11) - 500 0 0 12")!;
        Assert.Equal("/p.aspx?id=1%27+or+1=1--", p.Url);
        Assert.Equal("203.0.113.9", p.ClientIp);
        Assert.Equal("Mozilla/5.0 (X11)", p.UserAgent);
        Assert.Equal(500, p.StatusCode);
        Assert.Equal(new DateTimeOffset(2026, 12, 10, 8, 0, 1, TimeSpan.Zero), p.Timestamp);
    }

    [Theory]
    [InlineData("10.0.0.2", "198.51.100.7, 10.0.0.9", "198.51.100.7")]
    [InlineData("10.0.0.2", "1.2.3.4, 198.51.100.7", "198.51.100.7")]   // the left part can be forged
    [InlineData("203.0.113.5", "198.51.100.7", "203.0.113.5")]           // logged address is already an outside one
    [InlineData("10.0.0.2", "garbage", "10.0.0.2")]
    [InlineData("10.0.0.2", null, "10.0.0.2")]
    public void Client_behind_a_proxy(string logged, string? forwarded, string expected) => Assert.Equal(expected, WebLog.Client(logged, forwarded));

    [Fact]
    public void Broken_request_lines_keep_the_whole_payload()
    {
        new CombinedLogParser().TryParse("203.0.113.9 - - [10/Dec/2026:10:00:00 +0000] \"GET /p?id=1' or 1=1 -- HTTP/1.1\" 400 1 \"-\" \"x\"", out var p);
        Assert.Equal("/p?id=1' or 1=1 --", p!.Url);
        Assert.Equal("HTTP/1.1", p.Protocol);
    }

    [Theory]
    [InlineData("www.example.com:443 203.0.113.9 - - [10/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"x\"", "203.0.113.9")]
    [InlineData("203.0.113.9 - - [10/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"x\"", "203.0.113.9")]
    [InlineData("203.0.113.9 - frank [10/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1", "203.0.113.9")]
    [InlineData("10.0.0.2 - - [10/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"x\" \"203.0.113.9\"", "203.0.113.9")]
    [InlineData("203.0.113.9, 10.0.0.3 - - [10/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"x\"", "203.0.113.9")]
    public void Combined_variants_find_the_client(string line, string expected)
    {
        Assert.True(new CombinedLogParser().TryParse(line, out var p));
        Assert.Equal(expected, p!.ClientIp);
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("{\"a\":1}")]
    [InlineData("{\"method\":\"GET\",\"uri\":\"/\",\"status\":200}")] // no time
    [InlineData("#Fields: date time action protocol src-ip dst-ip")]
    [InlineData("2026-12-10 08:00:01 x")]
    public void Other_lines_are_rejected_without_an_exception(string line)
    {
        foreach (ILogFormat f in new ILogFormat[] { new W3cWebFormat(), new AwsAlbFormat(), new JsonWebFormat() })
            Assert.Equal(ParseOutcome.Failed, f.CreateParser(Context).Parse(line, out _));
    }
}
