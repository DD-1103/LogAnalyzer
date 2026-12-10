using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Services.WebDetection;

/// <summary>
/// Built-in web analysers (rule kind Analyzer; the rule's Pattern holds the analyser id). They look at the path, every
/// parameter, the user agent and the referrer separately, and say in the alert which part matched and why.
/// </summary>
public static class WebAnalyzers
{
    public const string SqlInjection = "sqli", Xss = "xss";

    /// <summary>Ids of the available analysers (shown in the rule form).</summary>
    public static IReadOnlyList<string> Ids { get; } = [SqlInjection, Xss];

    public static string Describe(string? id) => id switch
    {
        SqlInjection => "SQL injection (lexical analysis)",
        Xss => "Cross-site scripting (context analysis)",
        _ => id ?? ""
    };

    public static IEventMatcher? Create(DetectionRule rule, out string? error)
    {
        error = null;
        switch (rule.Pattern)
        {
            case SqlInjection: return new Matcher(SqlInjectionAnalyzer.Analyze);
            case Xss: return new Matcher(XssAnalyzer.Analyze);
            default:
                error = "Choose an analyser.";
                return null;
        }
    }

    private sealed class Matcher(Func<string, string?> analyze) : IEventMatcher
    {
        public MatchVerdict Match(EventContext context)
        {
            foreach (var part in context.Get(WebRequestView.Create).Parts)
                if (analyze(part.Text) is { } reason)
                    return new MatchVerdict(true, $"{reason} ({part.Where})");
            return MatchVerdict.No;
        }
    }
}
