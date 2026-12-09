using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Services.WebDetection;

/// <summary>
/// Built-in web analysers (rule kind Analyzer; the rule's Pattern holds the analyser id).
/// PLACEHOLDER: replaced by the web-detection work package (lexical SQL injection / XSS analysers).
/// </summary>
public static class WebAnalyzers
{
    /// <summary>Ids of the available analysers (shown in the rule form).</summary>
    public static IReadOnlyList<string> Ids { get; } = [];

    public static IEventMatcher? Create(DetectionRule rule, out string? error)
    {
        error = $"Unknown analyser \"{rule.Pattern}\".";
        return null;
    }
}
