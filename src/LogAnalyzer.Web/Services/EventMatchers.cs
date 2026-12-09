using LogAnalyzer.Web.Models;
using LogAnalyzer.Web.Services.Sigma;
using LogAnalyzer.Web.Services.WebDetection;
using LogAnalyzer.Web.Services.Windows;

namespace LogAnalyzer.Web.Services;

/// <summary>
/// Creates the logic of rules that are not a single regex: built-in analysers (web), Sigma rules (any log kind) and
/// detections imported from external tools (Chainsaw, Hayabusa). Each module owns its factory.
/// </summary>
public static class EventMatchers
{
    public static bool UsesMatcher(RuleKind kind) => kind is RuleKind.Analyzer or RuleKind.Sigma or RuleKind.External;

    /// <summary>The matcher for the rule, or null with the reason when the rule cannot be used.</summary>
    public static IEventMatcher? Create(DetectionRule rule, out string? error)
    {
        error = null;
        return rule.Kind switch
        {
            RuleKind.Analyzer => WebAnalyzers.Create(rule, out error),
            RuleKind.Sigma => SigmaRules.Create(rule, out error),
            RuleKind.External => ExternalDetections.Create(rule, out error),
            _ => null
        };
    }
}
