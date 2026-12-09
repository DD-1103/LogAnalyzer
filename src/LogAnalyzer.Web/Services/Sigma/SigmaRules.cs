using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Services.Sigma;

/// <summary>
/// Sigma rules (rule kind Sigma; the rule's Definition holds the YAML).
/// PLACEHOLDER: replaced by the Sigma-engine work package.
/// </summary>
public static class SigmaRules
{
    public static IEventMatcher? Create(DetectionRule rule, out string? error)
    {
        error = "Sigma rules are not supported yet.";
        return null;
    }
}
