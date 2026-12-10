using System.Text.RegularExpressions;
using LogAnalyzer.Web.Models;
using LogAnalyzer.Web.Services.Windows;

namespace LogAnalyzer.Web.Services.Sigma;

/// <summary>Sigma rules as detection rules (rule kind Sigma; the rule's Definition holds the YAML).</summary>
public static partial class SigmaRules
{
    public static IEventMatcher? Create(DetectionRule rule, out string? error)
    {
        error = null;
        try
        {
            var sigma = SigmaRule.Parse(rule.Definition ?? "");
            if (sigma.Source == rule.AppliesTo)
                return new Matcher(sigma);
            error = "The rule's logsource does not fit the kind of log it is stored for.";
        }
        catch (SigmaException ex)
        {
            error = ex.Message;
        }
        return null;
    }

    private sealed class Matcher(SigmaRule rule) : IEventMatcher
    {
        public MatchVerdict Match(EventContext context)
        {
            // Chainsaw / Hayabusa detections were already judged by those tools.
            if (context.Event.EventType == "detection")
                return MatchVerdict.No;
            var e = context.Get(x => new SigmaEvent(x));
            return rule.Matches(e) ? new MatchVerdict(true, rule.Explain(e)) : MatchVerdict.No;
        }
    }

    /// <summary>What became of one document of an import.</summary>
    public sealed record ImportItem(string Title, string? Error, IReadOnlyList<string> Warnings, DetectionRule? Rule);

    /// <summary>Most rules in one import (the SigmaHQ web rules are about 50 files).</summary>
    public const int MaxRules = 500;

    /// <summary>Reads every rule of a text; rules that cannot be used have an error instead of a rule.</summary>
    public static List<ImportItem> Import(string text)
    {
        var result = new List<ImportItem>();
        foreach (var doc in SigmaYaml.Documents(text).Take(MaxRules))
        {
            try
            {
                var rule = SigmaRule.Parse(doc);
                result.Add(new ImportItem(rule.Title, null, rule.Warnings, ToRule(rule, doc)));
            }
            catch (SigmaException ex)
            {
                var title = doc.Split('\n').FirstOrDefault(l => l.StartsWith("title:", StringComparison.Ordinal))?[6..].Trim().Trim('\'', '"');
                result.Add(new ImportItem(string.IsNullOrEmpty(title) ? "(no title)" : Cut(title, 150)!, ex.Message, [], null));
            }
        }
        return result;
    }

    public static DetectionRule ToRule(SigmaRule sigma, string yaml)
    {
        var tags = string.Join(" ", sigma.Tags).ToLowerInvariant();
        var techniques = Technique().Matches(tags).Select(m => m.Value.ToUpperInvariant()).Distinct().Take(5).ToList();
        return new DetectionRule
        {
            Name = Cut(sigma.Title, 150)!, Description = Cut(sigma.Description, 1000), Kind = RuleKind.Sigma, AppliesTo = sigma.Source,
            Field = sigma.Source switch { LogSource.WindowsEvent => RuleField.EventData, LogSource.Firewall => RuleField.Message, _ => RuleField.Url },
            Definition = yaml, Author = Cut(sigma.Author, 300), ReferenceUrl = sigma.Reference is { Length: <= 500 } r ? r : null,
            Technique = techniques.Count == 0 ? null : string.Join(", ", techniques), ExternalId = Cut(sigma.Id, 200), Origin = RuleOrigins.Sigma,
            Severity = sigma.Level?.ToLowerInvariant() switch
            {
                "critical" => Severity.Critical, "high" => Severity.High, "low" or "informational" => Severity.Low, _ => Severity.Medium
            },
            AttackType = Type(sigma.Source, tags, sigma.Title.ToLowerInvariant()),
            IsEnabled = sigma.Status is not ("deprecated" or "unsupported")
        };
    }

    private static AttackType Type(LogSource source, string tags, string title)
    {
        bool Any(params ReadOnlySpan<string> words)
        {
            foreach (var w in words)
                if (title.Contains(w, StringComparison.Ordinal))
                    return true;
            return false;
        }
        return source switch
        {
            LogSource.WindowsEvent => ExternalRules.AttackTypeOf(tags, title),
            LogSource.Firewall => AttackType.Intrusion,
            _ => Any("sql") ? AttackType.SqlInjection
                : Any("cross site", "cross-site", "xss") ? AttackType.Xss
                : Any("traversal", "file inclusion") ? AttackType.PathTraversal
                : Any("jndi", "log4j", "log4shell") ? AttackType.JndiInjection
                : Any("template injection", "ssti") ? AttackType.TemplateInjection
                : Any("webshell", "web shell") ? AttackType.WebShell
                : Any("user agent", "user-agent", "useragent", "scanner", "recon") ? AttackType.Scanner
                : Any("command", "shellshock", "rce") ? AttackType.CommandInjection
                : Any("method") ? AttackType.ProtocolAbuse
                : Any("source code", "enumeration", "sensitive") ? AttackType.SensitiveFileAccess
                : AttackType.ExploitAttempt
        };
    }

    private static string? Cut(string? s, int max) => string.IsNullOrWhiteSpace(s) ? null : s.Length <= max ? s : s[..max];

    [GeneratedRegex(@"\bt\d{4}(\.\d{3})?\b")]
    private static partial Regex Technique();
}
