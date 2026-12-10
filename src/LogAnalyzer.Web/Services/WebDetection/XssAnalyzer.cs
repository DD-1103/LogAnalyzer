using System.Text.RegularExpressions;

namespace LogAnalyzer.Web.Services.WebDetection;

/// <summary>
/// Finds cross-site scripting by context: markup that runs script (a tag with an event handler, a script element with
/// content, a script URL) or text that leaves a quoted string and calls script functions. Words alone ("javascript",
/// "alert", "&lt;3") are not enough. All patterns run on the linear NonBacktracking engine.
/// </summary>
public static class XssAnalyzer
{
    private const string Sinks = @"(alert|confirm|prompt|eval|fetch|atob|print|settimeout|setinterval|function|import|string\.fromcharcode)\s*[(`]"
                                 + @"|document\s*[.\[]|window\s*[.\[]|location\s*[.=\[]|localstorage";

    private static readonly (Regex Pattern, string Reason)[] Rules =
    [
        (R(@"<\s*script\b[^>]{0,300}\bsrc\s*="), "script element that loads a file"),
        (R(@"<\s*script\b[^>]{0,300}>[^<]{0,300}[(=`]"), "script element with code"),
        (R(@"<\s*/\s*script\s*>"), "closes or embeds a script element"),
        (R(@"<\s*script[^>]{0,100}>\s*$"), "script element"),
        (R(@"<\s*[a-z!/][^>]{0,500}[\s/""'`]on[a-z]{3,30}\s*="), "HTML tag with an event handler"),
        (R(@"<\s*(iframe|frame|object|embed|applet|base|link|meta|svg|math|form|isindex)\b[^>]{0,300}\b(src|srcdoc|data|href|action|code|content|xlink:href)\s*="), "active HTML element"),
        (R(@"<\s*img\b[^>]{0,200}\bsrc\s*=\s*[""']?\s*(x\b|javascript|data:|#|>)"), "image tag used to run script"),
        (R(@"\b(href|src|action|formaction|data|xlink:href|background)\s*=\s*[""']?\s*(javascript|vbscript|data:text/html)"), "script URL in an attribute"),
        (R(@"data:text/html\s*[;,]"), "data: URL with HTML"),
        (R(@"style\s*=[^>]{0,200}(expression\s*\(|url\s*\(\s*[""']?javascript)"), "script in a style attribute"),
        (R(@"[""'`]\s*on[a-z]{3,30}\s*=\s*[""'`\w]"), "attribute breakout with an event handler"),
        (R(@"\{\{[^}]{0,200}(constructor|\$on|\$eval|alert\s*\(|prototype)"), "template sandbox escape"),
        (R(@"[""'`][^\w\s]{0,3}\s*[;,+\-*/|&^>)}\]][^\w]{0,10}(" + Sinks + ")"), "leaves a quoted string and calls script"),
        (R(@"(location|src|fetch|open|href)[^\n]{0,100}document\.cookie|document\.cookie[^\n]{0,40}[+)]"), "reads or sends cookies")
    ];

    /// <summary>javascript: with the white space attackers put into it removed.</summary>
    private static readonly Regex ScriptUrl = R(@"(javascript|vbscript):[^\n]{0,60}(" + Sinks + @"|//)");

    private static Regex R(string pattern) =>
        new(pattern, RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, DetectionCore.RegexTimeout);

    /// <summary>The patterns (a unit test checks them).</summary>
    public static IEnumerable<Regex> Patterns => Rules.Select(r => r.Pattern).Append(ScriptUrl);

    /// <summary>Why the value is script injection, or null.</summary>
    public static string? Analyze(string value)
    {
        var hasMarkup = value.AsSpan().IndexOfAny("<\"'`{=") >= 0;
        var hasScheme = value.Contains(':');
        if (!hasMarkup && !hasScheme)
            return null;
        if (hasMarkup)
            foreach (var (pattern, reason) in Rules)
                if (pattern.IsMatch(value))
                    return reason;
        if (hasScheme)
        {
            var squeezed = Squeeze(value);
            if (squeezed.Contains("script:", StringComparison.OrdinalIgnoreCase) && ScriptUrl.IsMatch(squeezed))
                return "script URL";
            if (squeezed.StartsWith("data:text/html", StringComparison.OrdinalIgnoreCase))
                return "data: URL with HTML";
        }
        return null;
    }

    private static string Squeeze(string value)
    {
        var hasSpace = false;
        foreach (var c in value)
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                hasSpace = true;
                break;
            }
        return hasSpace ? new string(value.Where(c => !char.IsWhiteSpace(c) && !char.IsControl(c)).ToArray()) : value;
    }
}
