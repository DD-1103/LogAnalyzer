using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace LogAnalyzer.Web.Services;

/// <summary>Undoes the encodings attackers use to hide a payload, so one rule matches every spelling of it.</summary>
public static partial class UrlDecoder
{
    /// <summary>Encodings are peeled off until nothing changes, at most this often (double / triple encoding).</summary>
    private const int MaxRounds = 4;

    [GeneratedRegex("%u([0-9a-fA-F]{4})", RegexOptions.CultureInvariant)]
    private static partial Regex IisUnicode();

    // Overlong UTF-8: %c0%af and %e0%80%af are illegal spellings of "/" that some servers accept.
    [GeneratedRegex("%[cC]([01])%([0-9a-fA-F]{2})|%[eE]0%([89][0-9a-fA-F])%([89abAB][0-9a-fA-F])", RegexOptions.CultureInvariant)]
    private static partial Regex Overlong();

    [GeneratedRegex(@"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})", RegexOptions.CultureInvariant)]
    private static partial Regex ScriptEscape();

    /// <summary>
    /// URL decoding (repeated), IIS %uXXXX, overlong UTF-8, HTML entities, \xNN / \uNNNN escapes, full-width letters;
    /// "+" becomes a space and NUL bytes are removed. Plain text is returned unchanged without allocating.
    /// </summary>
    public static string Decode(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;
        if (!NeedsWork(value))
            return value;

        var s = value.Replace('+', ' ');
        for (var i = 0; i < MaxRounds && s.Contains('%'); i++)
        {
            var next = s;
            if (next.Contains("%u", StringComparison.OrdinalIgnoreCase))
                next = IisUnicode().Replace(next, m => ((char)Hex(m.Groups[1])).ToString());
            next = Overlong().Replace(next, m => m.Groups[1].Success
                ? ((char)((Hex(m.Groups[1]) << 6) | (Hex(m.Groups[2]) & 0x3f))).ToString()
                : ((char)(((Hex(m.Groups[3]) & 0x3f) << 6) | (Hex(m.Groups[4]) & 0x3f))).ToString());
            next = Uri.UnescapeDataString(next);
            if (next == s)
                break;
            s = next;
        }
        if (s.Contains('&') && s.Contains(';'))
            s = WebUtility.HtmlDecode(s);
        if (s.Contains('\\'))
            s = ScriptEscape().Replace(s, m => ((char)Hex(m.Groups[1].Success ? m.Groups[1] : m.Groups[2])).ToString());
        return Fold(s);
    }

    private static bool NeedsWork(string value)
    {
        foreach (var c in value)
            if (c is '%' or '+' or '&' or '\\' or '\0' or (>= '\uFF01' and <= '\uFF5E') or '\u2215' or '\u2044')
                return true;
        return false;
    }

    private static int Hex(Group g) => int.Parse(g.ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    /// <summary>Full-width letters (U+FF01-FF5E) to ASCII, NUL bytes removed.</summary>
    private static string Fold(string s)
    {
        var dirty = false;
        foreach (var c in s)
            if (c is '\0' or (>= '\uFF01' and <= '\uFF5E') or '\u2215' or '\u2044')
            {
                dirty = true;
                break;
            }
        if (!dirty)
            return s;
        var sb = new System.Text.StringBuilder(s.Length);
        foreach (var c in s)
            if (c != '\0')
                sb.Append(c is >= '\uFF01' and <= '\uFF5E' ? (char)(c - 0xFEE0) : c is '\u2215' or '\u2044' ? '/' : c);
        return sb.ToString();
    }
}
