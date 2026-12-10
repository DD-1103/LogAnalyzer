using System.Globalization;
using System.Text;

namespace LogAnalyzer.Web.Services.Sigma;

/// <summary>A Sigma rule that cannot be used; the message is shown to the user.</summary>
public sealed class SigmaException(string message) : Exception(message);

/// <summary>
/// Reads the part of YAML that Sigma rules use: nested mappings and lists, quoted, plain and block (| >) text, [a, b]
/// and {a: b}, comments. Everything else is refused on purpose: anchors and aliases (the "billion laughs" memory bomb),
/// tags (object injection) and merge keys do not exist here, so a rule file from the internet cannot use them.
/// Values are Dictionary&lt;string, object?&gt;, List&lt;object?&gt;, string or null; numbers stay text.
/// </summary>
public sealed class SigmaYaml
{
    public const int MaxLength = 64 * 1024, MaxDepth = 20, MaxNodes = 5000;

    private readonly string[] _lines;
    private int _i;
    private int _nodes;

    private SigmaYaml(string text) => _lines = text.Replace("\r\n", "\n").Replace('\r', '\n').TrimStart('﻿').Split('\n');

    /// <summary>Splits a file into its documents ("---" lines), without the empty ones.</summary>
    public static List<string> Documents(string text)
    {
        var documents = new List<string>();
        var current = new StringBuilder();
        foreach (var line in text.Replace("\r\n", "\n").TrimStart('﻿').Split('\n').Append("---"))
        {
            if (line.TrimEnd() is "---" or "...")
            {
                var doc = current.ToString().Trim('\n');
                if (doc.Split('\n').Any(l => l.Trim().Length > 0 && !l.TrimStart().StartsWith('#')))
                    documents.Add(doc);
                current.Clear();
            }
            else
                current.Append(line).Append('\n');
        }
        return documents;
    }

    /// <summary>The mapping at the top of one document.</summary>
    public static Dictionary<string, object?> Parse(string text)
    {
        if (text.Length > MaxLength)
            throw new SigmaException($"The rule is longer than {MaxLength / 1024} KB.");
        var y = new SigmaYaml(text);
        if (!y.Next())
            throw new SigmaException("The rule is empty.");
        var root = y.Node(0);
        if (y.Next())
            throw y.Error("this line does not fit: check the indentation");
        return root as Dictionary<string, object?> ?? throw new SigmaException("This is not a Sigma rule (expected \"title: ...\").");
    }

    private SigmaException Error(string message) => new($"Line {Math.Min(_i + 1, _lines.Length)}: {message}.");

    /// <summary>Moves to the next line with content; false at the end.</summary>
    private bool Next()
    {
        while (_i < _lines.Length && (_lines[_i].AsSpan().Trim().Length == 0 || _lines[_i].AsSpan().TrimStart()[0] == '#'))
            _i++;
        return _i < _lines.Length;
    }

    private int Indent()
    {
        var line = _lines[_i];
        var n = 0;
        while (n < line.Length && line[n] == ' ')
            n++;
        if (n < line.Length && line[n] == '\t')
            throw Error("tabs are not allowed for indentation");
        return n;
    }

    private static bool IsItem(string t) => t == "-" || t.StartsWith("- ", StringComparison.Ordinal);

    private void Count()
    {
        if (++_nodes > MaxNodes)
            throw Error("the rule has too many values");
    }

    private object? Node(int depth)
    {
        if (depth > MaxDepth)
            throw Error("the rule is nested too deeply");
        Count();
        var indent = Indent();
        var t = _lines[_i][indent..].TrimEnd();
        if (IsItem(t))
            return Sequence(indent, depth);
        return FindKey(t) >= 0 ? Mapping(indent, depth) : Value(t, indent - 1, depth);
    }

    private Dictionary<string, object?> Mapping(int indent, int depth)
    {
        var map = new Dictionary<string, object?>(StringComparer.Ordinal);
        while (Next())
        {
            var at = Indent();
            if (at < indent)
                break;
            var t = _lines[_i][at..].TrimEnd();
            if (at > indent)
                throw Error("unexpected indentation");
            if (IsItem(t))
                break;
            var colon = FindKey(t);
            if (colon < 0)
                throw Error("expected \"name: value\"");
            var key = Scalar(t[..colon].Trim()) ?? "";
            if (key == "<<")
                throw Error("merge keys (<<) are not allowed");
            var rest = t[(colon + 1)..].TrimStart();
            object? value;
            if (rest.Length == 0 || rest[0] == '#')
            {
                _i++;
                value = Next() && (Indent() > indent || Indent() == indent && IsItem(_lines[_i][indent..].TrimEnd())) ? Node(depth + 1) : null;
            }
            else
                value = Value(rest, indent, depth);
            if (!map.TryAdd(key, value))
                throw Error($"\"{key}\" is given twice");
            Count();
        }
        return map;
    }

    private List<object?> Sequence(int indent, int depth)
    {
        var list = new List<object?>();
        while (Next() && Indent() == indent && IsItem(_lines[_i][indent..].TrimEnd()))
        {
            var after = _lines[_i][(indent + 1)..];
            var rest = after.Trim();
            if (rest.Length == 0 || rest[0] == '#')
            {
                _i++;
                list.Add(Next() && Indent() > indent ? Node(depth + 1) : null);
            }
            else if (IsItem(rest) || FindKey(rest) >= 0)
            {
                // "- name: value": the rest of the line is the first line of a nested block
                _lines[_i] = new string(' ', indent + 1 + after.Length - after.TrimStart().Length) + rest;
                list.Add(Node(depth + 1));
            }
            else
                list.Add(Value(rest, indent, depth));
            Count();
        }
        return list;
    }

    /// <summary>Position of the colon that ends a key ("name:" or "'na:me': x"), -1 when the text is not a key.</summary>
    private static int FindKey(string t)
    {
        if (t.Length == 0 || t[0] is '[' or '{' or '#' or '|' or '>')
            return -1;
        var i = 0;
        if (t[0] is '\'' or '"')
        {
            i = CloseQuote(t, 0);
            return i > 0 && i + 1 < t.Length && t[i + 1] == ':' && (i + 2 == t.Length || t[i + 2] == ' ') ? i + 1 : -1;
        }
        for (; i < t.Length; i++)
        {
            if (t[i] == ':' && (i + 1 == t.Length || t[i + 1] == ' '))
                return i;
            if (t[i] == '#' && i > 0 && t[i - 1] == ' ')
                return -1;
        }
        return -1;
    }

    /// <summary>Index of the closing quote of the text quoted at <paramref name="start"/>, -1 when it is open.</summary>
    private static int CloseQuote(string t, int start)
    {
        var quote = t[start];
        for (var i = start + 1; i < t.Length; i++)
        {
            if (quote == '"' && t[i] == '\\')
                i++;
            else if (t[i] == quote)
            {
                if (quote == '\'' && i + 1 < t.Length && t[i + 1] == '\'')
                    i++;
                else
                    return i;
            }
        }
        return -1;
    }

    /// <summary>A value that starts on the current line; <paramref name="owner"/> = indentation it must be deeper than to go on.</summary>
    private object? Value(string text, int owner, int depth)
    {
        switch (text[0])
        {
            case '|' or '>':
                return Block(text[0] == '|', owner);
            case '\'' or '"':
            {
                var close = CloseQuote(text, 0);
                while (close < 0)
                {
                    if (++_i >= _lines.Length)
                        throw Error("a quotation mark is not closed");
                    text += " " + _lines[_i].Trim();
                    if (text.Length > MaxLength)
                        throw Error("a quotation mark is not closed");
                    close = CloseQuote(text, 0);
                }
                var after = text[(close + 1)..].Trim();
                if (after.Length > 0 && after[0] != '#')
                    throw Error("unexpected text after a quoted value");
                _i++;
                return Unquote(text[..(close + 1)]);
            }
            case '[' or '{':
            {
                while (true)
                {
                    var flow = new Flow(text, this, depth);
                    if (flow.TryRead(out var value))
                    {
                        _i++;
                        return value;
                    }
                    if (++_i >= _lines.Length)
                        throw Error("a bracket is not closed");
                    var line = _lines[_i].Trim();
                    text += " " + (line.StartsWith('#') ? "" : line);
                }
            }
            case '&' or '*':
                throw Error("anchors and aliases (& *) are not allowed; put a value that starts with * or & in quotes");
            case '!':
                throw Error("tags (!) are not allowed; put the value in quotes");
            case '%' or '@' or '`':
                throw Error($"a value that starts with {text[0]} must be in quotes");
        }

        var plain = new StringBuilder(WithoutComment(text));
        _i++;
        while (Next() && Indent() > owner)
        {
            var t = _lines[_i].Trim();
            if (FindKey(t) >= 0 || IsItem(t))
                throw Error("unexpected indentation (put text with a colon in quotes)");
            plain.Append(' ').Append(WithoutComment(t));
            _i++;
        }
        return Scalar(plain.ToString());
    }

    private string Block(bool keepLines, int owner)
    {
        _i++;
        var lines = new List<string>();
        var indent = -1;
        while (_i < _lines.Length)
        {
            var line = _lines[_i];
            if (line.Trim().Length == 0)
                lines.Add("");
            else
            {
                var n = line.Length - line.TrimStart(' ').Length;
                if (n <= owner)
                    break;
                if (indent < 0)
                    indent = n;
                lines.Add(line[Math.Min(n, indent)..]);
            }
            _i++;
        }
        return string.Join(keepLines ? '\n' : ' ', lines).TrimEnd();
    }

    private static string WithoutComment(string text)
    {
        var hash = text.IndexOf(" #", StringComparison.Ordinal);
        return (hash < 0 ? text : text[..hash]).TrimEnd();
    }

    /// <summary>Unquoted text: "", ~ and null mean "no value".</summary>
    private static string? Scalar(string text) =>
        text.Length > 1 && text[0] is '\'' or '"' ? Unquote(text) : text is "" or "~" or "null" or "Null" or "NULL" ? null : text;

    private static string Unquote(string text)
    {
        if (text.Length < 2 || text[^1] != text[0])
            return text;
        var inner = text[1..^1];
        if (text[0] == '\'')
            return inner.Replace("''", "'");
        if (!inner.Contains('\\'))
            return inner;
        var sb = new StringBuilder();
        for (var i = 0; i < inner.Length; i++)
        {
            if (inner[i] != '\\' || i + 1 == inner.Length)
            {
                sb.Append(inner[i]);
                continue;
            }
            var c = inner[++i];
            var digits = c switch { 'x' => 2, 'u' => 4, _ => 0 };
            if (digits > 0 && i + digits < inner.Length
                && int.TryParse(inner.AsSpan(i + 1, digits), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var code))
            {
                sb.Append((char)code);
                i += digits;
            }
            else
                sb.Append(c switch { 'n' => "\n", 't' => "\t", 'r' => "\r", '0' => "\0", '\\' => "\\", '"' => "\"", '/' => "/", ' ' => " ", _ => "\\" + c });
        }
        return sb.ToString();
    }

    /// <summary>[a, 'b'] and {a: b}.</summary>
    private sealed class Flow(string text, SigmaYaml owner, int depth)
    {
        private int _p;

        /// <summary>False when the text ends before the bracket is closed (the value goes on in the next line).</summary>
        public bool TryRead(out object? value)
        {
            if (!Read(depth, out value))
                return false;
            var after = text[_p..].Trim();
            if (after.Length > 0 && after[0] != '#')
                throw owner.Error("unexpected text after a bracket");
            return true;
        }

        private void Space()
        {
            while (_p < text.Length && text[_p] == ' ')
                _p++;
        }

        private bool Read(int level, out object? value)
        {
            value = null;
            if (level > MaxDepth)
                throw owner.Error("the rule is nested too deeply");
            owner.Count();
            Space();
            if (_p >= text.Length)
                return false;
            if (text[_p] is '[' or '{')
            {
                var map = text[_p] == '{' ? new Dictionary<string, object?>(StringComparer.Ordinal) : null;
                var list = new List<object?>();
                var end = map is null ? ']' : '}';
                _p++;
                while (true)
                {
                    Space();
                    if (_p >= text.Length)
                        return false;
                    if (text[_p] == end)
                    {
                        _p++;
                        value = map ?? (object)list;
                        return true;
                    }
                    if (text[_p] == ',')
                    {
                        _p++;
                        continue;
                    }
                    if (map is null)
                    {
                        if (!Read(level + 1, out var item))
                            return false;
                        list.Add(item);
                        continue;
                    }
                    if (!Text(true, out var key))
                        return false;
                    Space();
                    if (_p >= text.Length)
                        return false;
                    if (text[_p] != ':')
                        throw owner.Error("expected \"name: value\" between { and }");
                    _p++;
                    if (!Read(level + 1, out var v))
                        return false;
                    if (!map.TryAdd(key ?? "", v))
                        throw owner.Error($"\"{key}\" is given twice");
                }
            }
            var ok = Text(false, out var scalar);
            value = scalar;
            return ok;
        }

        private bool Text(bool key, out string? value)
        {
            value = null;
            if (text[_p] is '\'' or '"')
            {
                var close = CloseQuote(text, _p);
                if (close < 0)
                    return false;
                value = Unquote(text[_p..(close + 1)]);
                _p = close + 1;
                return true;
            }
            if (text[_p] is '&' or '*' or '!')
                throw owner.Error("anchors, aliases and tags are not allowed; put the value in quotes");
            var start = _p;
            while (_p < text.Length && text[_p] is not (',' or ']' or '}') && !(text[_p] == ':' && (key || _p + 1 == text.Length || text[_p + 1] == ' ')))
                _p++;
            if (_p >= text.Length)
                return false;
            value = Scalar(text[start.._p].Trim());
            return true;
        }
    }
}
