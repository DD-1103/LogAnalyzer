using System.Text.RegularExpressions;

namespace LogAnalyzer.Web.Services.WebDetection;

/// <summary>
/// Finds SQL injection by reading a value as SQL instead of searching for words. The idea is the one behind
/// libinjection (own implementation): an injected value first has to leave the place the developer put it in - it
/// closes a quote ('...) or continues after a number - and must then go on with valid SQL. So the value is tokenised
/// from each place where it could break out, and the decision is made on the order of the tokens:
///   1' or 'a'='a     quote closes, OR, value = value   -> injection
///   o'neill wine     quote closes, then a plain word   -> not SQL
/// Spelling (case, comments, odd whitespace, encodings) therefore does not matter, and prose with SQL words in it
/// ("select a size", "union station") does not match. Linear in the length of the value.
/// </summary>
public static partial class SqlInjectionAnalyzer
{
    private enum Kind { Word, Function, Number, Text, Operator, Open, Close, Comma, Semicolon, Comment }

    private readonly record struct Token(Kind Kind, string Value);

    private const int MaxTokens = 120;

    /// <summary>Quotes tried as break-out points per value (the first ones; later ones cannot be reached unbroken).</summary>
    private const int MaxBreaks = 3;

    [GeneratedRegex(@"/\*!\d{0,6}|\*/", RegexOptions.CultureInvariant)]
    private static partial Regex ExecutableComment();

    /// <summary>Why the value is an injection, or null.</summary>
    public static string? Analyze(string value)
    {
        if (!MayBeSql(value))
            return null;
        // MySQL runs the content of /*!50000 ... */, every other /* ... */ is white space to a database.
        var sql = value.ToLowerInvariant();
        if (sql.Contains("/*!"))
            sql = ExecutableComment().Replace(sql, " ");

        if (Anywhere(Tokenize(sql, 0)) is { } found)
            return found;

        var start = AfterNumber(sql);
        if (start > 0 && AfterBreak(Tokenize(sql, start), quoted: false) is { } numeric)
            return numeric;

        foreach (var quote in "'\"")
        {
            var pos = -1;
            for (var i = 0; i < MaxBreaks && (pos = sql.IndexOf(quote, pos + 1)) >= 0; i++)
            {
                var tokens = Tokenize(sql, pos + 1);
                if (AfterBreak(tokens, quoted: true) is { } broken)
                    return broken;
                if (Anywhere(tokens) is { } inside)
                    return inside;
            }
        }
        return null;
    }

    /// <summary>Cheap test that rejects almost all normal values before anything is allocated.</summary>
    private static bool MayBeSql(string value)
    {
        foreach (var c in value)
            if (c is '\'' or '"' or '(' or ';' or '=' or '@' or '#' or '|' or '<' or '>' or '-' || char.IsWhiteSpace(c))
                return true;
        return value.Contains("/*", StringComparison.Ordinal);
    }

    /// <summary>Index after a leading number and closing brackets ("1", "-1", "1)"), 0 when the value does not start so.</summary>
    private static int AfterNumber(string s)
    {
        var i = 0;
        while (i < s.Length && (char.IsWhiteSpace(s[i]) || s[i] is '-'))
            i++;
        var digits = i;
        while (i < s.Length && (char.IsAsciiDigit(s[i]) || s[i] == '.'))
            i++;
        return i == digits ? 0 : i;
    }

    // ---------------------------------------------------------------- decisions

    /// <summary>The tokens right after a break-out: does SQL continue here?</summary>
    private static string? AfterBreak(List<Token> t, bool quoted)
    {
        var how = quoted ? "quote breaks out, then " : "number, then ";
        var i = 0;
        while (i < t.Count && t[i].Kind == Kind.Close)
            i++;
        if (i >= t.Count)
            return null;

        var first = t[i];
        if (first.Kind == Kind.Comment)
            return quoted ? "quote breaks out, then a comment cuts off the query" : null;
        if (IsBoolean(first))
            return Condition(t, i + 1) is { } c ? how + $"{first.Value.ToUpperInvariant()} with {c}" : null;
        if (first is { Kind: Kind.Word, Value: "order" or "group" } && Is(t, i + 1, "by") && At(t, i + 2).Kind is Kind.Number or Kind.Function
            && (At(t, i + 3).Kind is Kind.Comment or Kind.Comma || quoted || i + 3 >= t.Count))
            return how + $"{first.Value.ToUpperInvariant()} BY column probing";
        if (first is { Kind: Kind.Word, Value: "having" } && IsValue(At(t, i + 1)))
            return how + "HAVING condition";
        if (first is { Kind: Kind.Word, Value: "like" or "rlike" or "regexp" or "between" or "in" or "is" }
            && (At(t, i + 1).Kind is Kind.Open or Kind.Function or Kind.Text))
            return how + $"{first.Value.ToUpperInvariant()} condition";
        if (quoted && first.Kind == Kind.Operator && first.Value is "||" or "+" or "=" or "*" or "/" or "^" or "&" or "-"
            && (At(t, i + 1) is { Kind: Kind.Open } && At(t, i + 2) is { Kind: Kind.Word, Value: "select" or "case" }
                || At(t, i + 1).Kind == Kind.Function && SqlFunctions.Contains(At(t, i + 1).Value)))
            return how + "an SQL expression";
        return null;
    }

    /// <summary>Token sequences that are SQL wherever they stand.</summary>
    private static string? Anywhere(List<Token> t)
    {
        for (var i = 0; i < t.Count; i++)
        {
            var x = t[i];
            if (x.Kind == Kind.Function)
            {
                if (AttackFunctions.Contains(x.Value) && At(t, i + 2).Kind != Kind.Close && i + 2 < t.Count)
                    return $"call of {x.Value}()";
                // sleep(5) alone is also ordinary program text: only as part of an expression.
                if (x.Value is "sleep" or "delay" && At(t, i + 2).Kind == Kind.Number
                    && (i > 0 && (IsBoolean(t[i - 1]) || t[i - 1].Kind is Kind.Comma or Kind.Open or Kind.Operator
                                  || t[i - 1] is { Kind: Kind.Word, Value: "select" or "then" or "else" })))
                    return "time-based probe sleep()";
                continue;
            }
            if (x.Kind == Kind.Semicolon && Statement(t, i + 1) is { } statement)
                return "stacked statement " + statement;
            if (x.Kind != Kind.Word)
                continue;
            switch (x.Value)
            {
                case "union":
                    var s = Is(t, i + 1, "all") || Is(t, i + 1, "distinct") ? i + 2 : i + 1;
                    while (At(t, s).Kind == Kind.Open && s < t.Count)
                        s++;
                    if (Is(t, s, "select") && IsSelectList(t, s + 1))
                        return "UNION SELECT";
                    break;
                case "select" when i > 0 && t[i - 1].Kind == Kind.Open && IsSelectList(t, i + 1):
                    return "sub-query";
                case "select" when Contains(t, i + 1, "from", MetadataTables):
                    return "query on database metadata";
                case "waitfor" when At(t, i + 1).Value is "delay" or "time":
                    return "time-based probe WAITFOR DELAY";
                case "into" when At(t, i + 1).Value is "outfile" or "dumpfile":
                    return "INTO OUTFILE";
                case "exec" or "execute" when At(t, i + 1).Value.StartsWith("xp_", StringComparison.Ordinal)
                                              || At(t, i + 1).Value.StartsWith("master.", StringComparison.Ordinal):
                    return "call of a system procedure";
                case "case" when Is(t, i + 1, "when") && HasWord(t, i + 2, "then"):
                    return "CASE WHEN expression";
            }
            if (x.Value.StartsWith("@@", StringComparison.Ordinal) && x.Value.Length > 4)
                return "database variable " + x.Value;
            if (x.Value.StartsWith("xp_", StringComparison.Ordinal) || x.Value.StartsWith("information_schema.", StringComparison.Ordinal))
                return "use of " + x.Value;
        }
        return null;
    }

    /// <summary>What follows AND / OR: a comparison, or a value that ends the query. Null = prose.</summary>
    private static string? Condition(List<Token> t, int i)
    {
        while (At(t, i).Kind == Kind.Open && i < t.Count || Is(t, i, "not") || At(t, i) is { Kind: Kind.Operator, Value: "!" or "-" or "~" })
            i++;
        if (i >= t.Count)
            return null;
        if (Is(t, i, "select") || Is(t, i, "exists"))
            return "a sub-query";
        var left = t[i];
        if (left.Kind is not (Kind.Number or Kind.Text or Kind.Word or Kind.Function))
            return null;
        if (left.Kind == Kind.Function)
            return SqlFunctions.Contains(left.Value) || AttackFunctions.Contains(left.Value) ? $"{left.Value}()" : null;

        var op = At(t, i + 1);
        while (op.Kind == Kind.Close) // or (1)=(1
            op = At(t, ++i + 1);
        var constant = left.Kind is Kind.Number or Kind.Text;
        if (op.Kind == Kind.Operator && op.Value is "=" or "<" or ">" or "<>" or "!=" or "<=" or ">=" or "<=>")
        {
            var right = At(t, i + 2);
            while (right.Kind == Kind.Open && i + 2 < t.Count)
                right = At(t, ++i + 2);
            if (constant && IsValue(right))
                return left.Value == right.Value ? "a condition that is always true" : "a constant condition";
            if (left.Kind == Kind.Word && (right.Kind is Kind.Number or Kind.Text or Kind.Function || Is(t, i + 2, "select")))
                return "a comparison";
            return null;
        }
        if (op is { Kind: Kind.Word, Value: "like" or "rlike" or "regexp" or "in" or "between" or "is" } && constant)
            return $"a {op.Value.ToUpperInvariant()} condition";
        // ' or 1 --   /   ' or true#
        if ((constant || left.Value is "true" or "null") && op.Kind == Kind.Comment)
            return "a constant and a comment";
        return null;
    }

    /// <summary>After SELECT: a column list as an attacker writes it (values, functions, *, or words up to FROM).</summary>
    private static bool IsSelectList(List<Token> t, int i)
    {
        while (Is(t, i, "distinct") || Is(t, i, "all") || Is(t, i, "top"))
            i++;
        var x = At(t, i);
        if (i >= t.Count)
            return false;
        if (x.Kind is Kind.Number or Kind.Text or Kind.Function or Kind.Open)
            return true;
        if (x is { Kind: Kind.Operator, Value: "*" or "@" })
            return true;
        if (x.Kind != Kind.Word)
            return false;
        return x.Value is "null" or "char" or "case" or "user" or "version" || x.Value.StartsWith('@')
               || i + 1 < t.Count && At(t, i + 1).Kind is Kind.Comma or Kind.Comment || HasWord(t, i + 1, "from");
    }

    private static string? Statement(List<Token> t, int i)
    {
        var x = At(t, i);
        if (x.Kind != Kind.Word)
            return null;
        var next = At(t, i + 1);
        return x.Value switch
        {
            "select" when IsSelectList(t, i + 1) => "SELECT",
            "insert" when next.Value == "into" => "INSERT INTO",
            "delete" when next.Value == "from" => "DELETE FROM",
            "update" when HasWord(t, i + 2, "set") => "UPDATE",
            "drop" or "create" or "alter" or "truncate"
                when next.Value is "table" or "database" or "view" or "user" or "login" or "procedure" or "function" or "trigger" or "schema" or "index" =>
                x.Value.ToUpperInvariant(),
            "exec" or "execute" when next.Kind is Kind.Word or Kind.Open or Kind.Function => "EXEC",
            "declare" when next.Value.StartsWith('@') => "DECLARE",
            "waitfor" => "WAITFOR",
            "shutdown" => "SHUTDOWN",
            "grant" when HasWord(t, i + 1, "to") => "GRANT",
            _ => null
        };
    }

    // ---------------------------------------------------------------- vocabulary

    /// <summary>Functions with no business in a URL: their call alone is an attack.</summary>
    private static readonly HashSet<string> AttackFunctions = new(StringComparer.Ordinal)
    {
        "benchmark", "pg_sleep", "extractvalue", "updatexml", "load_file", "xp_cmdshell", "xp_dirtree", "xp_regread", "sp_executesql",
        "dbms_pipe.receive_message", "dbms_lock.sleep", "utl_inaddr.get_host_address", "utl_inaddr.get_host_name", "utl_http.request",
        "ctxsys.drithsx.sn", "dbms_xmlgen.getxmltype", "sys_eval", "sys_exec", "randomblob", "load_extension", "pg_read_file",
        "group_concat", "current_database", "sqlite_version", "name_const", "gtid_subset", "openrowset"
    };

    /// <summary>Ordinary SQL functions: suspicious after a break-out, harmless in prose or program text.</summary>
    private static readonly HashSet<string> SqlFunctions = new(StringComparer.Ordinal)
    {
        "sleep", "char", "chr", "ascii", "ord", "concat", "concat_ws", "substring", "substr", "mid", "left", "right", "length", "len", "if", "ifnull",
        "iif", "nullif", "coalesce", "convert", "cast", "hex", "unhex", "version", "user", "database", "schema", "current_user", "system_user",
        "count", "exp", "floor", "rand", "md5", "sha1", "make_set", "elt", "row", "exists", "select", "json_keys", "now", "sysdate", "db_name", "host_name"
    };

    private static readonly string[] MetadataTables =
        ["information_schema", "sysobjects", "syscolumns", "sys.", "pg_catalog", "pg_user", "sqlite_master", "all_tables", "user_tables", "v$version", "mysql.", "dual"];

    // ---------------------------------------------------------------- token helpers

    private static Token At(List<Token> t, int i) => i >= 0 && i < t.Count ? t[i] : new Token(Kind.Comment, "");
    private static bool Is(List<Token> t, int i, string word) => At(t, i) is { Kind: Kind.Word } x && x.Value == word;
    private static bool IsBoolean(Token x) => x is { Kind: Kind.Word, Value: "or" or "and" or "xor" } or { Kind: Kind.Operator, Value: "||" or "&&" };
    private static bool IsValue(Token x) => x.Kind is Kind.Number or Kind.Text or Kind.Function || x is { Kind: Kind.Word, Value: "null" or "true" or "false" };

    private static bool HasWord(List<Token> t, int from, string word)
    {
        for (var i = from; i < t.Count; i++)
            if (Is(t, i, word))
                return true;
        return false;
    }

    private static bool Contains(List<Token> t, int from, string word, string[] prefixes)
    {
        for (var i = from; i < t.Count; i++)
            if (Is(t, i, word) && At(t, i + 1) is { Kind: Kind.Word } table && prefixes.Any(p => table.Value.StartsWith(p, StringComparison.Ordinal)))
                return true;
        return false;
    }

    private static List<Token> Tokenize(string s, int i)
    {
        var tokens = new List<Token>();
        while (i < s.Length && tokens.Count < MaxTokens)
        {
            var c = s[i];
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                i++;
            }
            else if (c == '/' && i + 1 < s.Length && s[i + 1] == '*')
            {
                var end = s.IndexOf("*/", i + 2, StringComparison.Ordinal);
                if (end < 0)
                {
                    tokens.Add(new Token(Kind.Comment, "/*"));
                    break;
                }
                i = end + 2;
            }
            else if (c == '-' && i + 1 < s.Length && s[i + 1] == '-' && (i + 2 >= s.Length || char.IsWhiteSpace(s[i + 2]) || s[i + 2] is '-' or '\'' or '"'))
            {
                tokens.Add(new Token(Kind.Comment, "--"));
                break;
            }
            else if (c == '#')
            {
                tokens.Add(new Token(Kind.Comment, "#"));
                break;
            }
            else if (c is '\'' or '"' or '`')
            {
                var end = s.IndexOf(c, i + 1);
                var text = end < 0 ? s[(i + 1)..] : s[(i + 1)..end];
                tokens.Add(new Token(c == '`' ? Kind.Word : Kind.Text, text)); // an open string ends in the application's own quote
                i = end < 0 ? s.Length : end + 1;
            }
            else if (char.IsAsciiDigit(c))
            {
                var start = i++;
                while (i < s.Length && (char.IsAsciiLetterOrDigit(s[i]) || s[i] == '.'))
                    i++;
                // 0x41 and 1e0 are numbers, "1st" and "2nd" are not
                var text = s[start..i];
                tokens.Add(new Token(text.All(d => char.IsAsciiDigit(d) || d is '.') || text.StartsWith("0x") || text.EndsWith("e0") ? Kind.Number : Kind.Word, text));
            }
            else if (char.IsLetter(c) || c is '_' or '@' or '$')
            {
                var start = i++;
                while (i < s.Length && (char.IsLetterOrDigit(s[i]) || s[i] is '_' or '@' or '$' or '.'))
                    i++;
                var word = s[start..i];
                var next = i;
                while (next < s.Length && char.IsWhiteSpace(s[next]))
                    next++;
                var call = next < s.Length && s[next] == '(' && word is not ("and" or "or" or "xor" or "not" or "in" or "select" or "union" or "from" or "where" or "all" or "like" or "by" or "then" or "when" or "case" or "exec" or "having" or "exists");
                tokens.Add(new Token(call ? Kind.Function : Kind.Word, word));
            }
            else
            {
                i++;
                switch (c)
                {
                    case '(': tokens.Add(new Token(Kind.Open, "(")); break;
                    case ')': tokens.Add(new Token(Kind.Close, ")")); break;
                    case ',': tokens.Add(new Token(Kind.Comma, ",")); break;
                    case ';': tokens.Add(new Token(Kind.Semicolon, ";")); break;
                    default:
                        var op = c.ToString();
                        while (i < s.Length && op.Length < 3 && "=<>!|&".Contains(c) && "=<>|&".Contains(s[i]))
                            op += s[i++];
                        tokens.Add(new Token(Kind.Operator, op));
                        break;
                }
            }
        }
        return tokens;
    }
}
