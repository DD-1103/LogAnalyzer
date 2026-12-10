namespace LogAnalyzer.Web.Services.WebDetection;

/// <summary>One piece of a request an attacker controls: where it was found, and its decoded text.</summary>
public readonly record struct RequestPart(string Where, string Text);

/// <summary>
/// A request split into the parts an attacker can write into (path, every parameter, user agent, referrer), each
/// decoded on its own. Splitting happens BEFORE decoding, so an encoded "&amp;" inside a value does not cut it in two.
/// Built once per event and shared by all analysers (<see cref="EventContext.Get{T}"/>).
/// </summary>
public sealed class WebRequestView
{
    /// <summary>Longer parts are cut: the work per request stays bounded.</summary>
    private const int MaxPart = 4000;

    private const int MaxParts = 100;

    public IReadOnlyList<RequestPart> Parts { get; }

    private WebRequestView(List<RequestPart> parts) => Parts = parts;

    public static WebRequestView Create(DetectionEvent e)
    {
        var parts = new List<RequestPart>();
        AddUrl(parts, e.Url, "path", "parameter ");
        if (!string.IsNullOrEmpty(e.Referrer))
            AddUrl(parts, e.Referrer, "referrer", "referrer parameter ");
        if (!string.IsNullOrEmpty(e.UserAgent))
            Add(parts, "user agent", e.UserAgent);
        return new WebRequestView(parts);
    }

    private static void AddUrl(List<RequestPart> parts, string url, string pathName, string parameterPrefix)
    {
        var q = url.IndexOf('?');
        Add(parts, pathName, q < 0 ? url : url[..q]);
        if (q < 0)
            return;
        foreach (var pair in url[(q + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            var name = UrlDecoder.Decode(eq < 0 ? pair : pair[..eq]);
            var shown = new string(name.Where(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or '[' or ']').Take(40).ToArray());
            if (eq > 0)
                Add(parts, parameterPrefix + shown, pair[(eq + 1)..]);
            // The payload can also be the name itself (?' or 1=1-- ).
            if (name.Length > 3 && shown.Length != name.Length)
                Add(parts, parameterPrefix + "name", eq < 0 ? pair : pair[..eq]);
        }
    }

    private static void Add(List<RequestPart> parts, string where, string raw)
    {
        if (raw.Length < 3 || parts.Count >= MaxParts)
            return;
        var text = UrlDecoder.Decode(raw.Length > MaxPart ? raw[..MaxPart] : raw);
        if (text.Length >= 3)
            parts.Add(new RequestPart(where, text));
    }
}
