using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Trowser.Robustness;

/// <summary>How a payload is written into its position.</summary>
public enum FuzzEncoding
{
    /// <summary>Spliced as-is (deliberate structure breaking; API default).</summary>
    Raw,
    /// <summary>Escaped for the detected position context so the request stays well-formed.</summary>
    Auto,
}

/// <summary>Where a marker sits in the request; decides the <see cref="FuzzEncoding.Auto"/> escape.</summary>
public enum FuzzLocation
{
    Method,
    UrlPath,
    UrlQuery,
    Header,
    FormValue,
    JsonString,
    JsonValue,
    Body,
}

public static class FuzzLocationExtensions
{
    public static string ToLabel(this FuzzLocation location) => location switch
    {
        FuzzLocation.Method => "method",
        FuzzLocation.UrlPath => "url-path",
        FuzzLocation.UrlQuery => "query",
        FuzzLocation.Header => "header",
        FuzzLocation.FormValue => "form",
        FuzzLocation.JsonString => "json-string",
        FuzzLocation.JsonValue => "json-value",
        _ => "body",
    };

    public static FuzzEncoding ParseEncoding(string? value) =>
        string.Equals(value?.Trim(), "auto", StringComparison.OrdinalIgnoreCase) ? FuzzEncoding.Auto : FuzzEncoding.Raw;
}

/// <summary>
/// A fuzz request template split into literal text and marker segments, with the context of
/// every marker detected once so each request is rendered without re-parsing.
/// Markers: <c>§NAME§</c>, <c>{{NAME}}</c>, and the bare keywords <c>FUZZ</c>, <c>FUZZ2</c>, …
/// (keywords are recognized here only, not by the scanners' shared marker regex).
/// </summary>
public sealed class FuzzCompiledTemplate
{
    internal static readonly Regex MarkerRegex = new(@"\u00A7(\w+)\u00A7|\{\{(\w+)\}\}", RegexOptions.Compiled);

    private static readonly Regex FuzzKeywordRegex =
        new(@"(?<![\w\u00A7{])FUZZ\d*(?![\w\u00A7}])", RegexOptions.Compiled);

    private static readonly JsonSerializerOptions RelaxedJson = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public sealed class Segment
    {
        public string? Literal { get; init; }
        public string? Marker { get; init; }
        public string MarkerText { get; init; } = "";
        public FuzzLocation Location { get; init; }
    }

    public IReadOnlyList<Segment> Url { get; private init; } = [];
    public IReadOnlyList<Segment> Method { get; private init; } = [];
    public IReadOnlyList<(string Name, IReadOnlyList<Segment> Value)> Headers { get; private init; } = [];
    public IReadOnlyList<Segment>? Body { get; private init; }

    /// <summary>Marker names in order of first appearance.</summary>
    public IReadOnlyList<string> MarkerNames { get; private init; } = [];

    /// <summary>Location of the first occurrence of each marker.</summary>
    public IReadOnlyDictionary<string, FuzzLocation> Locations { get; private init; } = new Dictionary<string, FuzzLocation>();

    /// <summary>Marker names that came from a bare <c>FUZZ</c> keyword.</summary>
    public IReadOnlyCollection<string> KeywordMarkers { get; private init; } = [];

    /// <summary>Wrap bare <c>FUZZ</c> / <c>FUZZ2</c> keywords as <c>§FUZZ§</c> markers.</summary>
    public static string NormalizeFuzzKeywords(string input, ISet<string>? found = null) =>
        FuzzKeywordRegex.Replace(input, m =>
        {
            found?.Add(m.Value);
            return "\u00A7" + m.Value + "\u00A7";
        });

    public static FuzzCompiledTemplate Compile(
        string url, string method, IReadOnlyDictionary<string, string> headers, string? body, bool hasJson)
    {
        var keywords = new HashSet<string>(StringComparer.Ordinal);
        url = NormalizeFuzzKeywords(url, keywords);
        method = NormalizeFuzzKeywords(method, keywords);
        var normalizedHeaders = headers.Select(kv => (kv.Key, NormalizeFuzzKeywords(kv.Value, keywords))).ToList();
        if (body != null)
            body = NormalizeFuzzKeywords(body, keywords);

        var names = new List<string>();
        var locations = new Dictionary<string, FuzzLocation>(StringComparer.Ordinal);
        void Track(IEnumerable<Segment> segs)
        {
            foreach (var s in segs)
            {
                if (s.Marker == null || locations.ContainsKey(s.Marker)) continue;
                names.Add(s.Marker);
                locations[s.Marker] = s.Location;
            }
        }

        var queryStart = IndexOutsideMarkers(url, '?');
        var urlSegs = Split(url, idx => queryStart >= 0 && idx > queryStart ? FuzzLocation.UrlQuery : FuzzLocation.UrlPath);
        var methodSegs = Split(method, _ => FuzzLocation.Method);
        var headerSegs = normalizedHeaders
            .Select(h => (h.Key, (IReadOnlyList<Segment>)Split(h.Item2, _ => FuzzLocation.Header)))
            .ToList();

        List<Segment>? bodySegs = null;
        if (body != null)
        {
            var contentType = headers.FirstOrDefault(kv => kv.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value;
            bodySegs = SplitBody(body, DetectBodyKind(body, contentType, hasJson));
        }

        Track(methodSegs);
        Track(urlSegs);
        foreach (var h in headerSegs) Track(h.Item2);
        if (bodySegs != null) Track(bodySegs);

        return new FuzzCompiledTemplate
        {
            Url = urlSegs,
            Method = methodSegs,
            Headers = headerSegs,
            Body = bodySegs,
            MarkerNames = names,
            Locations = locations,
            KeywordMarkers = keywords,
        };
    }

    /// <summary>Render one part. <paramref name="valueFor"/> returns null to keep the marker text.</summary>
    public static string Render(IReadOnlyList<Segment> segments, Func<Segment, string?> valueFor)
    {
        if (segments.Count == 1 && segments[0].Literal != null)
            return segments[0].Literal!;
        var sb = new StringBuilder();
        foreach (var s in segments)
        {
            if (s.Literal != null)
                sb.Append(s.Literal);
            else
                sb.Append(valueFor(s) ?? s.MarkerText);
        }
        return sb.ToString();
    }

    /// <summary>Escape <paramref name="payload"/> for <paramref name="location"/>.</summary>
    public static string Encode(string payload, FuzzLocation location, FuzzEncoding encoding)
    {
        if (encoding == FuzzEncoding.Raw) return payload;
        switch (location)
        {
            case FuzzLocation.UrlPath:
            case FuzzLocation.UrlQuery:
            case FuzzLocation.FormValue:
                return Uri.EscapeDataString(payload);
            case FuzzLocation.Header:
                return payload.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal);
            case FuzzLocation.JsonString:
                return JsonSerializer.Serialize(payload, RelaxedJson)[1..^1];
            case FuzzLocation.JsonValue:
                return IsJsonValue(payload) ? payload : JsonSerializer.Serialize(payload, RelaxedJson);
            default:
                return payload;
        }
    }

    private static bool IsJsonValue(string s)
    {
        if (string.IsNullOrWhiteSpace(s)) return false;
        try
        {
            using var _ = JsonDocument.Parse(s);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private enum BodyKind { Json, Form, Other }

    private static BodyKind DetectBodyKind(string body, string? contentType, bool hasJson)
    {
        if (hasJson || (contentType?.Contains("json", StringComparison.OrdinalIgnoreCase) ?? false))
            return BodyKind.Json;
        if (contentType?.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) ?? false)
            return BodyKind.Form;
        if (!string.IsNullOrEmpty(contentType))
            return BodyKind.Other;

        var trimmed = body.TrimStart();
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
            return BodyKind.Json;
        if (body.Contains('=') && !body.Any(c => c is '\n' or '<' or '{' or ' '))
            return BodyKind.Form;
        return BodyKind.Other;
    }

    private static List<Segment> SplitBody(string body, BodyKind kind)
    {
        if (kind == BodyKind.Form)
            return Split(body, _ => FuzzLocation.FormValue);
        if (kind == BodyKind.Other)
            return Split(body, _ => FuzzLocation.Body);

        // JSON: walk literal text tracking whether we are inside a string literal.
        var segments = new List<Segment>();
        var inString = false;
        var escaped = false;
        var last = 0;
        foreach (Match m in MarkerRegex.Matches(body))
        {
            var literal = body[last..m.Index];
            foreach (var c in literal)
            {
                if (escaped) { escaped = false; continue; }
                if (c == '\\' && inString) { escaped = true; continue; }
                if (c == '"') inString = !inString;
            }
            if (literal.Length > 0)
                segments.Add(new Segment { Literal = literal });
            segments.Add(new Segment
            {
                Marker = MarkerName(m),
                MarkerText = m.Value,
                Location = inString ? FuzzLocation.JsonString : FuzzLocation.JsonValue,
            });
            last = m.Index + m.Length;
        }
        if (last < body.Length || segments.Count == 0)
            segments.Add(new Segment { Literal = body[last..] });
        return segments;
    }

    private static List<Segment> Split(string input, Func<int, FuzzLocation> locationAt)
    {
        var segments = new List<Segment>();
        var last = 0;
        foreach (Match m in MarkerRegex.Matches(input))
        {
            if (m.Index > last)
                segments.Add(new Segment { Literal = input[last..m.Index] });
            segments.Add(new Segment { Marker = MarkerName(m), MarkerText = m.Value, Location = locationAt(m.Index) });
            last = m.Index + m.Length;
        }
        if (last < input.Length || segments.Count == 0)
            segments.Add(new Segment { Literal = input[last..] });
        return segments;
    }

    private static int IndexOutsideMarkers(string input, char c)
    {
        var markers = MarkerRegex.Matches(input);
        for (var i = 0; i < input.Length; i++)
        {
            if (input[i] != c) continue;
            if (!markers.Any(m => i >= m.Index && i < m.Index + m.Length))
                return i;
        }
        return -1;
    }

    private static string MarkerName(Match m) => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
}

/// <summary>
/// Turns a Burp-style template where each position is written as <c>§original value§</c> into
/// API markers <c>§P1§</c>, <c>§P2§</c>, … with the original kept as the base value.
/// Bare <c>FUZZ</c> keywords stay as they are (no base value).
/// </summary>
public static class FuzzMarkerParser
{
    public const char Mark = '\u00A7';

    public sealed record Position(string Name, string BaseValue, int Start, int Length);

    public sealed record Result(string Text, IReadOnlyList<Position> Positions, string? Error);

    /// <summary>
    /// Replace every <c>§value§</c> pair in <paramref name="text"/> with <c>§Pn§</c>.
    /// <paramref name="startIndex"/> continues numbering across several parts of one request.
    /// </summary>
    public static Result Parse(string text, int startIndex = 1)
    {
        var positions = new List<Position>();
        var sb = new StringBuilder(text.Length);
        var i = 0;
        var n = startIndex;
        while (i < text.Length)
        {
            var open = text.IndexOf(Mark, i);
            if (open < 0)
            {
                sb.Append(text, i, text.Length - i);
                break;
            }
            var close = text.IndexOf(Mark, open + 1);
            if (close < 0)
                return new Result(text, positions, "Unmatched \u00A7 marker: every position needs an opening and a closing \u00A7.");

            sb.Append(text, i, open - i);
            var baseValue = text.Substring(open + 1, close - open - 1);
            var name = $"P{n++}";
            positions.Add(new Position(name, baseValue, open, close - open + 1));
            sb.Append(Mark).Append(name).Append(Mark);
            i = close + 1;
        }
        return new Result(sb.ToString(), positions, null);
    }

    /// <summary>Ranges of <c>§…§</c> pairs (for highlighting), including both marks.</summary>
    public static IReadOnlyList<(int Start, int Length)> FindRanges(string text)
    {
        var ranges = new List<(int, int)>();
        var i = 0;
        while (i < text.Length)
        {
            var open = text.IndexOf(Mark, i);
            if (open < 0) break;
            var close = text.IndexOf(Mark, open + 1);
            if (close < 0) break;
            ranges.Add((open, close - open + 1));
            i = close + 1;
        }
        return ranges;
    }

    /// <summary>Remove all marks, keeping the base values.</summary>
    public static string Clear(string text) => text.Replace(Mark.ToString(), "", StringComparison.Ordinal);

    /// <summary>
    /// Mark every query value, form value, and JSON leaf value (the "all fields" pass).
    /// JSON strings are marked inside their quotes so <c>auto</c> encoding keeps them strings.
    /// </summary>
    public static (string Url, string? Body) AutoMark(string url, string? body)
    {
        var markedUrl = url;
        var q = url.IndexOf('?');
        if (q >= 0)
        {
            var hash = url.IndexOf('#', q);
            var query = hash >= 0 ? url[(q + 1)..hash] : url[(q + 1)..];
            var tail = hash >= 0 ? url[hash..] : "";
            markedUrl = url[..(q + 1)] + MarkPairs(query) + tail;
        }

        if (string.IsNullOrEmpty(body))
            return (markedUrl, body);

        var trimmed = body.TrimStart();
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            var marked = MarkJsonLeaves(body);
            if (marked != null)
                return (markedUrl, marked);
        }
        if (body.Contains('=') && !body.Any(c => c is '\n' or '<' or '{'))
            return (markedUrl, MarkPairs(body));
        return (markedUrl, body);
    }

    private static string MarkPairs(string pairs)
    {
        if (pairs.Contains(Mark)) return pairs;
        var parts = pairs.Split('&');
        for (var i = 0; i < parts.Length; i++)
        {
            var eq = parts[i].IndexOf('=');
            if (eq >= 0)
                parts[i] = parts[i][..(eq + 1)] + Mark + parts[i][(eq + 1)..] + Mark;
        }
        return string.Join('&', parts);
    }

    /// <summary>Wrap JSON leaf values with marks, preserving the original text. Null if not valid JSON.</summary>
    private static string? MarkJsonLeaves(string json)
    {
        if (json.Contains(Mark)) return json;
        try
        {
            using var _ = JsonDocument.Parse(json);
        }
        catch (JsonException)
        {
            return null;
        }

        var bytes = Encoding.UTF8.GetBytes(json);
        var reader = new Utf8JsonReader(bytes);
        var inserts = new List<int>();
        while (reader.Read())
        {
            var start = (int)reader.TokenStartIndex;
            switch (reader.TokenType)
            {
                case JsonTokenType.String:
                    // ValueSpan holds the still-escaped bytes between the quotes.
                    inserts.Add(start + 1);
                    inserts.Add(start + 1 + reader.ValueSpan.Length);
                    break;
                case JsonTokenType.Number:
                case JsonTokenType.True:
                case JsonTokenType.False:
                case JsonTokenType.Null:
                    inserts.Add(start);
                    inserts.Add(start + reader.ValueSpan.Length);
                    break;
            }
        }

        // Byte offsets → char offsets, inserting from the end so earlier offsets stay valid.
        var result = new StringBuilder(json);
        foreach (var pos in inserts.OrderByDescending(p => p))
            result.Insert(Encoding.UTF8.GetCharCount(bytes, 0, pos), Mark);
        return result.ToString();
    }
}
