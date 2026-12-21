using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Trowser.Security.Probing;

/// <summary>
/// Attribute vector of one HTTP response. Differential checks compare attributes (status, structure, word count, ...)
/// instead of raw bodies, so timestamps and echoed inputs do not read as differences.
/// </summary>
public sealed record ResponseModel(
    int Status,
    string ContentKind,
    int LineCount,
    int WordCount,
    int ByteLength,
    string StructureHash,
    int ReflectionCount)
{
    public const string AttrStatus = "status";
    public const string AttrKind = "content kind";
    public const string AttrStructure = "structure";
    public const string AttrLines = "line count";
    public const string AttrWords = "word count";
    public const string AttrLength = "length";
    public const string AttrReflection = "reflection count";

    private static readonly Regex TagRx = new(@"<\s*/?\s*([a-zA-Z][a-zA-Z0-9-]*)", RegexOptions.Compiled);
    private static readonly Regex WordRx = new(@"\S+", RegexOptions.Compiled);

    /// <summary>Builds the model. Every <paramref name="strip"/> value (original input, payload) is removed from the body first and counted as reflection.</summary>
    public static ResponseModel Build(int status, string? contentType, string? body, params string?[] strip)
    {
        var text = body ?? "";
        if (ResponseBodySecurityHeuristics.BodySuggestsNextJsRscFlight(text))
            text = ResponseBodySecurityHeuristics.StripFrameworkNoiseForSecurityEvidence(text);

        var reflections = 0;
        foreach (var s in strip)
        {
            if (string.IsNullOrEmpty(s) || s.Length < 3) continue;
            var count = CountOccurrences(text, s);
            if (count == 0) continue;
            reflections += count;
            text = text.Replace(s, "", StringComparison.Ordinal);
        }

        var kind = KindOf(status, contentType, text);
        var lines = text.Length == 0 ? 0 : text.Count(c => c == '\n') + 1;
        var words = WordRx.Matches(text).Count;
        return new ResponseModel(status, kind, lines, words, Encoding.UTF8.GetByteCount(text),
            StructureOf(kind, text), reflections);
    }

    private static int CountOccurrences(string text, string needle)
    {
        var count = 0;
        var idx = 0;
        while ((idx = text.IndexOf(needle, idx, StringComparison.Ordinal)) >= 0)
        {
            count++;
            idx += needle.Length;
        }
        return count;
    }

    private static string KindOf(int status, string? contentType, string body)
    {
        if (status is >= 300 and < 400) return "redirect";
        var ct = contentType ?? "";
        if (ct.Contains("json", StringComparison.OrdinalIgnoreCase)) return "json";
        if (ct.Contains("html", StringComparison.OrdinalIgnoreCase)) return "html";
        if (ct.StartsWith("text/", StringComparison.OrdinalIgnoreCase)) return "text";
        var t = body.TrimStart();
        if (t.StartsWith('{') || t.StartsWith('[')) return "json";
        if (t.StartsWith('<')) return "html";
        return body.Contains('\0') ? "binary" : "text";
    }

    private static string StructureOf(string kind, string body)
    {
        string skeleton;
        if (kind == "json")
        {
            try
            {
                using var doc = JsonDocument.Parse(body);
                var sb = new StringBuilder();
                JsonSkeleton(doc.RootElement, sb, 0);
                skeleton = sb.ToString();
            }
            catch (JsonException)
            {
                skeleton = "json-invalid";
            }
        }
        else if (kind == "html")
        {
            skeleton = string.Join(' ', TagRx.Matches(body).Select(m => m.Groups[1].Value.ToLowerInvariant()));
        }
        else
        {
            skeleton = "";
        }

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(skeleton)))[..12];
    }

    private static void JsonSkeleton(JsonElement el, StringBuilder sb, int depth)
    {
        if (depth > 6) { sb.Append('~'); return; }
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                sb.Append('{');
                foreach (var p in el.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    sb.Append(p.Name).Append(':');
                    JsonSkeleton(p.Value, sb, depth + 1);
                    sb.Append(',');
                }
                sb.Append('}');
                break;
            case JsonValueKind.Array:
                // Array length is data, not shape; only the first element's shape counts.
                sb.Append('[');
                using (var e = el.EnumerateArray().GetEnumerator())
                {
                    if (e.MoveNext()) JsonSkeleton(e.Current, sb, depth + 1);
                }
                sb.Append(']');
                break;
            default:
                sb.Append(el.ValueKind.ToString()[0]);
                break;
        }
    }
}
