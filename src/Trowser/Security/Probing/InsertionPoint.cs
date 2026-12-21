using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Trowser.Security.Probing;

public enum InsertionKind { Query, Form, JsonPath, PathSegment, Header, Cookie }

public enum ValueShape { Empty, Integer, Decimal, Guid, Email, Url, Free }

/// <summary>
/// One place a payload can go, with the value the application really sent there. Names: <c>q</c> (query/form),
/// <c>filter.q</c> or <c>items[0].id</c> (JSON path), <c>orders/{id}</c> (path segment), header name.
/// </summary>
public sealed record InsertionPoint(InsertionKind Kind, string Name, string? OriginalValue, ValueShape Shape)
{
    private static readonly Regex GuidRx = new(@"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static ValueShape ShapeOf(string? value)
    {
        if (string.IsNullOrEmpty(value)) return ValueShape.Empty;
        if (long.TryParse(value, System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out _))
            return ValueShape.Integer;
        if (double.TryParse(value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _))
            return ValueShape.Decimal;
        if (GuidRx.IsMatch(value)) return ValueShape.Guid;
        if (value.Contains('@') && value.IndexOf('@') > 0 && value.Contains('.')) return ValueShape.Email;
        if (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return ValueShape.Url;
        return ValueShape.Free;
    }

    /// <summary>The field name a classifier should see: <c>filter.q</c> → <c>q</c>, <c>orders/{id}</c> → <c>id</c>.</summary>
    public static string LeafName(string name)
    {
        if (string.IsNullOrEmpty(name)) return name;
        var n = name;
        var slash = n.LastIndexOf('/');
        if (slash >= 0) n = n[(slash + 1)..].Trim('{', '}');
        var dot = n.LastIndexOf('.');
        if (dot >= 0 && dot < n.Length - 1) n = n[(dot + 1)..];
        var bracket = n.IndexOf('[');
        if (bracket > 0) n = n[..bracket];
        return n;
    }
}

/// <summary>Leaves of a JSON request body that can carry a payload: strings and numbers, nested objects included.</summary>
public static class JsonInsertionPoints
{
    public sealed record Leaf(string Path, string Value, bool Numeric, int Depth);

    /// <summary>
    /// Strings first, then numbers; shallower before deeper. Arrays contribute their first element only.
    /// </summary>
    public static List<Leaf> Enumerate(string? json, int maxDepth = 4, int maxLeaves = 40)
    {
        var leaves = new List<Leaf>();
        if (string.IsNullOrWhiteSpace(json)) return leaves;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return leaves;
            Walk(doc.RootElement, "", 0, maxDepth, leaves, maxLeaves);
        }
        catch (JsonException)
        {
            return leaves;
        }
        return leaves.OrderBy(l => l.Numeric).ThenBy(l => l.Depth).ToList();
    }

    private static void Walk(JsonElement el, string prefix, int depth, int maxDepth, List<Leaf> leaves, int maxLeaves)
    {
        if (leaves.Count >= maxLeaves || depth > maxDepth) return;
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var p in el.EnumerateObject())
                {
                    if (p.Name.Length == 0 || p.Name.Contains('.') || p.Name.Contains('[')) continue;
                    Walk(p.Value, prefix.Length == 0 ? p.Name : $"{prefix}.{p.Name}", depth + 1, maxDepth, leaves, maxLeaves);
                }
                break;
            case JsonValueKind.Array:
                if (prefix.Length > 0 && el.GetArrayLength() > 0)
                    Walk(el[0], $"{prefix}[0]", depth, maxDepth, leaves, maxLeaves);
                break;
            case JsonValueKind.String:
                if (prefix.Length > 0 && leaves.Count < maxLeaves)
                    leaves.Add(new Leaf(prefix, el.GetString() ?? "", false, depth));
                break;
            case JsonValueKind.Number:
                if (prefix.Length > 0 && leaves.Count < maxLeaves)
                    leaves.Add(new Leaf(prefix, el.GetRawText(), true, depth));
                break;
        }
    }

    /// <summary>
    /// The body with the leaf at <paramref name="path"/> replaced by the string <paramref name="marker"/>.
    /// A number becomes a string: payloads are text, and loosely typed back ends coerce it back.
    /// Null when the path is not in the body.
    /// </summary>
    public static string? WithMarker(string json, string path, string marker = "§sqli§")
    {
        JsonNode? root;
        try { root = JsonNode.Parse(json); }
        catch (JsonException) { return null; }
        if (root is not JsonObject) return null;

        JsonNode? parent = null;
        object? key = null;
        var node = root;
        foreach (var (name, index) in Segments(path))
        {
            if (node is not JsonObject obj || !obj.TryGetPropertyValue(name, out var child) || child == null) return null;
            parent = obj;
            key = name;
            node = child;
            if (index is { } i)
            {
                if (node is not JsonArray arr || arr.Count <= i || arr[i] == null) return null;
                parent = arr;
                key = i;
                node = arr[i];
            }
        }

        if (node is not JsonValue) return null;
        switch (parent)
        {
            case JsonObject o when key is string k: o[k] = marker; break;
            case JsonArray a when key is int idx: a[idx] = marker; break;
            default: return null;
        }
        return root.ToJsonString(new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
    }

    private static IEnumerable<(string Name, int? Index)> Segments(string path)
    {
        foreach (var part in path.Split('.'))
        {
            var b = part.IndexOf('[');
            if (b > 0 && part.EndsWith(']') && int.TryParse(part[(b + 1)..^1], out var i))
                yield return (part[..b], i);
            else
                yield return (part, null);
        }
    }
}

/// <summary>Path segments that carry a record identifier (number or GUID) and can take a payload.</summary>
public static class PathInsertionPoints
{
    private static readonly Regex IdSegment = new(
        @"^(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public sealed record Segment(string Name, string Value, string UrlTemplate);

    /// <summary>
    /// Every id-shaped segment of <paramref name="url"/>, each as a URL template with that segment replaced by
    /// <paramref name="marker"/> (query string kept). Named after the segment before it: <c>/orders/42</c> → <c>orders/{id}</c>.
    /// </summary>
    public static List<Segment> Enumerate(string url, string marker = "§sqli§")
    {
        var list = new List<Segment>();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return list;
        var parts = uri.AbsolutePath.Split('/');
        for (var i = 1; i < parts.Length; i++)
        {
            if (!IdSegment.IsMatch(parts[i])) continue;
            var copy = (string[])parts.Clone();
            copy[i] = marker;
            var prev = i > 1 && parts[i - 1].Length > 0 ? parts[i - 1] : "path";
            list.Add(new Segment($"{prev}/{{id}}", parts[i], uri.GetLeftPart(UriPartial.Authority) + string.Join('/', copy) + uri.Query));
        }
        return list;
    }
}
