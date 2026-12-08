using System.Text.Json;
using Trowser.Api;

namespace Trowser.Layout;

internal static class LayoutOptionsParser
{
    private static readonly HashSet<string> Known = new(StringComparer.Ordinal)
    {
        "passes", "pass", "scrollScreens", "hitTest", "focusCheck", "evidence", "maxEvidence",
        // routing / transport fields accepted on every request
        "tabIndex", "urlMatch", "verbose"
    };

    /// <summary>Reads REST/MCP options. Throws <see cref="InvalidOperationException"/> (HTTP 400) on bad input.</summary>
    public static LayoutOptions FromJsonBody(JsonBody body, string? screenshotDir, Func<string, string, Task>? attachEvidence)
    {
        var root = body.RootElement;
        if (root.ValueKind == JsonValueKind.Object)
        {
            var unknown = root.EnumerateObject().Select(p => p.Name).Where(n => !Known.Contains(n)).ToList();
            if (unknown.Count > 0)
                throw new InvalidOperationException(
                    $"Unknown layout option{(unknown.Count > 1 ? "s" : "")}: {string.Join(", ", unknown)}. " +
                    "Valid: passes, scrollScreens, hitTest, focusCheck, evidence, maxEvidence.");
        }

        var passes = ReadPasses(root);
        try
        {
            LayoutPasses.Parse(passes);
        }
        catch (ArgumentException ex)
        {
            throw new InvalidOperationException(ex.Message);
        }

        var scroll = body.GetInt("scrollScreens", 2);
        if (scroll is < 0 or > 20)
            throw new InvalidOperationException("scrollScreens must be between 0 and 20.");
        var maxEvidence = body.GetInt("maxEvidence", 10);
        if (maxEvidence is < 1 or > 50)
            throw new InvalidOperationException("maxEvidence must be between 1 and 50.");
        var evidence = body.GetBool("evidence", false);

        return new LayoutOptions
        {
            Passes = passes,
            ScrollScreens = scroll,
            HitTest = body.GetBool("hitTest", true),
            FocusCheck = body.GetBool("focusCheck", true),
            Evidence = evidence,
            MaxEvidence = maxEvidence,
            EvidenceDirectory = evidence ? screenshotDir : null,
            AttachEvidenceAsync = evidence ? attachEvidence : null
        };
    }

    public static LayoutOptions FromToolArgs(JsonElement args, string? screenshotDir, Func<string, string, Task>? attachEvidence) =>
        FromJsonBody(JsonBody.FromToolArguments(args), screenshotDir, attachEvidence);

    /// <summary>passes may be an array or a comma-separated string; pass is a single-name shorthand.</summary>
    private static List<string> ReadPasses(JsonElement root)
    {
        var list = new List<string>();
        if (root.ValueKind != JsonValueKind.Object)
            return ["current"];
        foreach (var name in new[] { "passes", "pass" })
        {
            if (!root.TryGetProperty(name, out var el))
                continue;
            switch (el.ValueKind)
            {
                case JsonValueKind.Array:
                    foreach (var item in el.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.String)
                            throw new InvalidOperationException($"{name} must contain pass names (strings).");
                        list.Add(item.GetString()!);
                    }
                    break;
                case JsonValueKind.String:
                    list.AddRange(el.GetString()!.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
                    break;
                case JsonValueKind.Null:
                    break;
                default:
                    throw new InvalidOperationException($"{name} must be an array of pass names or a comma-separated string.");
            }
        }
        list = list.Where(s => !string.IsNullOrWhiteSpace(s)).ToList();
        return list.Count > 0 ? list : ["current"];
    }
}
