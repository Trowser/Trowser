namespace Trowser.Security.ActiveScan;

/// <summary>One endpoint in the active-scan plan: why it was picked (or not).</summary>
public sealed class ActiveScanPlanEntry
{
    public string Endpoint { get; init; } = "";
    public string Methods { get; init; } = "";
    public int Score { get; init; }
    public List<string> Reasons { get; init; } = [];
    public bool Selected { get; set; }
    public string? SkipReason { get; set; }
}

/// <summary>
/// Picks the endpoints worth an active scan's time: ranks by value (login, search, injectable parameter
/// names, object ids, authenticated data, writes), drops near-duplicates (same method, path template and
/// parameter names), applies path scope, and keeps the top N. The plan is returned so the report can say
/// what was tested and what was left out.
/// </summary>
public static class ActiveScanEndpointPlan
{
    private static readonly string[] LowValuePathHints =
    [
        "/health", "/healthz", "/status", "/metrics", "/ping", "/ready", "/live", "/version",
        "/favicon", "/robots.txt", "/sitemap", "/manifest", "/static/", "/assets/", "/fonts/", "/i18n/",
        "/analytics", "/telemetry", "/collect", "/beacon", "/log", "/logs/client"
    ];

    private static readonly string[] StaticExtensions =
        [".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp"];

    public sealed record PlanResult(List<AttackSurfaceEndpoint> Selected, List<ActiveScanPlanEntry> Entries);

    /// <param name="endpoints">Candidate endpoints (noise already removed).</param>
    /// <param name="maxEndpoints">Cap on selected endpoints; 0 = no cap (rank and dedupe only).</param>
    /// <param name="includePaths">Only these path globs (empty = all).</param>
    /// <param name="excludePaths">Skip these path globs.</param>
    public static PlanResult Build(
        IReadOnlyList<AttackSurfaceEndpoint> endpoints,
        int maxEndpoints,
        IReadOnlyList<string>? includePaths = null,
        IReadOnlyList<string>? excludePaths = null)
    {
        var scored = endpoints
            .Select((ep, i) => (Ep: ep, Index: i, Entry: Score(ep)))
            .OrderByDescending(x => x.Entry.Score)
            .ThenBy(x => x.Index)
            .ToList();

        var selected = new List<AttackSurfaceEndpoint>();
        var entries = new List<ActiveScanPlanEntry>();
        var seen = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hasScope = includePaths is { Count: > 0 } || excludePaths is { Count: > 0 };

        foreach (var (ep, _, entry) in scored)
        {
            entries.Add(entry);
            var display = entry.Endpoint;
            if (hasScope && !SecurityPathExclusion.IsPathAllowed(display, includePaths, excludePaths, null, excludeLogout: true))
            {
                entry.SkipReason = "outside scope (scope / skipPaths)";
                continue;
            }
            var key = DedupeKey(ep);
            if (seen.TryGetValue(key, out var first))
            {
                entry.SkipReason = $"same shape as {first}";
                continue;
            }
            seen[key] = display;
            if (maxEndpoints > 0 && selected.Count >= maxEndpoints)
            {
                entry.SkipReason = $"below the top {maxEndpoints} (raise maxEndpoints)";
                continue;
            }
            entry.Selected = true;
            selected.Add(ep);
        }

        return new PlanResult(selected, entries);
    }

    /// <summary>Methods + path template (ids replaced) + sorted parameter names.</summary>
    internal static string DedupeKey(AttackSurfaceEndpoint ep)
    {
        var methods = string.Join(",", ep.Methods.Select(m => m.ToUpperInvariant()).OrderBy(m => m, StringComparer.Ordinal));
        var path = ActiveScanPolicy.EndpointTemplate(string.IsNullOrEmpty(ep.UrlTemplate) ? ep.Url : ep.UrlTemplate)
            .Replace("%7b", "{").Replace("%7d", "}");
        var parms = ep.Parameters.Query.Concat(ep.Parameters.Body)
            .Select(p => p.ToLowerInvariant()).Distinct().OrderBy(p => p, StringComparer.Ordinal);
        return $"{methods}|{path}|{string.Join(",", parms)}";
    }

    internal static ActiveScanPlanEntry Score(AttackSurfaceEndpoint ep)
    {
        var reasons = new List<string>();
        var score = 0;
        var path = (string.IsNullOrEmpty(ep.UrlTemplate) ? ep.Url : ep.UrlTemplate) ?? "";
        var lower = path.ToLowerInvariant();
        var pathOnly = lower.Split('?', '#')[0];

        switch (ep.TestPriority)
        {
            case "critical": score += 8; reasons.Add("critical priority"); break;
            case "high": score += 6; reasons.Add("high priority"); break;
            case "medium": score += 3; break;
        }

        if (InjectionParamClassifier.IsLoginEndpoint(path))
        {
            score += 8;
            reasons.Add("login");
        }
        if (pathOnly.Contains("search") || pathOnly.Contains("/find") || pathOnly.Contains("query") || pathOnly.Contains("filter"))
        {
            score += 5;
            reasons.Add("search");
        }

        var parms = ep.Parameters.Query.Concat(ep.Parameters.Body).ToList();
        var injectable = parms.Select(p => Math.Max(InjectionParamClassifier.SqliLikelihoodScore(p),
            InjectionParamClassifier.XssLikelihoodScore(p))).DefaultIfEmpty(0).Max();
        if (injectable >= 2)
        {
            score += 2 * injectable;
            reasons.Add("injectable-looking parameter");
        }
        if (parms.Count > 0)
        {
            score += Math.Min(parms.Count, 4);
            reasons.Add($"{parms.Count} parameter(s)");
        }
        if (ep.Parameters.Headers.Count > 0)
            score += 1;

        if (ep.Parameters.Path.Count > 0 || pathOnly.Contains('{') || pathOnly.Contains("%7b"))
        {
            score += 3;
            reasons.Add("object id in path");
        }
        if (ep.Auth.Required)
        {
            score += 3;
            reasons.Add("authenticated");
        }
        if (ep.Methods.Contains("POST") || ep.Methods.Contains("PUT") || ep.Methods.Contains("PATCH"))
        {
            score += 2;
            reasons.Add("writes data");
        }

        if (StaticExtensions.Any(x => pathOnly.EndsWith(x, StringComparison.Ordinal))
            || LowValuePathHints.Any(h => pathOnly.Contains(h, StringComparison.Ordinal)))
        {
            score -= 10;
            reasons.Add("low value (static, health or telemetry)");
        }
        if (parms.Count == 0 && ep.Parameters.Path.Count == 0 && ep.Parameters.Headers.Count == 0 && !pathOnly.Contains('{'))
        {
            score -= 3;
            reasons.Add("no inputs");
        }

        return new ActiveScanPlanEntry
        {
            Endpoint = AttackSurfaceMapper.FormatDisplayUrl(ep),
            Methods = string.Join(",", ep.Methods.OrderBy(m => m, StringComparer.OrdinalIgnoreCase)),
            Score = score,
            Reasons = reasons
        };
    }
}
