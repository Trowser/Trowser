using Trowser.Automation;
using Trowser.Security.Probing;
using Trowser.Security.Sse;
using Trowser.Security.WebSocket;

namespace Trowser.Security.ActiveScan;

/// <summary>One trigger-gated check: the traffic signal it waits for and whether the scan saw it.</summary>
public sealed class ActiveScanTrigger
{
    public string Check { get; set; } = "";
    public string Signal { get; set; } = "";
    public bool Fired { get; set; }
}

/// <summary>
/// Scanners that only make sense when the traffic shows something to attack (a 403, a GraphQL endpoint, a WebSocket).
/// Each has a trigger; with no trigger the check is listed in <c>triggers</c> as not fired and costs no requests.
/// All of them target URLs seen in the traffic, never guessed paths.
/// </summary>
internal static class ActiveScanIntakeChecks
{
    internal static readonly string[] Names =
    [
        "trusted-header-bypass", "cookie-prefix-bypass", "forced-error", "xssi", "cors", "graphql", "websocket", "sse",
        "http-methods", "missing-parameter", "swaggering"
    ];

    /// <summary>Intake checks that change server state; they need AllowWrites and run at thorough depth only.</summary>
    internal static readonly Dictionary<string, string> WriteDescriptions = new(StringComparer.OrdinalIgnoreCase)
    {
        ["missing-parameter"] = "replays JSON POST bodies with a field removed",
        ["swaggering"] = "sends requests built from the API's OpenAPI document"
    };

    private static readonly Dictionary<string, string> Signals = new(StringComparer.OrdinalIgnoreCase)
    {
        ["trusted-header-bypass"] = "a 401 or 403 response in traffic",
        ["cookie-prefix-bypass"] = "a __Host- or __Secure- cookie set in traffic",
        ["forced-error"] = "a POST, PUT or PATCH request in traffic",
        ["xssi"] = "a JSONP callback parameter, or a JSON/script response that carried credentials",
        ["cors"] = "a cross-origin-capable XHR or fetch call in traffic",
        ["graphql"] = "a /graphql URL or GraphQL content type in traffic",
        ["websocket"] = "a WebSocket connection",
        ["sse"] = "a text/event-stream response",
        ["http-methods"] = "a page (document) response in traffic",
        ["missing-parameter"] = "a JSON POST request in traffic",
        ["swaggering"] = "an OpenAPI or Swagger document in traffic",
    };

    /// <summary>Checks Active Scan leaves out on purpose, with what to use instead.</summary>
    internal static readonly (string Check, string Why, string Instead)[] NotAttempted =
    [
        ("rate-limit / body-size / ReDoS / race", "availability or state risk", "run the matching quicktest or playbook on a test system"),
        ("cache poisoning / pollution", "can poison a shared cache", "use the cache quicktest against a staging host"),
        ("request smuggling", "can desync a shared connection", "use the smuggling quicktest on a test system"),
        ("XS-Leaks and second-identity checks", "need a second logged-in user", "run 4 Bola Across Sessions or the authz shadow"),
        ("auth lifecycle (reset, lockout, MFA)", "changes account state", "use the auth-lifecycle playbook"),
        ("Nuclei, WAF bypass, LLM red team", "different engines with their own scope", "run them from their own tools"),
    ];

    internal static List<NetworkEntry> Scoped(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options)
    {
        var all = ctx.Network.Entries.Where(e => !e.IsTrowserGenerated).ToList();
        var scopeHost = SecurityHostScope.ResolveScopeHost(options.Host, all.FirstOrDefault(e => e.ResourceType == "Document")?.Url);
        return all.Where(e => SecurityHostScope.EntryInScope(e, options.Host, scopeHost, excludeThirdParty: true)
                              && !SecurityHostScope.IsOutsideApplicationScope(e.Host, scopeHost)
                              && SecurityPathExclusion.IsPathAllowed(e.Url, options.IncludePaths, options.ExcludePaths, null, excludeLogout: true))
            .ToList();
    }

    private static bool IsXhr(NetworkEntry e) =>
        e.ResourceType.Equals("XHR", StringComparison.OrdinalIgnoreCase) || e.ResourceType.Equals("Fetch", StringComparison.OrdinalIgnoreCase);

    private static bool IsGraphql(NetworkEntry e) =>
        e.Url.Contains("/graphql", StringComparison.OrdinalIgnoreCase)
        || e.ContentType.Contains("graphql", StringComparison.OrdinalIgnoreCase);

    private static readonly System.Text.RegularExpressions.Regex JsonpParam = new(
        @"[?&](callback|jsonp|cb)=", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Compiled);

    private static readonly System.Text.RegularExpressions.Regex SpecUrl = new(
        @"(?i)(openapi|swagger)[^/?]*\.(json|ya?ml)|/v\d/api-docs|/api-docs/?$", System.Text.RegularExpressions.RegexOptions.Compiled);

    private static bool Matches(string check, NetworkEntry e, AutomationContext ctx) => check switch
    {
        "trusted-header-bypass" => e.StatusCode is 401 or 403 && e.Method.Equals("GET", StringComparison.OrdinalIgnoreCase),
        "cookie-prefix-bypass" => e.ResponseHeaders.Any(h => h.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase)
            && (h.Value.Contains("__Host-", StringComparison.Ordinal) || h.Value.Contains("__Secure-", StringComparison.Ordinal))),
        "forced-error" => e.Method is "POST" or "PUT" or "PATCH",
        "xssi" => e.Method.Equals("GET", StringComparison.OrdinalIgnoreCase)
                  && (JsonpParam.IsMatch(e.Url)
                      || (ActiveScanExtraChecks.SentCredentials(e)
                          && (e.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase)
                              || e.ContentType.Contains("javascript", StringComparison.OrdinalIgnoreCase)))),
        "cors" => IsXhr(e) && e.StatusCode is >= 200 and < 400,
        "graphql" => IsGraphql(e),
        "sse" => e.IsEventStream,
        "http-methods" => e.ResourceType.Equals("Document", StringComparison.OrdinalIgnoreCase),
        "missing-parameter" => e.Method.Equals("POST", StringComparison.OrdinalIgnoreCase)
                               && e.RequestHeaders.Any(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)
                                                            && h.Value.Contains("json", StringComparison.OrdinalIgnoreCase))
                               && !string.IsNullOrEmpty(e.RequestBody),
        "swaggering" => e.StatusCode is >= 200 and < 300
                        && (SpecUrl.IsMatch(e.Url)
                            || (e.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase)
                                && e.ResponseBody is { Length: > 0 } b && (b.Contains("\"openapi\"", StringComparison.Ordinal) || b.Contains("\"swagger\"", StringComparison.Ordinal)))),
        _ => false
    };

    /// <summary>Evaluate the check's trigger, record it on the result, and note a skip when it did not fire.</summary>
    internal static bool TriggerFired(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, string check)
    {
        var fired = check == "websocket"
            ? ctx.ActiveTab.WebSocket.GetConnections().Count > 0 || Scoped(ctx, options).Any(e => e.Url.StartsWith("ws", StringComparison.OrdinalIgnoreCase))
            : Scoped(ctx, options).Any(e => Matches(check, e, ctx));
        var signal = Signals[check];
        result.Triggers.Add(new ActiveScanTrigger { Check = check, Signal = signal, Fired = fired });
        if (!fired)
            result.ScannersSkipped.Add($"{check} (trigger not seen: {signal})");
        return fired;
    }

    private static string Sev(string? s) => (s ?? "info").ToLowerInvariant() switch
    {
        "critical" or "high" or "medium" or "low" => s!.ToLowerInvariant(),
        _ => "info"
    };

    private static int Rank(string? s) => Sev(s) switch { "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => 0 };

    private static void Add(AutoScanPipeline.AutoScanResult result, string scanner, string severity, string endpoint,
        string method, string title, string detail, string? evidence = null)
    {
        if (result.Findings.Any(f => f.Scanner == scanner && f.Endpoint == endpoint && f.Title == title)) return;
        result.Findings.Add(new AutoScanPipeline.AutoScanFinding
        {
            Scanner = scanner,
            Severity = Sev(severity),
            Endpoint = endpoint,
            Method = method,
            Title = title,
            Detail = detail,
            Evidence = evidence
        });
    }

    private static List<string> Urls(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options, string check, int max)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var urls = new List<string>();
        foreach (var e in Scoped(ctx, options).Where(e => Matches(check, e, ctx)).OrderByDescending(e => e.Timestamp))
        {
            if (urls.Count >= max) break;
            if (seen.Add(ActiveScanPolicy.EndpointTemplate(e.Url))) urls.Add(e.Url);
        }
        return urls;
    }

    internal static async Task RunAsync(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, string check, CancellationToken ct)
    {
        if (WriteDescriptions.TryGetValue(check, out var writes) && !options.AllowWrites)
        {
            result.ScannersSkipped.Add($"{check} (needs allowWrites: it {writes})");
            return;
        }
        result.ScannersRun.Add(check);
        try
        {
            switch (check)
            {
                case "trusted-header-bypass": await RunTrustedHeader(ctx, options, result, ct); break;
                case "cookie-prefix-bypass": await RunCookiePrefix(ctx, options, result, ct); break;
                case "forced-error": await RunForcedError(ctx, options, result, ct); break;
                case "xssi": await RunXssi(ctx, options, result, ct); break;
                case "cors": await RunCors(ctx, options, result, ct); break;
                case "graphql": await RunGraphql(ctx, options, result, ct); break;
                case "websocket": await RunWebSocket(ctx, options, result, ct); break;
                case "sse": await RunSse(ctx, result); break;
                case "http-methods": await RunHttpMethods(ctx, options, result, ct); break;
                case "missing-parameter": await RunMissingParameter(ctx, options, result, ct); break;
                case "swaggering": await RunSwaggering(ctx, options, result, ct); break;
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (ProbeGateRefusedException) { }
        catch (Exception ex)
        {
            result.Errors.Add($"{check}: {ex.Message}");
            result.ScannersSkipped.Add($"{check} (error)");
        }
    }

    private static async Task RunTrustedHeader(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        var res = await TrustedHeaderBypassChecker.RunAsync(ctx, new TrustedHeaderBypassChecker.BypassOptions
        {
            Urls = Urls(ctx, options, "trusted-header-bypass", 8),
            MaxTargets = 8,
            TimeoutMs = options.TimeoutMs,
            DiscoverFromAttackSurface = false,
            DiscoverFromDiscoverResults = false,
            RegisterChainFindings = false
        }, ct);
        foreach (var f in res.Findings)
            Add(result, "trusted-header-bypass", f.Severity, f.Url, "GET", f.Title,
                $"{f.Detail} Headers: {f.HeaderSet}. Status {f.BaselineStatus} became {f.BypassStatus}.", f.BodySnippet);
    }

    private static async Task RunCookiePrefix(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        var res = await CookiePrefixBypassChecker.RunAsync(ctx, new CookiePrefixBypassChecker.BypassOptions
        {
            TimeoutMs = options.TimeoutMs,
            RegisterChainFindings = false
        }, ct);
        foreach (var f in res.Findings)
            Add(result, "cookie-prefix-bypass", f.Severity, f.Url, "GET", f.Title, f.Detail);
    }

    private static async Task RunForcedError(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        var res = await ForcedErrorScanner.RunAsync(ctx, new ForcedErrorScanner.ScanOptions
        {
            Urls = Urls(ctx, options, "forced-error", 12),
            MaxEndpoints = 12,
            TimeoutMs = options.TimeoutMs,
            IncludeNetworkDiscovery = false
        }, ct);
        foreach (var f in res.Findings.Where(f => Rank(f.Severity) >= 1))
            Add(result, "forced-error", f.Severity, f.Url, f.Method, f.Title, f.Detail, f.BodySnippet);
    }

    private static async Task RunXssi(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        var res = await new XssiScanProbe(ctx).RunAsync(new XssiScanProbe.XssiOptions
        {
            Urls = Urls(ctx, options, "xssi", 12),
            MaxUrls = 12,
            TimeoutMs = options.TimeoutMs,
            IncludeNetworkLog = false
        }, ct);
        foreach (var f in res.Findings)
            Add(result, "xssi", f.Severity, f.Endpoint ?? "", f.Method ?? "GET", f.Title, f.ProofHint ?? f.Category, f.Evidence);
    }

    private static async Task RunCors(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        var pageUrl = await ctx.GetCurrentUrl();
        if (!Uri.TryCreate(pageUrl, UriKind.Absolute, out var pageUri))
            throw new InvalidOperationException("Navigate to a page before running the CORS check.");
        var sweep = new CorsSweep.SweepOptions { TimeoutMs = options.TimeoutMs, IncludeBrowserCookies = true, GetOnly = true };
        foreach (var url in Urls(ctx, options, "cors", 14))
        {
            if (!ProbeBudgetLeft(options)) break;
            var (findings, _) = await CorsSweep.ProbeUrlAsync(ctx, url, pageUri, sweep, ct);
            foreach (var f in findings.Where(f => f.Severity.HasValue))
            {
                var credentialed = f.Reflected && f.AllowCredentials;
                Add(result, "cors", f.Severity!.Value.ToString(), url, "GET",
                    credentialed ? "CORS reflects any origin with credentials" : f.Reflected ? "CORS reflects any origin" : "CORS wildcard origin",
                    f.Description ?? "", $"Origin: {f.Origin}; Allow-Origin: {f.AllowOrigin}; Allow-Credentials: {f.AllowCredentials}");
            }
        }
    }

    private static async Task RunGraphql(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        var url = Scoped(ctx, options).Where(IsGraphql).OrderByDescending(e => e.Timestamp).Select(e => e.Url).FirstOrDefault();
        if (url == null) return;
        var endpoint = url.Split('?')[0];
        // The analyzer has its own HttpClient, so charge its handful of requests to the gate here.
        for (var i = 0; i < 6; i++)
            await ctx.AdmitProbeAsync("POST", endpoint, options.TimeoutMs, ct);
        var res = await GraphqlAnalyzer.RunAsync(ctx, new GraphqlAnalyzer.GraphqlOptions
        {
            Url = endpoint,
            AutoDetect = false,
            TimeoutMs = options.TimeoutMs * 3,
            SkipAmplification = true,
            SkipDepthProbe = true,
            SkipLimitProbe = true
        }, ct);
        foreach (var f in res.Findings.Where(f => Rank(f.Severity) >= 1))
            Add(result, "graphql", f.Severity, endpoint, "POST", f.Title, f.Description);
    }

    private static async Task RunWebSocket(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        var manager = ctx.ActiveTab.WebSocket;
        var urls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var conn in manager.GetConnections())
        {
            var audit = WebSocketAuditor.Audit(conn, manager);
            foreach (var f in audit.Findings.Where(f => Rank(f.Severity) >= 1))
                Add(result, "websocket", f.Severity, conn.Url, "GET", f.Title, f.Detail, f.Evidence);
            urls.Add(conn.Url);
        }

        // Handshake from a foreign Origin with the session cookies: one raw request per distinct socket URL.
        foreach (var wsUrl in urls.Take(3))
        {
            if (!ProbeBudgetLeft(options)) break;
            if (!Uri.TryCreate(wsUrl, UriKind.Absolute, out var u)) continue;
            var httpUrl = (u.Scheme == "wss" ? "https://" : "http://") + u.Authority + u.PathAndQuery;
            var cookieHeader = await ctx.GetCookieHeaderForUrl(httpUrl);
            if (string.IsNullOrWhiteSpace(cookieHeader)) continue;
            var cookies = cookieHeader.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .Select(p => p.Split('=', 2)).Where(p => p.Length == 2)
                .GroupBy(p => p[0]).ToDictionary(g => g.Key, g => g.First()[1]);
            await ctx.AdmitProbeAsync("GET", httpUrl, options.TimeoutMs, ct);
            var r = await CswshTester.TestAsync(new CswshTester.CswshOptions
            {
                TargetUrl = wsUrl,
                Cookies = cookies,
                MonitorMs = 1500,
                TimeoutMs = options.TimeoutMs
            }, ct);
            if (r.Vulnerable)
                Add(result, "websocket", Rank(r.Severity) >= 2 ? r.Severity : "high", wsUrl, "GET",
                    "Cross-site WebSocket hijacking: handshake accepted from a foreign Origin", r.Detail, r.Evidence);
        }
    }

    private static async Task RunSse(AutomationContext ctx, AutoScanPipeline.AutoScanResult result)
    {
        await ctx.RefreshOpenSseCaptureFromCdpAsync();
        var audit = SseAuditor.AuditPassive(ctx, ctx.ActiveTab.Sse, new SseAuditor.AuditOptions());
        foreach (var f in audit.Findings.Where(f => Rank(f.Severity) >= 1))
            Add(result, "sse", f.Severity, f.Url ?? "", "GET", f.Title, f.Detail, f.Evidence);
    }

    private static async Task RunHttpMethods(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        foreach (var url in Urls(ctx, options, "http-methods", 3))
        {
            if (!ProbeBudgetLeft(options)) break;
            // Own HttpClient: charge the four read-only methods to the gate.
            foreach (var m in HttpMethodsSecurityProbe.ReadOnlyMethods)
                await ctx.AdmitProbeAsync(m, url, options.TimeoutMs, ct);
            var res = await HttpMethodsSecurityProbe.RunAsync(url, TimeSpan.FromMilliseconds(options.TimeoutMs), HttpMethodsSecurityProbe.ReadOnlyMethods);
            foreach (var issue in res.SecurityIssues)
                Add(result, "http-methods", "low", url, "GET", "Risky HTTP method behaviour", issue);
        }
    }

    private static async Task RunMissingParameter(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        MissingParameterScanProbe.ScanResult res;
        try
        {
            res = await ctx.RunMissingParameterScan(new MissingParameterScanProbe.ScanOptions
            {
                Urls = Urls(ctx, options, "missing-parameter", 8),
                MaxEndpoints = 8,
                TimeoutMs = options.TimeoutMs,
                RegisterChainFindings = false
            }, ct);
        }
        catch (InvalidOperationException) { return; }
        foreach (var f in res.Findings.Where(f => Rank(f.Severity) >= 1))
            Add(result, "missing-parameter", f.Severity, f.Url, f.Method, f.Title, f.Detail, f.BodySnippet);
    }

    private static async Task RunSwaggering(AutomationContext ctx, AutoScanPipeline.AutoScanOptions options,
        AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        var res = await ctx.RunSwaggering(new SwaggeringOrchestrator.SwaggeringOptions
        {
            SafetyMode = Orchestration.SafetyMode.Active,
            Depth = SwaggeringDepthProfile.Quick,
            SpecUrls = Urls(ctx, options, "swaggering", 3),
            IncludeSpecsFromNetwork = true,
            IncludeOpenApiProbes = false,
            IncludeCostlySpecLimits = false,
            TimeoutMs = options.TimeoutMs,
            RegisterChainFindings = false
        }, ct);
        foreach (var f in res.Findings.Where(f => Rank(f.Severity) >= 1))
            Add(result, "swaggering", f.Severity, f.Url, f.Method, f.Title, f.Detail, f.Evidence);
    }

    private static bool ProbeBudgetLeft(AutoScanPipeline.AutoScanOptions options) => options.ActiveGate?.BudgetExhausted != true;
}
