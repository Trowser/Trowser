using Trowser.Automation;

namespace Trowser.Security.ActiveScan;

/// <summary>
/// Small, bounded checks added for Active Scan: authentication enforcement replay, Host-header injection and
/// CRLF (response splitting). Each sends a handful of requests per endpoint through the probe gate.
/// </summary>
internal static class ActiveScanExtraChecks
{
    private const int MaxAuthReplays = 8;
    private const int MaxCrlfParams = 6;
    private const int MaxHostTargets = 3;
    private const int MaxBodyCompare = 100_000;
    private const string CrlfHeader = "X-Trowser-Crlf";

    private static readonly string[] HostProbes = ["host-override", "x-forwarded-host", "forwarded"];

    private static readonly string[] CredentialCookieHints =
        ["session", "sid", "token", "auth", "jwt", "login", "remember"];

    /// <summary>Same-host, in-scope, page- or agent-made GET responses, newest first, one per path+query shape.</summary>
    internal static List<NetworkEntry> CandidateGets(
        IEnumerable<NetworkEntry> entries, string? hostFilter, IReadOnlyList<string> include, IReadOnlyList<string> exclude)
    {
        var list = entries.Where(e => !e.IsTrowserGenerated
                                      && e.Method.Equals("GET", StringComparison.OrdinalIgnoreCase)
                                      && Uri.TryCreate(e.Url, UriKind.Absolute, out var u)
                                      && (u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps))
            .ToList();
        var scopeHost = SecurityHostScope.ResolveScopeHost(hostFilter, list.FirstOrDefault(e => e.ResourceType == "Document")?.Url);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<NetworkEntry>();
        foreach (var e in list.OrderByDescending(e => e.Timestamp))
        {
            if (!SecurityHostScope.EntryInScope(e, hostFilter, scopeHost, excludeThirdParty: true)
                || SecurityHostScope.IsOutsideApplicationScope(e.Host, scopeHost)) continue;
            if (JwtProbeHelpers.IsStaticAssetUrl(e.Url)) continue;
            if (!SecurityPathExclusion.IsPathAllowed(e.Url, include, exclude, null, excludeLogout: true)) continue;
            if (seen.Add(ActiveScanPolicy.EndpointTemplate(e.Url) + "?" + string.Join('&', QueryNames(e.Url).Order())))
                result.Add(e);
        }
        return result;
    }

    internal static bool SentCredentials(NetworkEntry e)
    {
        foreach (var h in e.RequestHeaders)
        {
            if (h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(h.Value))
                return true;
            if (h.Key.Equals("Cookie", StringComparison.OrdinalIgnoreCase)
                && CredentialCookieHints.Any(c => h.Value.Contains(c, StringComparison.OrdinalIgnoreCase)))
                return true;
        }
        return false;
    }

    internal static IEnumerable<string> QueryNames(string url)
    {
        var q = Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Query.TrimStart('?') : "";
        return q.Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => Uri.UnescapeDataString(p.Split('=', 2)[0]))
            .Where(n => n.Length > 0);
    }

    /// <summary>Replace the value of query parameter <paramref name="name"/> with an already-encoded value.</summary>
    internal static string WithParam(string url, string name, string encodedValue)
    {
        var u = new UriBuilder(url);
        var parts = u.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(p =>
            {
                var kv = p.Split('=', 2);
                return Uri.UnescapeDataString(kv[0]) == name ? $"{kv[0]}={encodedValue}" : p;
            });
        u.Query = string.Join('&', parts);
        return u.Uri.AbsoluteUri;
    }

    internal static bool SameBody(string? a, string? b)
    {
        static string Norm(string? s) => (s ?? "").Trim();
        var (x, y) = (Norm(a), Norm(b));
        return x.Length > 0 && x.Length <= MaxBodyCompare && x == y;
    }

    /// <summary>Replay GETs that were sent with credentials, without them. Same private-looking data back = missing auth.</summary>
    internal static async Task RunAuthEnforcement(
        AutomationContext ctx, AutoScanPipeline.AutoScanOptions options, AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        result.ScannersRun.Add("auth-enforcement");
        try
        {
            var targets = CandidateGets(ctx.Network.Entries, options.Host, options.IncludePaths, options.ExcludePaths)
                .Where(e => e.StatusCode is >= 200 and < 300 && SentCredentials(e) && !string.IsNullOrWhiteSpace(e.ResponseBody)
                            && !JwtProbeHelpers.IsStaticAsset(e.Url, e.ResponseHeaders.FirstOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value)
                            && JwtProbeHelpers.LooksSensitive(e.ResponseBody!, new Uri(e.Url).AbsolutePath))
                .Take(MaxAuthReplays)
                .ToList();

            foreach (var e in targets)
            {
                ct.ThrowIfCancellationRequested();
                if (!ProbeBudgetLeft(options)) break;
                var anon = await SecurityProbeHttp.FetchAsync(ctx, e.Url, "GET", null, null, options.TimeoutMs, includeBrowserCookies: false, ct);
                if (anon.Status is < 200 or >= 300 || !SameBody(anon.Body, e.ResponseBody)) continue;
                result.Findings.Add(new AutoScanPipeline.AutoScanFinding
                {
                    Scanner = "auth-enforcement",
                    Severity = "high",
                    Endpoint = e.Url,
                    Method = "GET",
                    Title = "Private-looking response is served without credentials",
                    Detail = $"The request was sent with a session or token and returned {e.StatusCode}; the same request with no cookies or Authorization header returned {anon.Status} and an identical body ({JwtProbeHelpers.ShortHash(anon.Body)})."
                });
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (ProbeGateRefusedException) { }
        catch (Exception ex)
        {
            result.Errors.Add($"auth-enforcement: {ex.Message}");
            result.ScannersSkipped.Add("auth-enforcement (error)");
        }
    }

    /// <summary>Send a modified Host / X-Forwarded-Host and look for the attacker host in redirects, links and headers.</summary>
    internal static async Task RunHostHeader(
        AutomationContext ctx, AutoScanPipeline.AutoScanOptions options, AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        result.ScannersRun.Add("host-header");
        try
        {
            var candidates = CandidateGets(ctx.Network.Entries, options.Host, options.IncludePaths, options.ExcludePaths)
                .Where(e => e.StatusCode is >= 200 and < 400 && !e.ResourceType.Equals("XHR", StringComparison.OrdinalIgnoreCase)
                            && !e.ResourceType.Equals("Fetch", StringComparison.OrdinalIgnoreCase))
                .ToList();
            var targets = candidates.OrderByDescending(e => e.ResourceType == "Document" ? 1 : 0)
                .Take(MaxHostTargets).ToList();
            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var t in targets)
            {
                ct.ThrowIfCancellationRequested();
                if (!ProbeBudgetLeft(options)) break;
                // Raw sockets bypass the gate, so charge the baseline and each probe to it here.
                for (var i = 0; i < HostProbes.Length + 1; i++)
                    await ctx.AdmitProbeAsync("GET", t.Url, options.TimeoutMs, ct);
                var scan = await HostHeaderInjectionScanner.RunAsync(new HostHeaderInjectionScanner.HostHeaderScanOptions
                {
                    Url = t.Url,
                    Probes = HostProbes,
                    TimeoutMs = options.TimeoutMs
                }, ct);
                foreach (var f in scan.Findings.Where(f => SeverityRank(f.Severity) >= 2))
                {
                    if (!seenPaths.Add($"{t.Url}|{f.ReflectionType}")) continue;
                    result.Findings.Add(new AutoScanPipeline.AutoScanFinding
                    {
                        Scanner = "host-header",
                        Severity = f.Severity,
                        Endpoint = t.Url,
                        Method = "GET",
                        Title = $"Host header injection: {f.ReflectionType} reflects the supplied host ({f.Probe})",
                        Detail = f.Description,
                        Evidence = f.Evidence
                    });
                }
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (ProbeGateRefusedException) { }
        catch (Exception ex)
        {
            result.Errors.Add($"host-header: {ex.Message}");
            result.ScannersSkipped.Add("host-header (error)");
        }
    }

    /// <summary>Inject an encoded CR LF plus a marker header into query parameters; the marker must show up as a response header.</summary>
    internal static async Task RunCrlf(
        AutomationContext ctx, AutoScanPipeline.AutoScanOptions options, AutoScanPipeline.AutoScanResult result, CancellationToken ct)
    {
        result.ScannersRun.Add("crlf");
        try
        {
            var sent = 0;
            foreach (var e in CandidateGets(ctx.Network.Entries, options.Host, options.IncludePaths, options.ExcludePaths)
                         .Where(e => QueryNames(e.Url).Any()))
            {
                foreach (var name in QueryNames(e.Url).Distinct(StringComparer.OrdinalIgnoreCase).Take(3))
                {
                    ct.ThrowIfCancellationRequested();
                    if (sent >= MaxCrlfParams || !ProbeBudgetLeft(options)) return;
                    sent++;
                    var marker = Guid.NewGuid().ToString("N")[..10];
                    var url = WithParam(e.Url, name, $"trowser%0d%0a{CrlfHeader}:%20{marker}");
                    var resp = await SecurityProbeHttp.FetchAsync(ctx, url, "GET", null, null, options.TimeoutMs, includeBrowserCookies: false, ct);
                    if (!resp.ResponseHeaders.TryGetValue(CrlfHeader, out var value) || !value.Contains(marker, StringComparison.Ordinal))
                        continue;
                    result.Findings.Add(new AutoScanPipeline.AutoScanFinding
                    {
                        Scanner = "crlf",
                        Severity = "medium",
                        Endpoint = e.Url,
                        Method = "GET",
                        Title = $"CRLF injection in parameter '{name}'",
                        Detail = $"An encoded line break in '{name}' added the response header {CrlfHeader}: {marker}."
                    });
                    break;
                }
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (ProbeGateRefusedException) { }
        catch (Exception ex)
        {
            result.Errors.Add($"crlf: {ex.Message}");
            result.ScannersSkipped.Add("crlf (error)");
        }
    }

    private static bool ProbeBudgetLeft(AutoScanPipeline.AutoScanOptions options) =>
        options.ActiveGate?.BudgetExhausted != true;

    private static int SeverityRank(string? s) => s?.ToLowerInvariant() switch
    {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0
    };
}
