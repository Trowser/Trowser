using Trowser.Automation;
using Trowser.Security.Probing;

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
    private const string InvalidBearer = "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0cm93c2VyLWZhaWwtb3BlbiJ9.";

    private static readonly string[] HostProbes =
        ["host-override", "x-forwarded-host", "x-original-host", "forwarded", "duplicate-host", "host-port", "absolute-url"];

    private static readonly System.Text.RegularExpressions.Regex ResetShapedUrl = new(
        @"(?i)(forgot|reset.?password|password.?reset|recover|/reset|invite|magic.?link|verify.?email|send.?link)",
        System.Text.RegularExpressions.RegexOptions.Compiled);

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

    private static readonly System.Text.RegularExpressions.Regex SecretField = new(
        @"(?i)(pass|pwd|secret|cvv|card.?num|^otp$|^pin$|^code$)", System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>
    /// Page-made form-encoded POSTs in scope, one per endpoint. Forms carrying a password or other secret are
    /// left out so a replay cannot lock an account.
    /// </summary>
    internal static List<NetworkEntry> CandidateFormPosts(
        IEnumerable<NetworkEntry> entries, string? hostFilter, IReadOnlyList<string> include, IReadOnlyList<string> exclude)
    {
        var list = entries.Where(e => !e.IsTrowserGenerated
                                      && e.Method.Equals("POST", StringComparison.OrdinalIgnoreCase)
                                      && !string.IsNullOrEmpty(e.RequestBody) && e.RequestBody.Contains('=')
                                      && e.RequestHeaders.Any(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)
                                                                   && h.Value.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
                                      && Uri.TryCreate(e.Url, UriKind.Absolute, out _))
            .ToList();
        var scopeHost = SecurityHostScope.ResolveScopeHost(hostFilter, entries.FirstOrDefault(e => e.ResourceType == "Document")?.Url);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<NetworkEntry>();
        foreach (var e in list.OrderByDescending(e => e.Timestamp))
        {
            if (!SecurityHostScope.EntryInScope(e, hostFilter, scopeHost, excludeThirdParty: true)
                || SecurityHostScope.IsOutsideApplicationScope(e.Host, scopeHost)) continue;
            if (!SecurityPathExclusion.IsPathAllowed(e.Url, include, exclude, null, excludeLogout: true)) continue;
            if (FormFieldNames(e.RequestBody!, includeSecrets: true)
                .Any(n => SecretField.IsMatch(n))) continue;
            if (seen.Add(ActiveScanPolicy.EndpointTemplate(e.Url)))
                result.Add(e);
        }
        return result;
    }

    internal static IEnumerable<string> FormFieldNames(string body, bool includeSecrets = false) =>
        body.Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => Uri.UnescapeDataString(p.Split('=', 2)[0].Replace('+', ' ')))
            .Where(n => n.Length > 0 && (includeSecrets || !n.Contains("csrf", StringComparison.OrdinalIgnoreCase)
                                                        && !n.Contains("token", StringComparison.OrdinalIgnoreCase)))
            .Distinct(StringComparer.OrdinalIgnoreCase);

    /// <summary>Replace a form field's value with an already-encoded value, leaving the rest of the body as sent.</summary>
    internal static string WithFormField(string body, string name, string encodedValue) =>
        string.Join('&', body.Split('&').Select(p =>
        {
            var kv = p.Split('=', 2);
            return Uri.UnescapeDataString(kv[0].Replace('+', ' ')) == name ? $"{kv[0]}={encodedValue}" : p;
        }));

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

    /// <summary>Same response shape and size within tolerance, so a timestamp or request id does not hide a leak.</summary>
    internal static bool SameResponse(int statusA, string? contentTypeA, string? bodyA, int statusB, string? contentTypeB, string? bodyB)
    {
        if (string.IsNullOrWhiteSpace(bodyA) || string.IsNullOrWhiteSpace(bodyB)
            || bodyA.Length > MaxBodyCompare || bodyB.Length > MaxBodyCompare)
            return false;
        var a = ResponseModel.Build(statusA, contentTypeA, bodyA);
        var b = ResponseModel.Build(statusB, contentTypeB, bodyB);
        return !ProbeOracle.Compare(a, b).Differs;
    }

    private static string? ContentTypeOf(IEnumerable<KeyValuePair<string, string>>? headers) =>
        headers?.FirstOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value;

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
                var anonSame = anon.Status is >= 200 and < 300
                               && SameResponse(e.StatusCode, ContentTypeOf(e.ResponseHeaders), e.ResponseBody,
                                   anon.Status, ContentTypeOf(anon.ResponseHeaders), anon.Body);
                // Second mechanism: a garbage token (alg:none, no signature) instead of no credentials at all.
                var bad = await SecurityProbeHttp.FetchAsync(ctx, e.Url, "GET",
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Authorization"] = InvalidBearer },
                    null, options.TimeoutMs, includeBrowserCookies: false, ct);
                var badSame = bad.Status is >= 200 and < 300
                              && SameResponse(e.StatusCode, ContentTypeOf(e.ResponseHeaders), e.ResponseBody,
                                  bad.Status, ContentTypeOf(bad.ResponseHeaders), bad.Body);
                if (anonSame)
                {
                    result.Findings.Add(new AutoScanPipeline.AutoScanFinding
                    {
                        Scanner = "auth-enforcement",
                        Severity = "high",
                        Endpoint = e.Url,
                        Method = "GET",
                        Title = "Private-looking response is served without credentials",
                        Detail = $"The request was sent with a session or token and returned {e.StatusCode}; the same request with no cookies or Authorization header returned {anon.Status} and a response of the same shape and size ({JwtProbeHelpers.ShortHash(anon.Body)}).",
                        Verified = badSame,
                        Verification = badSame ? "an invalid Authorization token was also accepted, so two different requests show the endpoint does not check credentials." : null
                    });
                }
                else if (badSame)
                {
                    result.Findings.Add(new AutoScanPipeline.AutoScanFinding
                    {
                        Scanner = "auth-enforcement",
                        Severity = "high",
                        Endpoint = e.Url,
                        Method = "GET",
                        Title = "Invalid credentials are accepted (fails open)",
                        Detail = $"With no credentials the endpoint refuses ({anon.Status}), but a made-up unsigned Authorization token returned {bad.Status} and a response of the same shape and size as the logged-in one ({JwtProbeHelpers.ShortHash(bad.Body)})."
                    });
                }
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
            var targets = candidates
                .OrderByDescending(e => ResetShapedUrl.IsMatch(e.Url) ? 2 : e.ResourceType == "Document" ? 1 : 0)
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
                    var hit = false;
                    // Servers differ in which line-break form survives decoding: CR LF, bare LF, and the UTF-8 forms whose low byte is CR/LF.
                    foreach (var lineBreak in new[] { "%0d%0a", "%0a", "%E5%98%8A%E5%98%8D" })
                    {
                        var url = WithParam(e.Url, name, $"trowser{lineBreak}{CrlfHeader}:%20{marker}");
                        var resp = await SecurityProbeHttp.FetchAsync(ctx, url, "GET", null, null, options.TimeoutMs, includeBrowserCookies: false, ct, followRedirects: false);
                        if (!resp.ResponseHeaders.TryGetValue(CrlfHeader, out var value) || !value.Contains(marker, StringComparison.Ordinal))
                            continue;
                        hit = true;
                        break;
                    }

                    if (!hit) continue;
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

            // Form posts: a value that lands in a redirect Location or Set-Cookie is the classic CRLF sink.
            foreach (var e in CandidateFormPosts(ctx.Network.Entries, options.Host, options.IncludePaths, options.ExcludePaths))
            {
                foreach (var name in FormFieldNames(e.RequestBody!).Take(3))
                {
                    ct.ThrowIfCancellationRequested();
                    if (sent >= MaxCrlfParams || !ProbeBudgetLeft(options)) return;
                    sent++;
                    var marker = Guid.NewGuid().ToString("N")[..10];
                    string? hitBreak = null;
                    foreach (var lineBreak in new[] { "%0d%0a", "%0a", "%E5%98%8A%E5%98%8D" })
                    {
                        var body = WithFormField(e.RequestBody!, name, $"trowser{lineBreak}{CrlfHeader}:%20{marker}");
                        var resp = await SecurityProbeHttp.FetchAsync(ctx, e.Url, "POST",
                            new Dictionary<string, string> { ["Content-Type"] = "application/x-www-form-urlencoded" },
                            body, options.TimeoutMs, includeBrowserCookies: true, ct, followRedirects: false);
                        if (!resp.ResponseHeaders.TryGetValue(CrlfHeader, out var value) || !value.Contains(marker, StringComparison.Ordinal))
                            continue;
                        hitBreak = lineBreak;
                        break;
                    }

                    if (hitBreak == null) continue;
                    result.Findings.Add(new AutoScanPipeline.AutoScanFinding
                    {
                        Scanner = "crlf",
                        Severity = "medium",
                        Endpoint = e.Url,
                        Method = "POST",
                        Title = $"CRLF injection in form field '{name}'",
                        Detail = $"An encoded line break ({hitBreak}) in form field '{name}' added the response header {CrlfHeader}: {marker}."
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
