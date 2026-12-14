using System.Text.Json;
using System.Text.RegularExpressions;
using Trowser.MixedContent;
using Trowser.Security;
using Trowser.Security.Orchestration;
using Trowser.Security.Overview;
using Trowser.XssAudit;

namespace Trowser.Automation;

/// <summary>
/// Sections of the security overview (<see cref="RunSecurityOverview"/>). Each section gathers evidence with the
/// existing checkers and turns it into judged findings through <see cref="SecurityOverviewPolicy"/>.
/// A section returns null when it ran, or the reason it could not be tested.
/// </summary>
public partial class AutomationContext
{
    private sealed class OverviewCookie
    {
        public string Name { get; init; } = "";
        public string Value { get; init; } = "";
        public string Domain { get; init; } = "";
        public bool Secure { get; init; }
        public bool HttpOnly { get; init; }
        public string SameSite { get; init; } = "";
        public bool IsAuth { get; set; }
        /// <summary>Why <see cref="IsAuth"/> is more than a name guess: login response, named, removal check; null when unconfirmed.</summary>
        public string? AuthEvidence { get; set; }
    }

    private sealed class OverviewRun
    {
        public required SecurityOverviewOptions Options { get; init; }
        public required SecurityOverviewResult Result { get; init; }
        public required string Url { get; init; }
        public required Uri Uri { get; init; }
        public string Host => Uri.Host;
        public bool IsHttps => Uri.Scheme == Uri.UriSchemeHttps;
        public bool SendsRequests => Options.SafetyMode >= SafetyMode.Safe;
        public bool Active => Options.SafetyMode >= SafetyMode.Active;
        public DateTime Deadline { get; init; }
        public List<NetworkEntry> Entries { get; set; } = [];
        public Dictionary<string, string>? DocHeaders { get; set; }
        public List<OverviewCookie> Cookies { get; set; } = [];
        public bool Bearer { get; set; }
        public List<string> BearerTokens { get; set; } = [];
        public bool CookieSession => Cookies.Any(c => c.IsAuth);
        public bool LoggedIn => CookieSession || Bearer;
        public List<string> TechNames { get; set; } = [];
        public HashSet<string> SeenTraffic { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int RemainingMs => Math.Max(0, (int)(Deadline - DateTime.UtcNow).TotalMilliseconds);

        /// <summary>Limits the overview's own probes to a few at a time, so the site is not flooded.</summary>
        public SemaphoreSlim Gate { get; } = new(6);
        private int _requests;
        private int _budgetSkipped;
        public int Requests => Volatile.Read(ref _requests);
        public int BudgetSkipped => Volatile.Read(ref _budgetSkipped);
        public int RequestsLeft => Math.Max(0, Options.MaxRequests - Requests);

        public bool TryTakeRequest()
        {
            if (Interlocked.Increment(ref _requests) <= Math.Max(1, Options.MaxRequests)) return true;
            Interlocked.Decrement(ref _requests);
            Interlocked.Increment(ref _budgetSkipped);
            return false;
        }

        /// <summary>Count requests a checker sent on its own (path discovery, method probe).</summary>
        public void Charge(int count) => Interlocked.Add(ref _requests, Math.Max(0, count));
    }

    private const int OverviewProbeTimeoutMs = 8_000;

    /// <summary>
    /// GET through the run's request budget and concurrency gate. Null when the request budget is used up.
    /// Network errors throw, as with <see cref="SecurityProbeHttp.FetchAsync"/>.
    /// </summary>
    private async Task<SecurityProbeHttp.FetchResult?> OverviewFetch(OverviewRun run, string url,
        IReadOnlyDictionary<string, string>? headers = null, int timeoutMs = OverviewProbeTimeoutMs, bool includeBrowserCookies = false)
    {
        if (!run.TryTakeRequest()) return null;
        await run.Gate.WaitAsync();
        try
        {
            var timeout = Math.Clamp(run.RemainingMs, 1_000, timeoutMs);
            return await SecurityProbeHttp.FetchAsync(this, url, "GET", headers, null, timeout, includeBrowserCookies);
        }
        finally
        {
            run.Gate.Release();
        }
    }

    private async Task PrepareSecurityOverviewRun(OverviewRun run)
    {
        var all = ActiveTab.Network.Entries;
        run.Entries = all
            .Where(e => !e.IsTrowserGenerated && Uri.TryCreate(e.Url, UriKind.Absolute, out var u)
                        && u.Host.Equals(run.Host, StringComparison.OrdinalIgnoreCase))
            .ToList();
        run.DocHeaders = HeadersChecker.FindNavigationDocumentEntry(ActiveTab.Network.PageEntries, run.Url)?.ResponseHeaders;

        var setByLogin = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in run.Entries.Where(e => e.Method == "POST"
                     && (SecurityOverviewPolicy.IsLoginUrl(e.Url)
                         || (e.RequestBody?.Contains("password", StringComparison.OrdinalIgnoreCase) ?? false))))
        {
            var setCookie = OverviewHeader(e.ResponseHeaders, "Set-Cookie");
            if (setCookie == null) continue;
            foreach (Match m in SetCookieName.Matches(setCookie)) setByLogin.Add(m.Groups[1].Value);
        }

        try
        {
            foreach (var c in await GetCookies())
            {
                var cookie = new OverviewCookie
                {
                    Name = OverviewStr(c, "name"),
                    Value = OverviewStr(c, "value"),
                    Domain = OverviewStr(c, "domain"),
                    Secure = OverviewBool(c, "secure"),
                    HttpOnly = OverviewBool(c, "httpOnly"),
                    SameSite = OverviewStr(c, "sameSite").ToLowerInvariant()
                };
                cookie.IsAuth = SecurityOverviewPolicy.IsLikelyAuthCookie(cookie.Name, cookie.Value,
                    setByLogin.Contains(cookie.Name), run.Options.AuthCookieNames, run.Options.IgnoreCookieNames);
                if (cookie.IsAuth)
                    cookie.AuthEvidence = run.Options.AuthCookieNames?.Contains(cookie.Name, StringComparer.OrdinalIgnoreCase) == true
                        ? "named"
                        : setByLogin.Contains(cookie.Name) ? "login response" : null;
                run.Cookies.Add(cookie);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            run.Result.Warnings.Add("Could not read cookies: " + ex.Message);
        }

        foreach (var e in run.Entries)
        {
            var auth = OverviewHeader(e.RequestHeaders, "Authorization");
            if (auth != null && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) && auth.Length > 20)
            {
                run.Bearer = true;
                var token = auth[7..].Trim();
                if (!run.BearerTokens.Contains(token) && run.BearerTokens.Count < 5) run.BearerTokens.Add(token);
            }
            var path = e.Path.ToLowerInvariant();
            var ct = e.ContentType.ToLowerInvariant();
            if (path.Contains("graphql")) run.SeenTraffic.Add("graphql");
            if (path.Contains("/oauth") || path.Contains("/authorize") || path.Contains("openid-configuration") || path.Contains("/token"))
                run.SeenTraffic.Add("oauth");
            if (path.Contains("saml") || (e.RequestBody?.Contains("SAMLResponse", StringComparison.Ordinal) ?? false))
                run.SeenTraffic.Add("saml");
            if (path.Contains("swagger") || path.Contains("openapi") || path.Contains("api-docs")) run.SeenTraffic.Add("openapi");
            if (ct.Contains("json") && path.Contains("/api")) run.SeenTraffic.Add("api");
        }

        run.Result.AuthCookies = run.Cookies.Where(c => c.IsAuth).Select(c => c.Name).Distinct().ToList();
        await CheckOverviewAuthCookies(run);
        run.Result.LoggedIn = run.LoggedIn;
        run.Result.AuthMechanism = (run.CookieSession, run.Bearer) switch
        {
            (true, true) => "cookie+bearer",
            (true, false) => "cookie",
            (false, true) => "bearer",
            _ => "none"
        };

        try
        {
            var stack = await CheckTechStack();
            run.TechNames = stack.Detections.Where(d => d.Confidence >= 0.5).Select(d => d.Name).Distinct().ToList();
            run.Result.TechStack = stack.Detections.Where(d => d.Confidence >= 0.5)
                .Select(d => string.IsNullOrEmpty(d.Version) ? d.Name : $"{d.Name} {d.Version}").Distinct().Take(15).ToList();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            run.Result.Warnings.Add("Tech stack detection failed: " + ex.Message);
        }
    }

    private static readonly Regex SetCookieName =
        new(@"(?:^|\n|,\s*)([!#$%&'*+\-.^_`|~0-9A-Za-z]+)=", RegexOptions.Compiled);

    /// <summary>
    /// Confirm name-guessed login cookies: GET a captured personal endpoint (or the page) with all cookies, then
    /// without the candidates. If nothing changes they are probably not the session (for example an anonymous
    /// analytics or rate-limit cookie called "session"), and their cookie findings are lowered to WARN.
    /// Two to six read-only GETs to the page's own origin; skipped in passive mode.
    /// </summary>
    private async Task CheckOverviewAuthCookies(OverviewRun run)
    {
        var auth = run.Cookies.Where(c => c.IsAuth).ToList();
        if (auth.Count == 0) return;
        var candidates = auth.Where(c => c.AuthEvidence == null).ToList();
        if (candidates.Count == 0)
        {
            run.Result.AuthCookieCheck = "declared";
            return;
        }
        if (!run.SendsRequests) return;

        static bool IsJson(NetworkEntry e) => e.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase);
        var captured = run.Entries
            .Where(e => e.Method == "GET" && e.StatusCode is >= 200 and < 300 && SecurityOverviewPolicy.SameOrigin(e.Url, run.Url)
                        && OverviewHeader(e.RequestHeaders, "Authorization") == null
                        && (IsJson(e) || e.ContentType.Contains("html", StringComparison.OrdinalIgnoreCase)))
            .ToList();
        var targets = captured.Where(e => SecurityOverviewPolicy.LooksPersonal(e.ResponseBody))
            .Concat(captured.Where(IsJson))
            .DistinctBy(e => SecurityOverviewPolicy.EndpointPattern(e.Url))
            .Take(2)
            .Select(e => (e.Url, Json: IsJson(e)))
            .Append((run.Url, Json: false))
            .DistinctBy(t => t.Url)
            .ToList();

        var names = candidates.Select(c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var cookieHeader = string.Join("; ", run.Cookies.Where(c => !names.Contains(c.Name))
            .DistinctBy(c => c.Name).Select(c => $"{c.Name}={c.Value}"));
        var headers = cookieHeader.Length > 0 ? new Dictionary<string, string> { ["Cookie"] = cookieHeader } : null;

        var answered = false;
        foreach (var (url, json) in targets)
        {
            try
            {
                var with = await OverviewFetch(run, url, null, 6_000, includeBrowserCookies: true);
                if (with == null || with.Status is < 200 or >= 300) continue;
                var without = await OverviewFetch(run, url, headers, 6_000, includeBrowserCookies: false);
                if (without == null || without.Status == 0) continue;
                answered = true;
                if (!SecurityOverviewPolicy.CookieRemovalChangesResponse(with.Status, with.Body, with.Redirected,
                        without.Status, without.Body, without.Redirected, json))
                    continue;
                foreach (var c in candidates) c.AuthEvidence = "removal check";
                run.Result.AuthCookieCheck = "confirmed";
                return;
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { }
        }
        if (answered) run.Result.AuthCookieCheck = "not-confirmed";
        else run.Result.Warnings.Add("Login cookie check got no answer; cookie names were used as they are.");
    }

    private Task<string?> RunSecurityOverviewSection(string id, OverviewRun run, SecurityOverviewSection sec) => id switch
    {
        OverviewSections.Cookies => OverviewCookies(run, sec),
        OverviewSections.Headers => OverviewHeaders(run, sec),
        OverviewSections.Session => OverviewSession(run, sec),
        OverviewSections.Secrets => OverviewSecrets(run, sec),
        OverviewSections.Libraries => OverviewLibraries(run, sec),
        OverviewSections.Transport => OverviewTransport(run, sec),
        OverviewSections.Cors => OverviewCors(run, sec),
        OverviewSections.Cache => OverviewCache(run, sec),
        OverviewSections.Exposure => OverviewExposure(run, sec),
        OverviewSections.Clickjacking => OverviewClickjacking(run, sec),
        OverviewSections.Methods => OverviewMethods(run, sec),
        OverviewSections.ClientLeads => OverviewClient(run, sec),
        OverviewSections.SiteWide => OverviewSiteWide(run, sec),
        _ => Task.FromResult<string?>("unknown section")
    };

    #region Cookies

    private async Task<string?> OverviewCookies(OverviewRun run, SecurityOverviewSection sec)
    {
        if (run.Cookies.Count == 0)
        {
            sec.Notes.Add("The site has set no cookies.");
            return null;
        }

        var audit = await CheckCookieSecurity();
        var auth = run.Cookies.Where(c => c.IsAuth).Select(c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var unconfirmed = run.Result.AuthCookieCheck == "not-confirmed"
            ? run.Cookies.Where(c => c.IsAuth && c.AuthEvidence == null).Select(c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        sec.Notes.Add(auth.Count > 0
            ? $"Login cookies: {string.Join(", ", auth)}. Other cookies are reported as info only."
            : "No login cookie recognised. If the app keeps its session in a cookie with an unusual name, pass authCookieNames.");
        if (unconfirmed.Count > 0)
            sec.Notes.Add($"Removing {string.Join(", ", unconfirmed)} did not change what the server returned, so they may not be the login session; "
                          + "their issues are WARN. Log in during this session, or pass authCookieNames, to confirm.");
        else if (run.Result.AuthCookieCheck == "confirmed")
            sec.Notes.Add("Confirmed: the server answers differently without the login cookie(s).");

        var otherByCategory = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in audit.Findings)
        {
            if (!auth.Contains(f.CookieName))
            {
                if (!otherByCategory.TryGetValue(f.Category, out var names)) otherByCategory[f.Category] = names = [];
                if (!names.Contains(f.CookieName)) names.Add(f.CookieName);
                continue;
            }

            var name = f.CookieName;
            SecurityOverviewFinding? finding = f.Category switch
            {
                "MissingHttpOnly" => SecurityOverviewPolicy.Make(sec.Id, "cookie-httponly",
                    $"Login cookie '{name}' can be read by JavaScript (no HttpOnly)", "medium", SecurityConfidence.Likely,
                    SecurityFindingTier.Exploitable, run.Url, $"{name}: HttpOnly not set",
                    "Any XSS on the site can steal the session and take over the account.",
                    "Set the HttpOnly flag on the session cookie.", fingerprintKey: name),
                "MissingSecure" when run.IsHttps => SecurityOverviewPolicy.Make(sec.Id, "cookie-secure",
                    $"Login cookie '{name}' is also sent over plain HTTP (no Secure)", "medium", SecurityConfidence.Likely,
                    SecurityFindingTier.Exploitable, run.Url, $"{name}: Secure not set",
                    "A network attacker can make the browser send the session over HTTP and read it.",
                    "Set the Secure flag on the session cookie.", fingerprintKey: name),
                "SameSiteNone" or "SameSiteNoneInsecure" => SecurityOverviewPolicy.Make(sec.Id, "cookie-samesite-none",
                    $"Login cookie '{name}' is sent on cross-site requests (SameSite=None)", "medium", SecurityConfidence.Likely,
                    SecurityFindingTier.Hygiene, run.Url, $"{name}: SameSite=None",
                    "Other sites can make the browser send the session (CSRF, clickjacking) unless every action has a CSRF token.",
                    "Use SameSite=Lax (or Strict) unless the app really needs cross-site cookies.", "Specialized: A01 Access Control (CSRF)",
                    fingerprintKey: name),
                "BroadDomain" => SecurityOverviewPolicy.Make(sec.Id, "cookie-domain",
                    $"Login cookie '{name}' is shared with all subdomains", "low", SecurityConfidence.Likely,
                    SecurityFindingTier.Hygiene, run.Url, f.Description,
                    "A compromised or taken-over subdomain can read or overwrite the session.",
                    "Drop the Domain attribute (host-only cookie) or use the __Host- prefix.", fingerprintKey: name),
                "ExcessiveLifetime" => SecurityOverviewPolicy.Make(sec.Id, "cookie-lifetime",
                    $"Login cookie '{name}' lives very long", "low", SecurityConfidence.Likely,
                    SecurityFindingTier.Hygiene, run.Url, f.Description,
                    "A stolen or forgotten session stays usable for a long time.",
                    "Expire sessions after a reasonable time, or make the cookie a session cookie.", fingerprintKey: name),
                _ => SecurityOverviewPolicy.Make(sec.Id, "cookie-" + f.Category.ToLowerInvariant(),
                    $"Login cookie '{name}': {f.Description}", SecurityOverviewPolicy.SeverityLabel(f.Severity),
                    SecurityConfidence.Likely, SecurityFindingTier.Informational, run.Url, f.Description,
                    fix: f.Recommendation, fingerprintKey: name)
            };
            if (finding != null && unconfirmed.Contains(name))
            {
                finding.Confidence = SecurityConfidence.Tentative;
                finding.Title = "Possible " + char.ToLowerInvariant(finding.Title[0]) + finding.Title[1..];
            }
            if (finding != null) sec.Findings.Add(finding);
        }

        foreach (var (category, names) in otherByCategory)
        {
            var label = category switch
            {
                "MissingHttpOnly" => "readable by JavaScript (no HttpOnly)",
                "MissingSecure" => "without the Secure flag",
                "SameSiteNone" or "SameSiteNoneInsecure" => "with SameSite=None",
                "MissingExplicitSameSite" => "without an explicit SameSite attribute",
                "BroadDomain" => "shared with all subdomains",
                "ExcessiveLifetime" => "with a very long lifetime",
                _ => category
            };
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "cookie-other-" + category.ToLowerInvariant(),
                $"{names.Count} other cookie(s) {label}", "info", SecurityConfidence.Confirmed,
                SecurityFindingTier.Informational, run.Url, string.Join(", ", names.Take(10)),
                "Not a login cookie, so usually harmless. Check if any of them carry personal data.",
                fingerprintKey: category));
        }

        if (auth.Any(n => !n.StartsWith("__Host-", StringComparison.Ordinal) && !n.StartsWith("__Secure-", StringComparison.Ordinal))
            && run.IsHttps)
            sec.Notes.Add("Tip: the __Host- cookie name prefix makes the browser enforce Secure, Path=/ and no Domain.");
        return null;
    }

    #endregion

    #region Headers

    private async Task<string?> OverviewHeaders(OverviewRun run, SecurityOverviewSection sec)
    {
        var hr = await CheckSecurityHeaders();
        if (!hr.FetchSucceeded) return "could not read the response headers: " + hr.FetchError;
        run.DocHeaders ??= new Dictionary<string, string>(hr.RawHeaders, StringComparer.OrdinalIgnoreCase);

        var raw = new Dictionary<string, string>(hr.RawHeaders, StringComparer.OrdinalIgnoreCase);
        var enforced = new List<string>();
        if (raw.TryGetValue("content-security-policy", out var cspHeader))
            enforced.AddRange(cspHeader.Split([",", "\n"], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        try
        {
            var metaJson = await RunJs(
                "JSON.stringify(Array.from(document.querySelectorAll('meta[http-equiv]')).filter(m => (m.httpEquiv||'').toLowerCase() === 'content-security-policy').map(m => m.content || ''))");
            enforced.AddRange(OverviewParseStringArray(metaJson).Where(s => !string.IsNullOrWhiteSpace(s)));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { }
        raw.TryGetValue("content-security-policy-report-only", out var reportOnly);

        var grade = SecurityOverviewPolicy.GradeCsp(enforced, reportOnly);
        var reasons = string.Join("; ", grade.Reasons);
        switch (grade.Grade)
        {
            case SecurityOverviewPolicy.CspNone:
                sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "csp-missing", "No Content-Security-Policy", "medium",
                    SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene, run.Url,
                    string.IsNullOrEmpty(reasons) ? "No CSP header or meta tag." : reasons,
                    "Without CSP nothing limits the damage of an XSS bug.",
                    "Add a CSP with script-src 'self' (or nonces/hashes), object-src 'none' and base-uri 'none'.",
                    fingerprintKey: "csp"));
                break;
            case SecurityOverviewPolicy.CspBypassable:
                sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "csp-weak", "Content-Security-Policy does not stop XSS", "low",
                    SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene, run.Url, reasons,
                    "An attacker who finds an injection can still run script despite the policy.",
                    "Remove 'unsafe-inline' and wildcards from script-src; use nonces or hashes with 'strict-dynamic'.",
                    fingerprintKey: "csp"));
                break;
            case SecurityOverviewPolicy.CspPartial:
                sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "csp-partial", "Content-Security-Policy could be tighter", "info",
                    SecurityConfidence.Confirmed, SecurityFindingTier.Informational, run.Url, reasons,
                    "The policy blocks inline script but leaves smaller gaps.", fingerprintKey: "csp"));
                break;
            default:
                sec.Notes.Add("Content-Security-Policy: strong.");
                break;
        }

        foreach (var f in hr.Findings)
        {
            var header = f.Header;
            if (header is "Content-Security-Policy" or "X-Frame-Options" or "X-XSS-Protection" or "Expect-CT"
                or "Public-Key-Pins" or "HTTP TRACE Method")
                continue;
            SecurityOverviewFinding? finding = header switch
            {
                "Strict-Transport-Security" when run.IsHttps && !SecurityOverviewPolicy.IsDevelopmentHost(run.Host) =>
                    SecurityOverviewPolicy.Make(sec.Id, "hsts", f.CurrentValue == null ? "No Strict-Transport-Security (HSTS)" : "Weak HSTS: " + f.Description,
                        "medium", SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene, run.Url,
                        f.CurrentValue ?? "header missing",
                        "The first request of a visit can be downgraded to HTTP by a network attacker.",
                        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.", fingerprintKey: header),
                "Strict-Transport-Security" => null,
                "X-Content-Type-Options" => SecurityOverviewPolicy.Make(sec.Id, "xcto", "No X-Content-Type-Options: nosniff",
                    "low", SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene, run.Url, f.CurrentValue ?? "header missing",
                    "Browsers may treat uploaded or user-controlled files as script or HTML.",
                    "Send X-Content-Type-Options: nosniff on every response.", fingerprintKey: header),
                "Referrer-Policy" when f.Severity >= Severity.Medium => SecurityOverviewPolicy.Make(sec.Id, "referrer-policy",
                    "Referrer-Policy leaks full URLs to other sites", "low", SecurityConfidence.Confirmed,
                    SecurityFindingTier.Hygiene, run.Url, f.CurrentValue ?? "header missing",
                    "Tokens or ids in URLs can leak to third parties through the Referer header.",
                    "Use Referrer-Policy: strict-origin-when-cross-origin (or stricter).", fingerprintKey: header),
                _ when header is "Server" or "X-Powered-By" or "X-AspNet-Version" or "X-AspNetMvc-Version" =>
                    SecurityOverviewPolicy.Make(sec.Id, "version-header",
                        SecurityOverviewPolicy.RevealsVersion(f.CurrentValue) ? $"{header} reveals the software version" : $"{header} names the software",
                        "info", SecurityConfidence.Confirmed, SecurityFindingTier.Informational, run.Url,
                        $"{header}: {f.CurrentValue}", "Helps attackers pick known exploits; not a vulnerability by itself.",
                        $"Remove or shorten the {header} header.", fingerprintKey: header),
                _ => SecurityOverviewPolicy.Make(sec.Id, "header-" + header.ToLowerInvariant(), $"{header}: {f.Description}", "info",
                    SecurityConfidence.Confirmed, SecurityFindingTier.Informational, run.Url, f.CurrentValue ?? "header missing",
                    fix: f.Recommendation, fingerprintKey: header)
            };
            if (finding != null) sec.Findings.Add(finding);
        }
        return null;
    }

    #endregion

    #region Session

    private static readonly HashSet<string> StrongSessionParams = new(StringComparer.OrdinalIgnoreCase)
    {
        "access_token", "id_token", "refresh_token", "session", "sessionid", "session_id", "sid", "jsessionid", "phpsessid",
        "auth_token", "authtoken", "jwt", "bearer"
    };

    private async Task<string?> OverviewSession(OverviewRun run, SecurityOverviewSection sec)
    {
        var urls = run.Entries.Select(e => e.Url).Append(run.Url).Distinct();
        var reported = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var u in urls)
        {
            var hit = SecurityOverviewPolicy.FindTokenInUrl(u);
            if (hit == null || !reported.Add(hit.Value.Parameter)) continue;
            var strong = hit.Value.Kind != "token" || StrongSessionParams.Contains(hit.Value.Parameter);
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "token-in-url",
                $"{(strong ? "Session token" : "Token")} in URL ({hit.Value.Parameter}, {hit.Value.Kind})",
                "medium", strong ? SecurityConfidence.Likely : SecurityConfidence.Tentative,
                strong ? SecurityFindingTier.Exploitable : SecurityFindingTier.Hygiene, u,
                $"Parameter '{hit.Value.Parameter}' carries a {hit.Value.Kind}",
                "URLs end up in browser history, server and proxy logs and Referer headers, where others can read the token.",
                "Send tokens in a cookie or Authorization header, never in the URL.", fingerprintKey: hit.Value.Parameter));
        }

        if (!run.LoggedIn && sec.Findings.Count == 0)
            return "not logged in: no login cookie or Authorization header seen. Log in and re-run.";

        var now = DateTimeOffset.UtcNow;
        var judged = new HashSet<string>(StringComparer.Ordinal);
        void Judge(string token, string where, string? endpoint)
        {
            if (!judged.Add(token)) return;
            foreach (var f in SecurityOverviewPolicy.JudgeJwt(token, where, endpoint, now))
                if (sec.Findings.All(x => x.Fingerprint != f.Fingerprint)) sec.Findings.Add(f);
        }

        foreach (var t in run.BearerTokens) Judge(t, "Authorization header", run.Url);
        foreach (var c in run.Cookies.Where(c => c.IsAuth))
            foreach (var t in SecurityOverviewPolicy.FindJwts(c.Value)) Judge(t, $"cookie {c.Name}", run.Url);

        try
        {
            var json = await RunJs("""
                JSON.stringify((() => { const out = []; for (const [n, s] of [['localStorage', window.localStorage], ['sessionStorage', window.sessionStorage]]) { try { for (let i = 0; i < s.length && out.length < 20; i++) { const k = s.key(i); const v = s.getItem(k) || ''; if (/eyJ[A-Za-z0-9_-]{8,}\.eyJ/.test(v)) out.push(n + '\u001f' + k + '\u001f' + v.slice(0, 8000)); } } catch (e) {} } return out; })())
                """);
            foreach (var item in OverviewParseStringArray(json))
            {
                var parts = item.Split('\u001f');
                if (parts.Length < 3) continue;
                foreach (var t in SecurityOverviewPolicy.FindJwts(parts[2]))
                {
                    var where = parts[0] == "localStorage" ? $"localStorage '{parts[1]}'" : $"sessionStorage '{parts[1]}'";
                    Judge(t, where, run.Url);
                    var key = parts[0] + ":" + parts[1];
                    if (sec.Findings.Any(f => f.Category == "token-in-storage" && f.Evidence == where)) continue;
                    sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "token-in-storage",
                        $"Token stored in {where}", "low", SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene, run.Url,
                        where, "Any XSS can read web storage and steal the token; HttpOnly cookies cannot be read by script.",
                        "Prefer an HttpOnly cookie, or keep tokens in memory and short-lived.", fingerprintKey: key));
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sec.Notes.Add("Web storage could not be read: " + ex.Message);
        }

        if (!run.LoggedIn) sec.Notes.Add("Not logged in; login session checks were skipped.");
        else
            sec.Notes.Add($"Session: {run.Result.AuthMechanism}. Logout is tested by '4 Total Logout Test'.");
        return null;
    }

    #endregion

    #region Secrets and libraries

    private async Task<string?> OverviewSecrets(OverviewRun run, SecurityOverviewSection sec)
    {
        var budget = Math.Clamp(run.RemainingMs / 3, 5_000, 20_000);
        // Source maps (including secrets in map sources) are checked once, under the deadline, by the exposure section.
        var h = await RunSecretsHarvest(includeSourceMaps: false, timeBudgetMs: budget, timeoutMs: OverviewProbeTimeoutMs,
            useMemory: run.Options.UseMemory);
        var context = 0;
        var triaged = 0;
        foreach (var f in h.Findings)
        {
            if (!f.Role.Equals("leak", StringComparison.OrdinalIgnoreCase)) { context++; continue; }
            if (f.Triage is SecretsHarvestMemory.StateAccepted or SecretsHarvestMemory.StateIgnored) { triaged++; continue; }
            var rank = SecurityOverviewPolicy.SeverityRank(f.Severity);
            if (rank <= 1 && sec.Findings.Count(x => x.Verdict == OverviewVerdict.Info) > 15) continue;
            var (conf, tier) = rank >= 3
                ? (SecurityConfidence.Likely, SecurityFindingTier.Exploitable)
                : rank == 2 ? (SecurityConfidence.Tentative, SecurityFindingTier.Exploitable)
                : (SecurityConfidence.Tentative, SecurityFindingTier.Informational);
            var why = "Anyone who opens the site can copy the credential and use it.";
            var fix = "Revoke the credential, move it to the server, and remove it from client code.";
            if (f.Category is "sensitive-query-param" or "jwt-in-url")
            {
                // The browser already sends this value, so it is not a hidden secret; the risk is where URLs end up.
                var thirdParty = Security.SecretsHarvestPipeline.IsThirdPartyLocation(f.Location, run.Host);
                (conf, tier) = thirdParty
                    ? (SecurityConfidence.Tentative, SecurityFindingTier.Informational)
                    : (SecurityConfidence.Likely, SecurityFindingTier.Hygiene);
                why = thirdParty
                    ? "A third-party service key in a script or API URL is usually public by design (restricted by domain)."
                    : "URLs are kept in browser history, proxy and server logs and Referer headers.";
                fix = thirdParty
                    ? "Check in the provider's console that the key is restricted to your domains."
                    : "Send the key in a header or keep it server-side.";
            }
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "secret-" + f.Category, f.Description, f.Severity, conf, tier,
                f.Location, $"Rule {f.RuleId ?? f.Category} in {f.Source}" + (string.IsNullOrEmpty(f.Hint) ? "" : $" ({f.Hint})"),
                why, fix,
                "2 Secrets Harvest (full list, triage with SecretsHarvestTriage)", fingerprintKey: f.Fingerprint));
        }
        sec.Notes.Add($"Scanned {h.Coverage.FirstPartyScriptsScanned} first-party script(s), {h.Coverage.ResponsesScanned} response(s) in {h.ElapsedMs} ms.");
        if (context > 0) sec.Notes.Add($"{context} context item(s) (keys that are public by design) not listed; see 2 Secrets Harvest.");
        if (triaged > 0) sec.Notes.Add($"{triaged} leak(s) accepted or ignored in secrets-harvest triage.");
        sec.Notes.AddRange(h.Coverage.Warnings());
        return null;
    }

    private async Task<string?> OverviewLibraries(OverviewRun run, SecurityOverviewSection sec)
    {
        var sr = await CheckSecurity();
        foreach (var lib in sr.Vulnerable)
        {
            var worst = lib.HighestSeverity ?? Severity.Low;
            var (conf, tier) = worst >= Severity.High
                ? (SecurityConfidence.Likely, SecurityFindingTier.Exploitable)
                : worst == Severity.Medium ? (SecurityConfidence.Tentative, SecurityFindingTier.Exploitable)
                : (SecurityConfidence.Tentative, SecurityFindingTier.Informational);
            // "12" or "3.5" (often from a CDN URL) cannot place the version inside a vulnerable range.
            var partialVersion = lib.Version.Count(c => c == '.') < 2;
            if (partialVersion && conf == SecurityConfidence.Likely) conf = SecurityConfidence.Tentative;
            var cves = lib.Vulnerabilities.SelectMany(v => v.CVEs).Distinct().Take(5).ToList();
            var top = lib.Vulnerabilities.OrderByDescending(v => v.Severity).First();
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "vulnerable-library",
                $"{lib.Name} {lib.Version} has {lib.Vulnerabilities.Count} known vulnerabilit{(lib.Vulnerabilities.Count == 1 ? "y" : "ies")}",
                SecurityOverviewPolicy.SeverityLabel(worst), conf, tier, run.Url,
                (cves.Count > 0 ? string.Join(", ", cves) + ": " : "") + SecurityOverviewPolicy.Truncate(top.Summary, 200)
                + (partialVersion ? $" (only version '{lib.Version}' is known, via {lib.DetectionMethod}; check the exact version)" : ""),
                "Public exploits exist for known library bugs; whether this app is affected depends on how it uses the library.",
                top.AtOrAbove == null && top.Below != null ? $"Upgrade {lib.Name} to {top.Below} or later." : $"Upgrade {lib.Name} to the latest version.",
                "2 JavaScript Vulnerabilities", fingerprintKey: lib.Name + "@" + lib.Version));
        }
        sec.Notes.Add($"{sr.LibraryCount} librar{(sr.LibraryCount == 1 ? "y" : "ies")} detected.");
        sec.Notes.AddRange(sr.Caveats);
        return null;
    }

    #endregion

    #region Transport

    private async Task<string?> OverviewTransport(OverviewRun run, SecurityOverviewSection sec)
    {
        var dev = SecurityOverviewPolicy.IsDevelopmentHost(run.Host);
        if (!run.IsHttps)
        {
            sec.Findings.Add(dev
                ? SecurityOverviewPolicy.Make(sec.Id, "plain-http", "Development host served over plain HTTP", "info",
                    SecurityConfidence.Confirmed, SecurityFindingTier.Informational, run.Url, run.Uri.Scheme,
                    "Fine for local testing; make sure production uses HTTPS.", fingerprintKey: "http")
                : SecurityOverviewPolicy.Make(sec.Id, "plain-http", "Site is served over plain HTTP", "high",
                    SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable, run.Url, run.Url,
                    "Anyone on the network can read and change everything, including passwords and sessions.",
                    "Serve the site only over HTTPS and redirect HTTP to HTTPS.", fingerprintKey: "http"));
            return null;
        }

        try
        {
            var formJson = await RunJs(
                "JSON.stringify(Array.from(document.forms).filter(f => f.querySelector('input[type=password]')).map(f => f.action || ''))");
            foreach (var action in OverviewParseStringArray(formJson).Where(a => a.StartsWith("http:", StringComparison.OrdinalIgnoreCase)).Distinct())
                sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "password-over-http", "Password form posts to plain HTTP", "high",
                    SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable, run.Url, "form action=" + action,
                    "The password is sent unencrypted and can be read on the network.",
                    "Make the form post to an https:// URL.", fingerprintKey: action));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { }

        foreach (var e in run.Entries.Concat(ActiveTab.Network.PageEntries)
                     .Where(e => e.Url.StartsWith("http:", StringComparison.OrdinalIgnoreCase)
                                 && e.StatusCode is >= 200 and < 300
                                 && e.ResourceType.Equals("Script", StringComparison.OrdinalIgnoreCase))
                     .DistinctBy(e => e.Url).Take(5))
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "script-over-http", "Script loaded over plain HTTP", "high",
                SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable, e.Url, $"{e.Method} {e.Url} → {e.StatusCode}",
                "A network attacker can replace the script and run code in the page.",
                "Load every script over https://.", fingerprintKey: e.Url));

        var mixed = await CheckMixedContent();
        var active = mixed.Findings.Where(f => f.Severity <= MixedContentSeverity.High).ToList();
        var passive = mixed.Findings.Where(f => f.Severity > MixedContentSeverity.High).ToList();
        if (active.Count > 0)
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "mixed-active", $"{active.Count} script/frame/style reference(s) over HTTP",
                "medium", SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene, run.Url,
                string.Join(", ", active.Take(3).Select(f => $"<{f.Tag} {f.Attribute}={f.Url}>")),
                "Browsers block these, so the page is partly broken; older or embedded browsers may load them and let an attacker inject code.",
                "Change the references to https:// (or protocol-relative).", fingerprintKey: "active"));
        if (passive.Count > 0)
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "mixed-passive", $"{passive.Count} image/media reference(s) over HTTP",
                "low", SecurityConfidence.Confirmed, SecurityFindingTier.Informational, run.Url,
                string.Join(", ", passive.Take(3).Select(f => f.Url)),
                "Others on the network can see or swap these files.", "Use https:// for all resources.", fingerprintKey: "passive"));

        if (dev)
        {
            sec.Notes.Add("Development host: HTTP redirect and TLS certificate checks skipped.");
            return null;
        }
        if (!run.SendsRequests)
        {
            sec.Notes.Add("Passive mode: HTTP redirect and TLS checks skipped.");
            return null;
        }

        var httpUrl = $"http://{run.Uri.Authority.Replace(":443", "", StringComparison.Ordinal)}/";
        if (run.Uri.IsDefaultPort)
        {
            SecurityProbeHttp.FetchResult? resp = null;
            try
            {
                resp = await OverviewFetch(run, httpUrl, null, 6_000);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { }
            if (resp == null || resp.Status == 0)
                sec.Notes.Add("Plain HTTP (port 80) did not answer, which is fine.");
            else if (resp.Status is >= 200 and < 300
                     && !(resp.FinalUrl ?? "").StartsWith("https:", StringComparison.OrdinalIgnoreCase))
                sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "no-https-redirect", "The HTTP version of the site does not redirect to HTTPS",
                    "medium", SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene, httpUrl, $"GET {httpUrl} → {resp.Status}",
                    "Users who type the address without https:// stay on an unencrypted connection.",
                    "Redirect all HTTP requests to HTTPS (301) and send HSTS.", fingerprintKey: "redirect"));
        }

        var tls = await TlsIntrospectionChecker.RunAsync(this, new TlsIntrospectionChecker.IntrospectionOptions
        {
            MaxOrigins = 1,
            IncludeNetworkOrigins = false,
            CertExpiryWarningDays = 14,
            ConnectTimeoutMs = 5_000
        });
        var origin = tls.Origins.FirstOrDefault();
        if (origin?.Error != null)
            sec.Notes.Add("TLS handshake from Trowser failed, so certificate and protocol were not checked: " + origin.Error);
        else if (origin != null)
            sec.Notes.Add($"TLS: {origin.Protocol ?? "?"}, certificate valid for {origin.DaysUntilExpiry?.ToString() ?? "?"} more day(s).");
        foreach (var f in tls.Findings)
        {
            if (f.Title.Contains("handshake failed", StringComparison.OrdinalIgnoreCase)) continue;
            var expired = origin?.DaysUntilExpiry is < 0;
            var (sev, tier) = f.Category switch
            {
                "expiring-cert" when expired => ("high", SecurityFindingTier.Exploitable),
                "expiring-cert" => ("medium", SecurityFindingTier.Hygiene),
                "legacy-tls" => ("low", SecurityFindingTier.Hygiene),
                _ => (SecurityOverviewPolicy.SeverityRank(f.Severity) >= 2 ? "medium" : "low", SecurityFindingTier.Hygiene)
            };
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "tls-" + f.Category, f.Title, sev, SecurityConfidence.Confirmed, tier,
                f.Origin, f.Description, null, f.Recommendation, fingerprintKey: f.Category));
        }
        return null;
    }

    #endregion

    #region CORS and cache

    private async Task<string?> OverviewCors(OverviewRun run, SecurityOverviewSection sec)
    {
        if (!run.SendsRequests) return "passive mode: CORS needs requests with an Origin header";
        var targets = new List<string> { run.Url };
        foreach (var e in run.Entries.Where(e => e.Method == "GET" && e.StatusCode is >= 200 and < 300
                                                 && e.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase)
                                                 && SecurityOverviewPolicy.SameOrigin(e.Url, run.Url)))
        {
            if (targets.Count >= 5) break;
            if (targets.All(t => SecurityOverviewPolicy.EndpointPattern(t) != SecurityOverviewPolicy.EndpointPattern(e.Url)))
                targets.Add(e.Url);
        }

        var answered = 0;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var target in targets)
        {
            if (run.RemainingMs < 3_000) { sec.Notes.Add("Time budget ran out; not every endpoint was checked."); break; }
            var probes = SecurityOverviewPolicy.CorsProbeOrigins(target).Select(async p =>
            {
                SecurityProbeHttp.FetchResult? resp;
                try
                {
                    resp = await OverviewFetch(run, target,
                        new Dictionary<string, string> { ["Origin"] = p.Origin }, OverviewProbeTimeoutMs, includeBrowserCookies: true);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    resp = null;
                }
                return (p.Label, p.Origin, resp);
            }).ToList();
            foreach (var (label, originValue, resp) in await Task.WhenAll(probes))
            {
                if (resp == null || resp.Status == 0) continue;
                answered++;
                var h = resp.ResponseHeaders;
                var obs = new SecurityOverviewPolicy.CorsObservation(target, label, originValue,
                    OverviewHeader(h, "Access-Control-Allow-Origin"),
                    string.Equals(OverviewHeader(h, "Access-Control-Allow-Credentials")?.Trim(), "true", StringComparison.OrdinalIgnoreCase),
                    OverviewHeader(h, "Vary")?.Contains("origin", StringComparison.OrdinalIgnoreCase) == true,
                    run.CookieSession);
                var f = SecurityOverviewPolicy.ClassifyCors(obs);
                if (f != null && seen.Add(f.Fingerprint)) sec.Findings.Add(f);
            }
        }
        if (answered == 0) return "the endpoints did not answer the CORS probes";
        sec.Notes.Add($"Checked {targets.Count} endpoint(s) with look-alike, null, subdomain and http origins (GET only).");
        return null;
    }

    private async Task<string?> OverviewCache(OverviewRun run, SecurityOverviewSection sec)
    {
        if (!run.SendsRequests) return "passive mode: the cache test re-requests pages without cookies";
        if (!run.CookieSession) return "no cookie session: log in and re-run to test caching of private pages";

        static int Priority(string path) =>
            Regex.IsMatch(path, @"/(me|user|users|account|profile|settings|session|whoami)\b", RegexOptions.IgnoreCase) ? 0 : 1;
        var candidates = run.Entries
            .Where(e => e.Method == "GET" && e.StatusCode is >= 200 and < 300 && SecurityOverviewPolicy.SameOrigin(e.Url, run.Url)
                        && (e.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase) || e.ContentType.Contains("html", StringComparison.OrdinalIgnoreCase))
                        && SecurityOverviewPolicy.LooksPersonalStrong(e.ResponseBody))
            .DistinctBy(e => SecurityOverviewPolicy.EndpointPattern(e.Url))
            .OrderBy(e => Priority(e.Path))
            .Take(4)
            .ToList();
        if (candidates.Count == 0) return "no captured response with user-specific data to test; browse to a profile or account page and re-run";

        foreach (var e in candidates)
        {
            if (SecurityOverviewPolicy.IsSharedCacheable(e.ResponseHeaders))
                sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "cache-shared", "Private response may be stored by shared caches",
                    "medium", SecurityConfidence.Likely, SecurityFindingTier.Hygiene, e.Url,
                    "Cache-Control: " + OverviewHeader(e.ResponseHeaders, "Cache-Control"),
                    "A CDN or proxy may serve this user's data to someone else.",
                    "Send Cache-Control: private (or no-store) on responses with user data.", "3 Cache Probe", fingerprintKey: "shared"));

            if (run.RemainingMs < 3_000) continue;
            SecurityProbeHttp.FetchResult? resp;
            try
            {
                resp = await OverviewFetch(run, e.Url);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                continue;
            }
            if (resp == null || resp.Status is < 200 or >= 300 || !SecurityOverviewPolicy.LooksPersonalStrong(resp.Body)
                || CacheHeaderAnalyzer.BodyHash(resp.Body) != CacheHeaderAnalyzer.BodyHash(e.ResponseBody))
                continue;
            if (CacheHeaderAnalyzer.LooksLikeHit(resp.ResponseHeaders))
                sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "cache-leak", "Private data served from cache to a logged-out visitor",
                    "high", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable, e.Url,
                    "Request without cookies returned the same personal response with a cache hit",
                    "Other users can read this user's data from the cache.",
                    "Mark user-specific responses Cache-Control: private, or vary the cache key on the session.",
                    "3 Cache Probe", fingerprintKey: "leak"));
            else
                sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "no-auth-needed", "Personal data is returned without cookies",
                    "medium", SecurityConfidence.Tentative, SecurityFindingTier.Exploitable, e.Url,
                    "Request without cookies returned the same response as the logged-in request",
                    "The endpoint may not check who is asking, or the data may be public anyway.",
                    "Require a session on endpoints that return user data.", "4 Bola Across Sessions", fingerprintKey: "noauth"));
        }
        sec.Notes.Add($"Re-requested {candidates.Count} personal response(s) without cookies.");
        return null;
    }

    #endregion

    #region Exposure

    private async Task<string?> OverviewExposure(OverviewRun run, SecurityOverviewSection sec)
    {
        var reportedKinds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void AddExposure(string url, string path, int status, string? contentType, string? body)
        {
            var m = SecurityOverviewPolicy.ValidateExposure(path, status, contentType, body);
            if (m == null || !reportedKinds.Add(m.Kind + "|" + path)) return;
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "exposed-" + m.Kind, $"{m.Title} at {path}", m.Severity, m.Confidence, m.Tier,
                url, $"GET {path} → {status} {contentType}", m.Why,
                "Remove the file from the web root or block the path on the server.", fingerprintKey: m.Kind + path));
        }

        var probed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? unreachable = null;
        var origin = run.Uri.GetLeftPart(UriPartial.Authority);
        if (!run.SendsRequests)
            sec.Notes.Add("Passive mode: no paths probed.");
        else
        {
            // Path checks use Trowser's own HTTP client; without a direct answer "nothing found" would be a false pass.
            try
            {
                var probe = await OverviewFetch(run, origin + "/", null, 8_000);
                if (probe != null && probe.Status == 0) unreachable = "no response";
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                unreachable = ex.Message;
            }
        }

        if (run.SendsRequests && unreachable == null)
        {
            if (run.Options.IncludeDiscovery && run.RequestsLeft < 40)
                sec.Notes.Add($"Request budget ({run.Options.MaxRequests}) nearly used; common-path discovery skipped. Raise maxRequests.");
            else if (run.Options.IncludeDiscovery)
            {
                // Leave time for the stack-specific paths and source maps after the wordlist.
                var d = await new EndpointScanner(this).RunAsync(run.Options.Wordlist, "/", 0, spaMode: true,
                    deadline: run.Deadline.AddMilliseconds(-Math.Min(8_000, run.RemainingMs / 3)));
                run.Charge(d.ScannedCount + 1);
                foreach (var ep in d.Discovered)
                {
                    probed.Add(ep.Path);
                    AddExposure(ep.Url, ep.Path, ep.StatusCode, ep.ContentType, ep.BodySnippet);
                }
                sec.Notes.Add($"Checked {d.ScannedCount} common paths ({run.Options.Wordlist}); {d.Discovered.Count} answered, only verified files are reported. Full list: 3 Swaggering / PrintDiscoverReport().");
                if (d.SkippedByDeadline > 0)
                    sec.Notes.Add($"Time budget: {d.SkippedByDeadline} common path(s) not checked. Raise maxSeconds for full coverage.");
            }

            var extra = SecurityOverviewPolicy.TechStackPaths(run.TechNames)
                .Concat(run.Options.ExtraPaths ?? [])
                .Select(p => p.StartsWith('/') ? p : "/" + p)
                .Where(p => !probed.Contains(p))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(20)
                .ToList();
            var extraChecked = 0;
            foreach (var p in extra)
            {
                if (run.RemainingMs < 2_000) break;
                SecurityProbeHttp.FetchResult? resp;
                try
                {
                    resp = await OverviewFetch(run, origin + p, null, 6_000);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    continue;
                }
                if (resp == null) break;
                extraChecked++;
                if (resp.Status == 0) continue;
                AddExposure(origin + p, p, resp.Status, OverviewHeader(resp.ResponseHeaders, "Content-Type"),
                    resp.Body.Length > 20_000 ? resp.Body[..20_000] : resp.Body);
            }
            if (extra.Count > 0)
                sec.Notes.Add($"Checked {extraChecked} of {extra.Count} path(s) for the detected stack and extraPaths.");

            if (run.RemainingMs < 3_000)
                sec.Notes.Add("Time budget ran out; source maps were not checked. Raise maxSeconds for full coverage.");
            else
            {
                Security.SourceMapResult? maps = null;
                try
                {
                    maps = await CheckSourceMaps(scanMapSourcesForSecrets: true)
                        .WaitAsync(TimeSpan.FromMilliseconds(Math.Max(1_000, run.RemainingMs - 500)));
                }
                catch (TimeoutException)
                {
                    sec.Notes.Add("Time budget ran out while checking source maps; they were not reported. Raise maxSeconds for full coverage.");
                }
                if (maps != null)
                {
                    var refs = maps.Findings.Where(f => f.Category == "SourceMapReference").ToList();
                    foreach (var f in maps.Findings.Where(f => f.Category is "AccessibleMapFile" or "MapSourceSecret").Take(5))
                        sec.Findings.Add(f.Category == "MapSourceSecret"
                            ? SecurityOverviewPolicy.Make(sec.Id, "sourcemap-secret", "Secret in a source map", "high", SecurityConfidence.Likely,
                                SecurityFindingTier.Exploitable, f.Url, f.Detail ?? f.Description, "Anyone can download the source map and the secret.",
                                f.Recommendation, "2 Secrets Harvest", fingerprintKey: f.Url)
                            : SecurityOverviewPolicy.Make(sec.Id, "sourcemap", "Source map is publicly downloadable", "low", SecurityConfidence.Confirmed,
                                SecurityFindingTier.Hygiene, f.Url, f.Detail ?? f.Description,
                                "Gives attackers the original source code, comments and internal paths.",
                                f.Recommendation ?? "Do not deploy .map files to production, or restrict access to them.", fingerprintKey: "map"));
                    if (refs.Count > 0)
                        sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "sourcemap-reference", $"{refs.Count} script(s) reference a source map",
                            "info", SecurityConfidence.Confirmed, SecurityFindingTier.Informational, run.Url,
                            string.Join(", ", refs.Take(3).Select(f => f.Url)), "Only a reference; the map itself may not be reachable.",
                            fingerprintKey: "ref"));
                    foreach (var f in maps.Findings.Where(f => f.Category == "DebugMode").Take(3))
                        sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "debug-mode", f.Description, "info", SecurityConfidence.Tentative,
                            SecurityFindingTier.Informational, f.Url ?? run.Url, f.Detail, fix: f.Recommendation, fingerprintKey: f.Description));
                }
            }
        }

        var errors = 0;
        foreach (var e in run.Entries.Where(e => !string.IsNullOrEmpty(e.ResponseBody)).Take(300))
        {
            var label = SecurityOverviewPolicy.FindErrorDisclosure(e.ResponseBody);
            if (label == null) continue;
            if (++errors > 5) break;
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "error-disclosure", $"Detailed error in a response ({label})", "low",
                SecurityConfidence.Likely, SecurityFindingTier.Hygiene, e.Url, $"{e.Method} {e.Path} → {e.StatusCode}: {label}",
                "Stack traces and debug pages reveal code paths, versions and sometimes secrets.",
                "Show a generic error page in production and log the details on the server.", fingerprintKey: label));
        }
        if (unreachable != null)
            return $"Trowser's HTTP client could not reach {origin} ({SecurityOverviewPolicy.Truncate(unreachable, 120)}); " +
                   "exposed files were not checked (only error pages in captured traffic were)";
        return null;
    }

    #endregion

    #region Clickjacking, methods, client, site-wide

    private async Task<string?> OverviewClickjacking(OverviewRun run, SecurityOverviewSection sec)
    {
        if (run.DocHeaders == null)
        {
            var hr = await CheckSecurityHeaders();
            if (!hr.FetchSucceeded) return "the page's response headers were not captured; reload the page and re-run";
            run.DocHeaders = new Dictionary<string, string>(hr.RawHeaders, StringComparer.OrdinalIgnoreCase);
        }
        var fp = ClickjackTester.AnalyzeFrameProtection(new Dictionary<string, string>(run.DocHeaders, StringComparer.OrdinalIgnoreCase));
        if (!fp.MissingProtection)
        {
            sec.Notes.Add(fp.HasCspFrameAncestors ? "Protected by CSP frame-ancestors." : $"Protected by X-Frame-Options: {fp.XFrameOptions}.");
            return null;
        }

        var hasUi = false;
        try
        {
            var r = await RunJs(
                "String(document.querySelectorAll('form, button, input[type=submit], [role=button], a[href^=\"javascript:\"]').length)");
            hasUi = int.TryParse(r.Trim('"'), out var n) && n > 0;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { }

        var sameSiteNone = run.Cookies.Any(c => c.IsAuth && c.SameSite is "none" or "no_restriction");
        const string fix = "Send Content-Security-Policy: frame-ancestors 'self' (and X-Frame-Options: DENY for old browsers).";
        if (run.LoggedIn && run.CookieSession && sameSiteNone && hasUi)
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "clickjacking", "Logged-in pages can be framed by other sites", "medium",
                SecurityConfidence.Likely, SecurityFindingTier.Exploitable, run.Url,
                "No X-Frame-Options or frame-ancestors; login cookie is SameSite=None; page has buttons or forms",
                "Another site can show this page invisibly and trick the user into clicking its buttons.", fix,
                "A14 Other (ClickjackTest)", fingerprintKey: "frame"));
        else if (hasUi)
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "clickjacking", "Page can be framed by other sites", "low",
                SecurityConfidence.Likely, SecurityFindingTier.Hygiene, run.Url, "No X-Frame-Options or frame-ancestors",
                run.CookieSession
                    ? "The login cookie is not SameSite=None, so a framed page is normally logged out; still worth fixing."
                    : "Matters once the page has actions a logged-in user can be tricked into.", fix, fingerprintKey: "frame"));
        else
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "clickjacking", "Page can be framed (no buttons or forms on it)", "info",
                SecurityConfidence.Confirmed, SecurityFindingTier.Informational, run.Url, "No X-Frame-Options or frame-ancestors",
                fix: fix, fingerprintKey: "frame"));
        return null;
    }

    private async Task<string?> OverviewMethods(OverviewRun run, SecurityOverviewSection sec)
    {
        if (!run.SendsRequests) return "passive mode: no method probes";
        var methods = run.Active ? null : HttpMethodsSecurityProbe.ReadOnlyMethods;
        var r = await HttpMethodsSecurityProbe.RunAsync(run.Url, TimeSpan.FromSeconds(Math.Clamp(run.RemainingMs / 1000 - 1, 2, 8)), methods);
        run.Charge(r.Results.Count);
        if (r.Results.Count > 0 && r.Results.All(x => x.Error != null))
            return "the server did not answer Trowser's HTTP client: " + r.Results[0].Error;
        foreach (var row in r.Results.Where(x => x.Security != null))
        {
            sec.Findings.Add(row.Method == "TRACE" || row.Method == "OPTIONS"
                ? SecurityOverviewPolicy.Make(sec.Id, "trace", "HTTP TRACE is enabled", "low", SecurityConfidence.Likely,
                    SecurityFindingTier.Hygiene, run.Url, row.Security,
                    "TRACE echoes the request, which old attacks used to read cookies; modern browsers block it.",
                    "Disable TRACE on the web server or proxy.", fingerprintKey: "trace")
                : SecurityOverviewPolicy.Make(sec.Id, "method-" + row.Method.ToLowerInvariant(), $"{row.Method} is accepted on the page URL",
                    "medium", SecurityConfidence.Tentative, SecurityFindingTier.Exploitable, run.Url, $"{row.Method} → {row.Status}: {row.Security}",
                    "If the server really acts on it without login, anyone could change or delete content.",
                    "Reject methods the page does not need (405).", fingerprintKey: row.Method));
        }
        sec.Notes.Add($"Sent {string.Join(", ", r.Results.Select(x => x.Method))} without cookies. Allowed: {string.Join(", ", r.AllowedMethods)}."
                      + (run.Active ? "" : " PUT/DELETE/PATCH are only sent in active mode."));
        return null;
    }

    private async Task<string?> OverviewClient(OverviewRun run, SecurityOverviewSection sec)
    {
        var x = await CheckXss();
        var leads = x.Findings.Where(f => f.Severity >= XssSeverity.Medium).ToList();
        if (leads.Count > 0)
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "dom-leads", $"{leads.Count} DOM pattern(s) worth a closer look", "info",
                SecurityConfidence.Tentative, SecurityFindingTier.Informational, run.Url,
                string.Join("; ", leads.Select(f => f.Category).Distinct().Take(5)),
                "Patterns such as inline handlers or innerHTML sinks are not bugs by themselves; a flow test shows if input reaches them.",
                next: "3 Dom Flows", fingerprintKey: "dom"));
        else sec.Notes.Add("No risky DOM patterns found on this page.");
        return null;
    }

    private Task<string?> OverviewSiteWide(OverviewRun run, SecurityOverviewSection sec)
    {
        if (!run.Options.IncludeShadow) return Task.FromResult<string?>("excluded by options (includeShadow: false)");
        var shadow = SecurityShadow;
        if (shadow == null)
            return Task.FromResult<string?>("Shadow is off; turn it on and browse the site to cover more pages than this one");
        var current = run.Uri.GetLeftPart(UriPartial.Path);
        var findings = shadow.GetFindings()
            .Where(f => SecurityOverviewPolicy.SameHost(f.Url, run.Host)
                        && !(Uri.TryCreate(f.Url, UriKind.Absolute, out var u) && u.GetLeftPart(UriPartial.Path) == current))
            .OrderByDescending(f => f.Severity)
            .Take(20)
            .ToList();
        foreach (var f in findings)
        {
            var high = f.Severity >= Severity.High;
            var path = Uri.TryCreate(f.Url, UriKind.Absolute, out var u) ? u.AbsolutePath : f.Url;
            sec.Findings.Add(SecurityOverviewPolicy.Make(sec.Id, "shadow-" + f.Audit, $"{f.Title} ({path})",
                high ? "medium" : "info", SecurityConfidence.Tentative,
                high ? SecurityFindingTier.Hygiene : SecurityFindingTier.Informational, f.Url, f.Description,
                "Seen by Shadow while browsing another page.", f.Recommendation, fingerprintKey: f.Title));
        }
        sec.Notes.Add(findings.Count == 0 ? "Shadow has no findings for other pages of this host." : $"{findings.Count} Shadow finding(s) from other pages.");
        return Task.FromResult<string?>(null);
    }

    #endregion

    #region Helpers

    private static string? OverviewHeader(IReadOnlyDictionary<string, string>? headers, string name)
    {
        if (headers == null) return null;
        if (headers.TryGetValue(name, out var v)) return v;
        foreach (var (k, value) in headers)
            if (k.Equals(name, StringComparison.OrdinalIgnoreCase)) return value;
        return null;
    }

    private static string OverviewStr(Dictionary<string, object> d, string key) =>
        d.TryGetValue(key, out var v) && v != null
            ? v is JsonElement je ? (je.ValueKind == JsonValueKind.String ? je.GetString() ?? "" : je.ToString()) : v.ToString() ?? ""
            : "";

    private static bool OverviewBool(Dictionary<string, object> d, string key) =>
        d.TryGetValue(key, out var v) && v switch
        {
            bool b => b,
            JsonElement { ValueKind: JsonValueKind.True } => true,
            string s => s.Equals("true", StringComparison.OrdinalIgnoreCase),
            _ => false
        };

    /// <summary>Parse a JSON string array returned by RunJs (raw or JSON-quoted).</summary>
    private static List<string> OverviewParseStringArray(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            var text = json.Trim();
            if (text.StartsWith('"')) text = JsonSerializer.Deserialize<string>(text) ?? "[]";
            return JsonSerializer.Deserialize<List<string>>(text) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    #endregion
}
