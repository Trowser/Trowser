using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Trowser.Security.Overview;

/// <summary>
/// Rules of the security overview. Pure functions: they decide tier, confidence and verdict, so they can be
/// unit-tested without a browser. The runner gathers evidence; this class judges it.
/// </summary>
public static class SecurityOverviewPolicy
{
    public static int SeverityRank(string? severity) => (severity ?? "").Trim().ToLowerInvariant() switch
    {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0
    };

    public static string SeverityLabel(Severity s) => s.ToString().ToLowerInvariant();

    /// <summary>
    /// FAIL: exploitable tier, confidence and severity at or above the minimums.
    /// WARN: hygiene (low and up), or exploitable below the minimums.
    /// INFO: everything else.
    /// </summary>
    public static string Judge(string tier, string severity, string confidence,
        string minSeverity = "medium", string minConfidence = SecurityConfidence.Likely)
    {
        tier = SecurityFindingTier.Normalize(tier);
        if (tier == SecurityFindingTier.Informational || SeverityRank(severity) == 0)
            return OverviewVerdict.Info;
        if (tier == SecurityFindingTier.Exploitable
            && SeverityRank(severity) >= SeverityRank(minSeverity)
            && SecurityConfidence.MeetsMinimum(confidence, minConfidence))
            return OverviewVerdict.Fail;
        return OverviewVerdict.Warn;
    }

    public static SecurityOverviewFinding Make(
        string section, string category, string title, string severity, string confidence, string tier,
        string? endpoint = null, string? evidence = null, string? why = null, string? fix = null, string? next = null,
        string? fingerprintKey = null)
    {
        var f = new SecurityOverviewFinding
        {
            Section = section,
            Category = category,
            Title = title,
            Severity = (severity ?? "info").Trim().ToLowerInvariant(),
            Confidence = SecurityConfidence.Normalize(confidence),
            Tier = SecurityFindingTier.Normalize(tier),
            Endpoint = endpoint,
            Evidence = evidence == null ? null : Truncate(evidence, 400),
            Why = why,
            Fix = fix,
            Next = next
        };
        f.Fingerprint = Fingerprint(section, category, EndpointPattern(endpoint), fingerprintKey ?? title);
        return f;
    }

    /// <summary>Apply <see cref="Judge"/> with the run's thresholds.</summary>
    public static void ApplyVerdict(SecurityOverviewFinding f, string minSeverity, string minConfidence) =>
        f.Verdict = Judge(f.Tier, f.Severity, f.Confidence, minSeverity, minConfidence);

    /// <summary>Section verdict: worst finding verdict; pass when the section only has info.</summary>
    public static string SectionVerdict(IEnumerable<SecurityOverviewFinding> findings)
    {
        var worst = OverviewVerdict.Pass;
        foreach (var f in findings)
        {
            if (f.Verdict == OverviewVerdict.Fail) return OverviewVerdict.Fail;
            if (f.Verdict == OverviewVerdict.Warn) worst = OverviewVerdict.Warn;
        }
        return worst;
    }

    #region Fingerprints

    /// <summary>12-byte hex SHA-256 of the parts. Stable across processes (string.GetHashCode is not).</summary>
    public static string Fingerprint(params string?[] parts)
    {
        var joined = string.Join("\u001f", parts.Select(p => (p ?? "").Trim().ToLowerInvariant()));
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(joined));
        return Convert.ToHexString(hash, 0, 12);
    }

    private static readonly Regex NumericSegment = new(@"(?<=/)(\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{24,})(?=/|$)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Host plus path with ids replaced by {id}; no query. Keeps fingerprints stable when ids change.</summary>
    public static string EndpointPattern(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return "";
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return url.Trim().ToLowerInvariant();
        var path = NumericSegment.Replace(u.AbsolutePath, "{id}");
        return (u.Host + path).ToLowerInvariant();
    }

    #endregion

    #region Hosts

    /// <summary>localhost, loopback, private ranges, *.local, *.test: plain HTTP there is a dev setup, not a finding.</summary>
    public static bool IsDevelopmentHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        var h = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (h is "localhost" or "127.0.0.1" or "::1" or "[::1]") return true;
        if (h.EndsWith(".localhost") || h.EndsWith(".local") || h.EndsWith(".test") || h.EndsWith(".internal")
            || h.EndsWith(".lan") || h.EndsWith(".home.arpa"))
            return true;
        if (System.Net.IPAddress.TryParse(h.Trim('[', ']'), out var ip))
        {
            var b = ip.GetAddressBytes();
            if (b.Length == 4)
                return b[0] == 10 || b[0] == 127 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                       || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || System.Net.IPAddress.IsLoopback(ip);
        }
        return false;
    }

    public static bool SameOrigin(string? a, string? b) =>
        Uri.TryCreate(a, UriKind.Absolute, out var ua) && Uri.TryCreate(b, UriKind.Absolute, out var ub)
        && ua.Scheme.Equals(ub.Scheme, StringComparison.OrdinalIgnoreCase)
        && ua.Host.Equals(ub.Host, StringComparison.OrdinalIgnoreCase) && ua.Port == ub.Port;

    public static bool SameHost(string? url, string host) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Host.Equals(host, StringComparison.OrdinalIgnoreCase);

    #endregion

    #region CSP

    public const string CspNone = "none";
    public const string CspBypassable = "bypassable";
    public const string CspPartial = "partial";
    public const string CspStrong = "strong";

    public sealed record CspGrade(string Grade, List<string> Reasons, string? Policy);

    private static readonly string[] CspBypassHosts =
    [
        "ajax.googleapis.com", "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "*.googleapis.com",
        "www.google.com", "*.google.com", "accounts.google.com", "raw.githubusercontent.com", "*.github.io",
        "*.firebaseapp.com", "*.herokuapp.com", "*.appspot.com", "*.amazonaws.com", "*.cloudfront.net",
        "*.azurewebsites.net", "*.vercel.app", "*.netlify.app", "storage.googleapis.com"
    ];

    /// <summary>
    /// Grade the Content Security Policy as an XSS defence. Several enforced policies all apply, so the best
    /// grade among them counts. Report-only policies are not enforced and count as none.
    /// </summary>
    public static CspGrade GradeCsp(IEnumerable<string>? enforcedPolicies, string? reportOnly = null)
    {
        var policies = (enforcedPolicies ?? [])
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .SelectMany(SplitPolicies)
            .ToList();
        if (policies.Count == 0)
        {
            var reason = string.IsNullOrWhiteSpace(reportOnly)
                ? "No Content-Security-Policy header or meta tag."
                : "Only Content-Security-Policy-Report-Only is set; it reports but does not block.";
            return new CspGrade(CspNone, [reason], null);
        }

        CspGrade? best = null;
        foreach (var policy in policies)
        {
            var g = GradeOne(policy);
            if (best == null || GradeRank(g.Grade) > GradeRank(best.Grade)) best = g;
        }
        return best!;
    }

    private static int GradeRank(string grade) => grade switch
    {
        CspStrong => 3,
        CspPartial => 2,
        CspBypassable => 1,
        _ => 0
    };

    private static IEnumerable<string> SplitPolicies(string header) =>
        // Several CSP headers are folded into one value separated by commas.
        Regex.Split(header, @",(?=\s*[a-z-]+-src\b|\s*default-src\b|\s*base-uri\b|\s*frame-ancestors\b|\s*object-src\b|\s*upgrade-insecure|\s*report-)",
            RegexOptions.IgnoreCase).Where(p => !string.IsNullOrWhiteSpace(p));

    public static Dictionary<string, List<string>> ParseCsp(string policy)
    {
        var dirs = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in policy.Split(';'))
        {
            var tokens = part.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0) continue;
            // The first occurrence of a directive wins.
            dirs.TryAdd(tokens[0].ToLowerInvariant(), tokens.Skip(1).ToList());
        }
        return dirs;
    }

    private static CspGrade GradeOne(string policy)
    {
        var dirs = ParseCsp(policy);
        var reasons = new List<string>();
        var script = dirs.TryGetValue("script-src", out var s) ? s : dirs.TryGetValue("default-src", out var d) ? d : null;
        if (script == null)
            return new CspGrade(CspBypassable, ["No script-src or default-src: the policy does not restrict scripts."], policy);

        var lower = script.Select(t => t.ToLowerInvariant()).ToList();
        var nonceOrHash = lower.Any(t => t.StartsWith("'nonce-") || t.StartsWith("'sha256-") || t.StartsWith("'sha384-") || t.StartsWith("'sha512-"));
        var strictDynamic = lower.Contains("'strict-dynamic'");
        var bypass = false;

        if (lower.Contains("'unsafe-inline'") && !nonceOrHash)
        {
            bypass = true;
            reasons.Add("script-src allows 'unsafe-inline', so injected inline scripts run.");
        }
        if (!strictDynamic)
        {
            foreach (var t in lower.Where(t => t is "*" or "http:" or "https:" or "data:" or "http://*" or "https://*"))
            {
                bypass = true;
                reasons.Add($"script-src allows {t}, so scripts load from almost anywhere.");
            }
            foreach (var host in lower.Select(HostOf).Where(h => h != null).Distinct())
            {
                if (CspBypassHosts.Any(b => b == host || (b.StartsWith("*.") && host!.EndsWith(b[1..]))))
                {
                    bypass = true;
                    reasons.Add($"script-src allows {host}, which serves JSONP or AngularJS that can bypass CSP.");
                }
            }
        }
        if (bypass)
            return new CspGrade(CspBypassable, reasons, policy);

        if (lower.Contains("'unsafe-eval'"))
            reasons.Add("script-src allows 'unsafe-eval'.");
        var obj = dirs.TryGetValue("object-src", out var o) ? o : dirs.TryGetValue("default-src", out var d2) ? d2 : null;
        if (obj == null || obj.Any(t => t is "*" or "data:" or "http:" or "https:"))
            reasons.Add("object-src is not restricted (set object-src 'none').");
        if (!dirs.ContainsKey("base-uri"))
            reasons.Add("base-uri is missing (set base-uri 'self' or 'none').");

        return new CspGrade(reasons.Count > 0 ? CspPartial : CspStrong, reasons, policy);
    }

    private static string? HostOf(string token)
    {
        if (token.StartsWith('\'') || token.EndsWith(':')) return null;
        var t = token;
        var scheme = t.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0) t = t[(scheme + 3)..];
        var slash = t.IndexOf('/');
        if (slash >= 0) t = t[..slash];
        var colon = t.LastIndexOf(':');
        if (colon > 0) t = t[..colon];
        return t.Length == 0 ? null : t;
    }

    #endregion

    #region Cookies

    private static readonly string[] NonAuthCookiePrefixes =
    [
        "_ga", "_gid", "_gat", "_gcl", "_fbp", "_fbc", "_hj", "_clck", "_clsk", "_uet", "ai_session", "ai_user",
        "amcv_", "amcvs_", "s_cc", "s_sq", "s_fid", "optanon", "cookieconsent", "cookielawinfo", "cookie_consent",
        "cookie-consent", "consent", "euconsent", "cookiebot", "__cf_bm", "cf_clearance", "__cfruid", "_cfuvid",
        "awsalb", "arraffinity", "ak_bmsc", "bm_sv", "bm_sz", "_abck", "incap_ses", "visid_incap", "nlbi_", "mp_",
        "ajs_", "intercom-", "__stripe", "_dd_s", "dtcookie", "rxvt", "dtpc", "dtsa", "dtlatc", "__utm", "_pk_",
        "lang", "locale", "i18n", "theme", "timezone", "csrf", "xsrf", "_csrf", "__requestverificationtoken",
        ".aspnetcore.antiforgery", "x-csrf", "tracking", "hubspot", "__hs", "hs_", "_tt_", "_pin_", "li_", "bcookie",
        "lidc", "test_cookie", "nid", "1p_jar"
    ];

    private static readonly string[] ExtraAuthCookieTokens =
    [
        ".aspnetcore.cookies", ".aspnetcore.identity", ".aspxauth", "remember_", "wordpress_logged_in", "wordpress_sec",
        "keycloak_", "identity"
    ];

    public static bool IsKnownNonAuthCookie(string name)
    {
        var n = (name ?? "").Trim().ToLowerInvariant();
        return NonAuthCookiePrefixes.Any(p => n.StartsWith(p, StringComparison.Ordinal))
               || n.Contains("consent", StringComparison.Ordinal) || n.Contains("csrf", StringComparison.Ordinal)
               || n.Contains("xsrf", StringComparison.Ordinal) || n.Contains("antiforgery", StringComparison.Ordinal);
    }

    /// <summary>
    /// Whether a cookie probably carries the login session. Explicit lists win; known analytics, consent,
    /// load-balancer and CSRF cookies never count; otherwise the name or a login response decides, and short
    /// values (flags, locales) never count.
    /// </summary>
    public static bool IsLikelyAuthCookie(string name, string? value, bool setByLoginResponse = false,
        IReadOnlyCollection<string>? authNames = null, IReadOnlyCollection<string>? ignoreNames = null)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        if (ignoreNames?.Any(n => n.Equals(name, StringComparison.OrdinalIgnoreCase)) == true) return false;
        if (authNames?.Any(n => n.Equals(name, StringComparison.OrdinalIgnoreCase)) == true) return true;
        if (IsKnownNonAuthCookie(name)) return false;
        var len = (value ?? "").Length;
        if (len < 12) return false;
        if (setByLoginResponse && len >= 16) return true;
        var lower = name.ToLowerInvariant();
        return SessionCookieDetector.IsSessionCookieName(name)
               || ExtraAuthCookieTokens.Any(t => lower.Contains(t, StringComparison.Ordinal));
    }

    public static bool IsLoginUrl(string? url)
    {
        if (string.IsNullOrEmpty(url)) return false;
        var u = url.ToLowerInvariant();
        return u.Contains("login") || u.Contains("signin") || u.Contains("sign-in") || u.Contains("/auth")
               || u.Contains("/session") || u.Contains("/token") || u.Contains("logon") || u.Contains("authenticate")
               || u.Contains("/oauth") || u.Contains("/connect/") || u.Contains("callback");
    }

    #endregion

    #region CORS

    public const string OriginArbitrary = "arbitrary";
    public const string OriginNull = "null";
    public const string OriginSuffix = "suffix";
    public const string OriginPrefix = "prefix";
    public const string OriginSubdomain = "subdomain";
    public const string OriginHttp = "http-downgrade";

    /// <summary>Probe origins for a target URL: label and Origin header value.</summary>
    public static List<(string Label, string Origin)> CorsProbeOrigins(string targetUrl)
    {
        var list = new List<(string, string)> { (OriginArbitrary, CorsSweep.AttackerOrigin), (OriginNull, "null") };
        if (Uri.TryCreate(targetUrl, UriKind.Absolute, out var u))
        {
            list.Add((OriginSuffix, $"https://{u.Host}.evil-cors-probe.trowser.test"));
            list.Add((OriginPrefix, $"https://evil-cors-probe{u.Host}"));
            list.Add((OriginSubdomain, $"https://evil-cors-probe.{u.Host}"));
            if (u.Scheme == Uri.UriSchemeHttps)
                list.Add((OriginHttp, $"http://{u.Authority}"));
        }
        return list;
    }

    public sealed record CorsObservation(
        string Url, string Label, string Origin, string? AllowOrigin, bool AllowCredentials, bool VaryOrigin,
        bool CookieSession);

    /// <summary>
    /// Judge one CORS response. Wildcard is information (browsers never send cookies with it).
    /// Reflecting an untrusted origin with credentials is exploitable only when the site uses cookies for the
    /// session; trusting subdomains or http is hygiene.
    /// </summary>
    public static SecurityOverviewFinding? ClassifyCors(CorsObservation o)
    {
        var acao = o.AllowOrigin?.Trim();
        if (string.IsNullOrEmpty(acao)) return null;
        var path = Uri.TryCreate(o.Url, UriKind.Absolute, out var u) ? u.AbsolutePath : o.Url;
        const string fix = "Allow only an explicit list of trusted origins; never echo the Origin header back.";

        if (acao == "*")
            return Make(OverviewSections.Cors, "cors-wildcard", $"Any website can read {path} (without cookies)",
                "info", SecurityConfidence.Confirmed, SecurityFindingTier.Informational, o.Url,
                "Access-Control-Allow-Origin: *" + (o.AllowCredentials ? " (credentials ignored by browsers)" : ""),
                "Fine for public data; browsers never send cookies to a wildcard origin.", fingerprintKey: "wildcard");

        if (!acao.Equals(o.Origin, StringComparison.OrdinalIgnoreCase)) return null;

        var untrusted = o.Label is OriginArbitrary or OriginNull or OriginSuffix or OriginPrefix;
        var evidence = $"Origin: {o.Origin} → Access-Control-Allow-Origin: {acao}"
                       + (o.AllowCredentials ? ", Access-Control-Allow-Credentials: true" : "")
                       + (o.VaryOrigin ? "" : " (no Vary: Origin)");
        var who = o.Label switch
        {
            OriginNull => "Sandboxed pages (Origin: null)",
            OriginSuffix => "Look-alike domains that end with your host name",
            OriginPrefix => "Look-alike domains that start with another name",
            OriginSubdomain => "Any subdomain",
            OriginHttp => "The http:// version of the site",
            _ => "Any website"
        };

        if (untrusted && o.AllowCredentials && o.CookieSession)
            return Make(OverviewSections.Cors, "cors-reflected-credentials",
                $"{who} can read {path} with the user's cookies", "high", SecurityConfidence.Confirmed,
                SecurityFindingTier.Exploitable, o.Url, evidence,
                "A malicious page the user visits can call this endpoint as the user and read the response.",
                fix, "Specialized: 3 Xssi Scan / browser_security_cors for the full sweep", fingerprintKey: o.Label);

        if (untrusted && o.AllowCredentials)
            return Make(OverviewSections.Cors, "cors-reflected-credentials",
                $"{who} is allowed with credentials on {path}", "medium", SecurityConfidence.Tentative,
                SecurityFindingTier.Exploitable, o.Url, evidence,
                "No cookie session was detected, so an attacker may not get the user's data; it is unsafe if cookies are added later.",
                fix, fingerprintKey: o.Label);

        if (!untrusted && o.AllowCredentials)
            return Make(OverviewSections.Cors, "cors-trusted-credentials",
                $"{who} can read {path} with the user's cookies", "medium", SecurityConfidence.Likely,
                SecurityFindingTier.Hygiene, o.Url, evidence,
                o.Label == OriginHttp
                    ? "A network attacker who controls plain-HTTP traffic can read the response."
                    : "Exploitable if any subdomain has an XSS or can be taken over.",
                fix, fingerprintKey: o.Label);

        return Make(OverviewSections.Cors, "cors-reflected", $"{who} can read {path} (without cookies)", "info",
            SecurityConfidence.Confirmed, SecurityFindingTier.Informational, o.Url, evidence,
            "Only a problem if the response holds data protected by something other than cookies (IP allow-list, intranet).",
            fingerprintKey: o.Label);
    }

    #endregion

    #region Exposure

    public sealed record ExposureMatch(string Kind, string Title, string Severity, string Confidence, string Tier, string Why);

    private static readonly Regex EnvLine = new(@"^\s*(export\s+)?[A-Z][A-Z0-9_]{1,60}\s*=", RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex SecretEnvKey = new(@"^\s*(export\s+)?[A-Z0-9_]*(PASS|SECRET|KEY|TOKEN|PWD|CREDENTIAL)[A-Z0-9_]*\s*=\s*\S", RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex HtpasswdLine = new(@"^[\w.@-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[56]\$|[./0-9A-Za-z]{13}$)", RegexOptions.Multiline | RegexOptions.Compiled);

    /// <summary>
    /// A path counts as exposed only when its content looks like the file. Returns null for a SPA shell,
    /// a login page, or anything else that does not match, so catch-all 200 responses never become findings.
    /// </summary>
    public static ExposureMatch? ValidateExposure(string path, int status, string? contentType, string? body)
    {
        if (status is < 200 or >= 300) return null;
        var p = (path ?? "").ToLowerInvariant();
        var b = body ?? "";
        var trimmed = b.TrimStart();
        var looksHtml = trimmed.StartsWith("<!doctype html", StringComparison.OrdinalIgnoreCase)
                        || trimmed.StartsWith("<html", StringComparison.OrdinalIgnoreCase);

        if (p.EndsWith("/.git/head") && (trimmed.StartsWith("ref: refs/") || Regex.IsMatch(trimmed, @"^[0-9a-f]{40}\s*$")))
            return new("git", "Git repository is downloadable", "high", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                "Anyone can download the source code and history, often with credentials in old commits.");
        if (p.EndsWith("/.git/config") && b.Contains("[core]"))
            return new("git", "Git repository is downloadable", "high", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                "Anyone can download the source code and history, often with credentials in old commits.");
        if ((p.EndsWith("/.env") || p.Contains("/.env.")) && !looksHtml && EnvLine.Matches(b).Count >= 2)
            return SecretEnvKey.IsMatch(b)
                ? new("env", "Environment file with secrets is public", "high", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                    "It holds keys or passwords (names like *_SECRET, *_PASSWORD) that give direct access to back-end systems.")
                : new("env", "Environment file is public", "medium", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                    "It reveals configuration; check that no value is a secret.");
        if (p.EndsWith(".htpasswd") && HtpasswdLine.IsMatch(b))
            return new("htpasswd", "Password file (.htpasswd) is public", "high", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                "Password hashes can be cracked offline.");
        if (b.Contains("-----BEGIN") && b.Contains("PRIVATE KEY-----"))
            return new("private-key", "Private key is public", "critical", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                "Whoever has the key can impersonate the server or decrypt traffic.");
        if ((p.Contains("wp-config") || p.EndsWith(".php.bak") || p.EndsWith(".php~")) && b.Contains("DB_PASSWORD"))
            return new("config-backup", "Configuration backup with database password is public", "critical", SecurityConfidence.Confirmed,
                SecurityFindingTier.Exploitable, "The database password is readable by anyone.");
        if ((p.EndsWith(".sql") || p.Contains("dump") || p.Contains("backup")) && !looksHtml
            && Regex.IsMatch(b, @"(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)", RegexOptions.IgnoreCase))
            return new("db-dump", "Database dump is public", "high", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                "It can contain user data and password hashes.");
        if ((p.EndsWith(".zip") || p.EndsWith(".tar") || p.EndsWith(".tar.gz") || p.EndsWith(".tgz") || p.EndsWith(".gz") || p.EndsWith(".rar") || p.EndsWith(".7z"))
            && !looksHtml && (b.StartsWith("PK\u0003\u0004") || b.StartsWith("\u001f\u008b") || b.StartsWith("\u001f\ufffd")
                              || (contentType ?? "").Contains("zip") || (contentType ?? "").Contains("gzip") || (contentType ?? "").Contains("x-tar")
                              || (contentType ?? "").Contains("octet-stream")))
            return new("archive", "Backup archive is downloadable", "high", SecurityConfidence.Likely, SecurityFindingTier.Exploitable,
                "Backups often contain source code, configuration and credentials.");
        if (p.Contains("actuator") && (b.Contains("\"propertySources\"") || b.Contains("\"activeProfiles\"")))
            return new("actuator-env", "Spring Boot /actuator/env is public", "high", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                "It lists configuration properties, often including credentials and internal hosts.");
        if (p.Contains("heapdump") && !looksHtml && (contentType ?? "").Contains("octet-stream"))
            return new("heapdump", "Java heap dump is downloadable", "high", SecurityConfidence.Likely, SecurityFindingTier.Exploitable,
                "Heap dumps contain session tokens, passwords and user data from memory.");
        if (p.Contains("actuator") && b.Contains("\"_links\""))
            return new("actuator", "Spring Boot actuator index is public", "low", SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene,
                "It lists management endpoints; check that none of them leak data.");
        if (b.Contains("PHP Version") && (b.Contains("phpinfo()") || b.Contains("PHP License") || p.Contains("phpinfo") || p.Contains("info.php")))
            return new("phpinfo", "phpinfo() page is public", "medium", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                "It reveals server paths, versions, environment variables and sometimes secrets.");
        if (b.Contains("Apache Server Status") || (p.Contains("server-status") && b.Contains("Server uptime")))
            return new("server-status", "Apache server-status is public", "medium", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                "It shows live requests, including URLs with tokens and client IPs.");
        if (p.Contains("elmah.axd") && b.Contains("Error Log for"))
            return new("elmah", "ELMAH error log is public", "high", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                "Error logs contain stack traces, cookies and request data.");
        if (p.Contains("trace.axd") && b.Contains("Application Trace"))
            return new("trace-axd", "ASP.NET trace.axd is public", "high", SecurityConfidence.Confirmed, SecurityFindingTier.Exploitable,
                "It shows recent requests, including session cookies.");
        if (Regex.IsMatch(b, @"<title>\s*Index of /", RegexOptions.IgnoreCase))
            return new("dir-listing", "Directory listing is enabled", "low", SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene,
                "Anyone can browse the files in the folder, including ones not meant to be linked.");
        if ((p.Contains("swagger") || p.Contains("api-docs") || p.Contains("openapi")) && !looksHtml
            && (b.Contains("\"openapi\"") || b.Contains("\"swagger\"") || b.StartsWith("openapi:") || b.StartsWith("swagger:")))
            return new("api-docs", "API description (OpenAPI) is public", "info", SecurityConfidence.Confirmed, SecurityFindingTier.Informational,
                "Not a vulnerability by itself; it maps every endpoint. Use it with 3 Swaggering.");
        if ((p.Contains("swagger") || p.Contains("api-docs")) && b.Contains("swagger-ui", StringComparison.OrdinalIgnoreCase))
            return new("api-docs", "Swagger UI is public", "info", SecurityConfidence.Confirmed, SecurityFindingTier.Informational,
                "Not a vulnerability by itself; it maps every endpoint.");
        if (p.EndsWith("package.json") && !looksHtml && b.Contains("\"dependencies\""))
            return new("manifest", "package.json is public", "info", SecurityConfidence.Confirmed, SecurityFindingTier.Informational,
                "Reveals dependency versions.");
        return null;
    }

    private static readonly (Regex Pattern, string Label)[] ErrorSignatures =
    [
        (new Regex(@"\bat [\w.$]+\([\w$]+\.java:\d+\)", RegexOptions.Compiled), "Java stack trace"),
        (new Regex(@"Traceback \(most recent call last\)", RegexOptions.Compiled), "Python traceback"),
        (new Regex(@"\bat [\w.<>`]+\(.*\) in .*\.cs:line \d+", RegexOptions.Compiled), ".NET stack trace with source paths"),
        (new Regex(@"(Fatal error|Parse error|Warning): .{1,200} in .{1,200} on line \d+", RegexOptions.Compiled), "PHP error with file path"),
        (new Regex(@"You have an error in your SQL syntax|ORA-\d{5}:|SQLSTATE\[|PG::\w+Error|Unclosed quotation mark after the character string|SQLITE_ERROR|psycopg2\.\w+Error", RegexOptions.Compiled), "SQL error message"),
        (new Regex(@"You're seeing this error because you have <code>DEBUG = True</code>", RegexOptions.Compiled), "Django debug page"),
        (new Regex(@"Whoops, looks like something went wrong|Ignition\\\\|laravel_session.+Stack trace", RegexOptions.Compiled), "Laravel debug page"),
        (new Regex(@"Werkzeug Debugger|The debugger caught an exception in your WSGI application", RegexOptions.Compiled), "Werkzeug debugger (remote code execution)"),
        (new Regex(@"Action Controller: Exception caught", RegexOptions.Compiled), "Rails debug page"),
        (new Regex(@"Server Error in '/' Application\.|<b> Description: </b>An unhandled exception", RegexOptions.Compiled), "ASP.NET yellow error page"),
        (new Regex(@"at \S+ \((/|[A-Z]:\\)[^)]*node_modules[^)]*:\d+:\d+\)", RegexOptions.Compiled), "Node.js stack trace")
    ];

    /// <summary>Label of the first verbose error signature in a response body, or null.</summary>
    public static string? FindErrorDisclosure(string? body)
    {
        if (string.IsNullOrEmpty(body)) return null;
        var sample = body.Length > 200_000 ? body[..200_000] : body;
        foreach (var (pattern, label) in ErrorSignatures)
        {
            try
            {
                if (pattern.IsMatch(sample)) return label;
            }
            catch (RegexMatchTimeoutException) { }
        }
        return null;
    }

    private static readonly Regex VersionNumber = new(@"\d+\.\d+", RegexOptions.Compiled);

    /// <summary>True for a Server or X-Powered-By value that names a version (Apache/2.4.49, PHP/7.4).</summary>
    public static bool RevealsVersion(string? headerValue) =>
        !string.IsNullOrWhiteSpace(headerValue) && VersionNumber.IsMatch(headerValue);

    /// <summary>Extra paths to check for a detected technology.</summary>
    public static IEnumerable<string> TechStackPaths(IEnumerable<string> techNames)
    {
        var names = techNames.Select(n => n.ToLowerInvariant()).ToList();
        bool Has(string s) => names.Any(n => n.Contains(s));
        if (Has("spring") || Has("java") || Has("tomcat"))
        {
            yield return "/actuator";
            yield return "/actuator/env";
            yield return "/actuator/heapdump";
        }
        if (Has("php") || Has("wordpress") || Has("laravel") || Has("drupal"))
        {
            yield return "/phpinfo.php";
            yield return "/info.php";
        }
        if (Has("wordpress"))
        {
            yield return "/wp-config.php.bak";
            yield return "/wp-config.php~";
        }
        if (Has("laravel"))
            yield return "/storage/logs/laravel.log";
        if (Has("asp.net") || Has("iis"))
        {
            yield return "/elmah.axd";
            yield return "/trace.axd";
        }
        if (Has("apache"))
            yield return "/server-status";
    }

    #endregion

    #region Tokens

    private static readonly Regex JwtPattern = new(@"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", RegexOptions.Compiled);

    private static readonly HashSet<string> TokenParamNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "access_token", "id_token", "refresh_token", "token", "auth", "auth_token", "authtoken", "session", "sessionid",
        "session_id", "sid", "jsessionid", "phpsessid", "jwt", "api_key", "apikey", "bearer"
    };

    /// <summary>A session or access token in a request URL (query or ;jsessionid=), or null.</summary>
    public static (string Parameter, string Kind)? FindTokenInUrl(string? url)
    {
        if (string.IsNullOrEmpty(url) || !Uri.TryCreate(url, UriKind.Absolute, out var u)) return null;
        var m = Regex.Match(u.AbsolutePath, @";(jsessionid|phpsessid|sid)=([^;/?]{8,})", RegexOptions.IgnoreCase);
        if (m.Success) return (m.Groups[1].Value, "session id in path");
        var query = u.Query.TrimStart('?');
        if (query.Length == 0) return null;
        // Socket.IO / Engine.IO put their transport connection id in ?sid=; it is not a login session.
        var engineIo = Regex.IsMatch(query, @"(^|&)EIO=\d", RegexOptions.IgnoreCase);
        foreach (var pair in query.Split('&'))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0) continue;
            var name = Uri.UnescapeDataString(pair[..eq]);
            var value = Uri.UnescapeDataString(pair[(eq + 1)..]);
            if (JwtPattern.IsMatch(value)) return (name, "JWT");
            if (engineIo && name.Equals("sid", StringComparison.OrdinalIgnoreCase)) continue;
            if (TokenParamNames.Contains(name) && value.Length >= 16 && !value.All(char.IsDigit))
                return (name, "token");
        }
        return null;
    }

    public sealed record JwtInfo(string? Alg, long? Exp, long? Iat, IReadOnlyList<string> SensitiveClaims, string? Typ);

    public static IEnumerable<string> FindJwts(string? text) =>
        string.IsNullOrEmpty(text) ? [] : JwtPattern.Matches(text).Select(m => m.Value).Distinct();

    /// <summary>Decode header and payload of a JWT. Signature is not checked.</summary>
    public static JwtInfo? DecodeJwt(string token)
    {
        var parts = token.Split('.');
        if (parts.Length < 2) return null;
        try
        {
            using var header = JsonDocument.Parse(Base64UrlDecode(parts[0]));
            using var payload = JsonDocument.Parse(Base64UrlDecode(parts[1]));
            string? alg = header.RootElement.TryGetProperty("alg", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() : null;
            string? typ = header.RootElement.TryGetProperty("typ", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() : null;
            long? exp = null, iat = null;
            var sensitive = new List<string>();
            if (payload.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (payload.RootElement.TryGetProperty("exp", out var e) && e.TryGetInt64(out var ev)) exp = ev;
                if (payload.RootElement.TryGetProperty("iat", out var i) && i.TryGetInt64(out var iv)) iat = iv;
                foreach (var prop in payload.RootElement.EnumerateObject())
                {
                    var n = prop.Name.ToLowerInvariant();
                    if (n is "password" or "pwd" or "passwd" or "secret" or "ssn" or "creditcard" or "card_number" or "client_secret")
                        sensitive.Add(prop.Name);
                }
            }
            return new JwtInfo(alg, exp, iat, sensitive, typ);
        }
        catch (Exception ex) when (ex is JsonException or FormatException or ArgumentException)
        {
            return null;
        }
    }

    private static byte[] Base64UrlDecode(string s)
    {
        s = s.Replace('-', '+').Replace('_', '/');
        s = s.PadRight(s.Length + (4 - s.Length % 4) % 4, '=');
        return Convert.FromBase64String(s);
    }

    /// <summary>Judge a JWT the app uses. <paramref name="where"/> names where it was seen.</summary>
    public static List<SecurityOverviewFinding> JudgeJwt(string token, string where, string? endpoint, DateTimeOffset now)
    {
        var list = new List<SecurityOverviewFinding>();
        var info = DecodeJwt(token);
        if (info == null) return list;
        var key = $"{where}:{info.Alg}";
        if (string.Equals(info.Alg, "none", StringComparison.OrdinalIgnoreCase))
            list.Add(Make(OverviewSections.Session, "jwt-alg-none", $"Unsigned JWT (alg: none) in {where}", "high",
                SecurityConfidence.Likely, SecurityFindingTier.Exploitable, endpoint, "JWT header: {\"alg\":\"none\"}",
                "If the server accepts unsigned tokens, anyone can forge a token for any user.",
                "Sign tokens (RS256/ES256/HS256) and reject alg 'none' on the server.", "Specialized: 2 Jwt Testing",
                fingerprintKey: key));
        if (info.Exp == null)
            list.Add(Make(OverviewSections.Session, "jwt-no-exp", $"JWT without expiry (no exp claim) in {where}", "medium",
                SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene, endpoint, "Payload has no exp claim.",
                "A stolen token works forever.", "Give access tokens a short exp (minutes to hours).", "Specialized: 2 Jwt Testing",
                fingerprintKey: key));
        else
        {
            var start = info.Iat ?? now.ToUnixTimeSeconds();
            var lifetimeHours = (info.Exp.Value - start) / 3600.0;
            if (lifetimeHours > 24 && !where.Contains("refresh", StringComparison.OrdinalIgnoreCase))
                list.Add(Make(OverviewSections.Session, "jwt-long-lived", $"Long-lived JWT ({lifetimeHours:0} h) in {where}", "low",
                    SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene, endpoint, $"exp - iat = {lifetimeHours:0} hours",
                    "A stolen access token stays valid for a long time.", "Keep access tokens short-lived and use refresh tokens.",
                    fingerprintKey: key));
        }
        if (info.SensitiveClaims.Count > 0)
            list.Add(Make(OverviewSections.Session, "jwt-sensitive-claims", $"JWT carries sensitive claims in {where}", "medium",
                SecurityConfidence.Confirmed, SecurityFindingTier.Hygiene, endpoint, "Claims: " + string.Join(", ", info.SensitiveClaims),
                "JWT payloads are only encoded, not encrypted; anyone with the token can read them.",
                "Remove secrets and personal data from token claims.", fingerprintKey: key));
        return list;
    }

    #endregion

    #region Cache

    /// <summary>True when a shared cache (CDN, proxy) may store the response.</summary>
    public static bool IsSharedCacheable(IReadOnlyDictionary<string, string>? headers)
    {
        if (headers == null) return false;
        if (!CacheHeaderAnalyzer.TryGet(headers, "Cache-Control", out var cc)) return false;
        var v = cc.ToLowerInvariant();
        if (v.Contains("private") || v.Contains("no-store")) return false;
        if (v.Contains("public")) return true;
        var m = Regex.Match(v, @"s-maxage\s*=\s*(\d+)");
        return m.Success && int.TryParse(m.Groups[1].Value, out var s) && s > 0;
    }

    public static bool HasNoStoreOrPrivate(IReadOnlyDictionary<string, string>? headers) =>
        headers != null && CacheHeaderAnalyzer.TryGet(headers, "Cache-Control", out var cc)
        && (cc.Contains("no-store", StringComparison.OrdinalIgnoreCase) || cc.Contains("private", StringComparison.OrdinalIgnoreCase));

    private static readonly Regex EmailPattern = new(@"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,}", RegexOptions.Compiled);

    private static readonly Regex PersonalFieldNamePattern = new(
        @"""(email|username|userName|user_id|userId|firstName|first_name|lastName|phone|accountId|account_id)""\s*:",
        RegexOptions.Compiled);

    private static readonly Regex JwtInBodyPattern = new(
        @"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        RegexOptions.Compiled);

    private static readonly Regex UserIdValuePattern = new(
        @"""(?:sub|user_id|userId|accountId|account_id)""\s*:\s*""([^""]{3,})""",
        RegexOptions.Compiled);

    /// <summary>True when JSON field names suggest a user profile (may still be public config).</summary>
    public static bool LooksPersonalWeak(string? body)
    {
        if (string.IsNullOrEmpty(body)) return false;
        var sample = body.Length > 50_000 ? body[..50_000] : body;
        return PersonalFieldNamePattern.IsMatch(sample);
    }

    /// <summary>
    /// True when a body likely carries user-specific data: a real email, a JWT, or user-id shaped values
    /// — not merely profile-like field names in public JSON.
    /// </summary>
    public static bool LooksPersonalStrong(string? body)
    {
        if (string.IsNullOrEmpty(body)) return false;
        var sample = body.Length > 50_000 ? body[..50_000] : body;
        if (EmailPattern.IsMatch(sample)) return true;
        if (JwtInBodyPattern.IsMatch(sample)) return true;
        foreach (Match m in UserIdValuePattern.Matches(sample))
        {
            var v = m.Groups[1].Value;
            if (Guid.TryParse(v, out _)) return true;
            if (v.Length >= 8 && v.All(c => char.IsDigit(c) || char.IsLetter(c) || c is '-' or '_'))
                return true;
        }
        return false;
    }

    /// <summary>Weak or strong personal-data heuristics (cookie-removal checks, traffic filtering).</summary>
    public static bool LooksPersonal(string? body) => LooksPersonalStrong(body) || LooksPersonalWeak(body);

    /// <summary>
    /// Login-cookie removal check: the same GET was sent with all cookies and without the candidate login cookies.
    /// True when the second answer shows the server needed them (2xx turned into 3xx/4xx or a redirect, personal data
    /// disappeared, or a personal JSON body changed). False also when the check is inconclusive.
    /// </summary>
    public static bool CookieRemovalChangesResponse(int statusWith, string? bodyWith, bool redirectedWith,
        int statusWithout, string? bodyWithout, bool redirectedWithout, bool json)
    {
        if (statusWith is < 200 or >= 300 || statusWithout == 0) return false;
        if (statusWithout is >= 300 and < 500) return true;
        if (redirectedWithout && !redirectedWith) return true;
        if (statusWithout is < 200 or >= 300) return false;
        var personal = LooksPersonal(bodyWith);
        if (personal && !LooksPersonal(bodyWithout)) return true;
        return json && personal && CacheHeaderAnalyzer.BodyHash(bodyWith) != CacheHeaderAnalyzer.BodyHash(bodyWithout);
    }

    #endregion

    public static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..max] + "…";
}
