using System.Diagnostics;
using Trowser.Automation;

namespace Trowser.Security;

/// <summary>
/// LDAP injection on login-shaped endpoints — breakout payloads after a 401/403 baseline.
/// High/critical only with auth-success signal (cookie, token, redirect, or logged-in marker); bare status-flip is medium.
/// Inspired by OWASP WSTG-INPV-06; also influenced by pentest-ai <c>web.ldap_injection</c>.
/// </summary>
public sealed class LdapScanProbe
{
    private readonly AutomationContext _ctx;
    private readonly Action<string, string> _log;

    public LdapScanProbe(AutomationContext context, Action<string, string> log)
    {
        _ctx = context;
        _log = log;
    }

    public sealed class LdapScanOptions
    {
        public int MaxCandidates { get; set; } = 10;
        public int TimeoutMs { get; set; } = 15000;
        public bool IncludeScaffold { get; set; } = true;
        public bool IncludeBrowserCookies { get; set; } = true;
        public List<string>? LoginUrls { get; set; }
    }

    public sealed class LdapFinding
    {
        public string Category { get; init; } = "ldap-injection";
        public string Severity { get; init; } = "high";
        public string Url { get; init; } = "";
        public int BaselineStatus { get; init; }
        public int AttackStatus { get; init; }
        public string Detail { get; init; } = "";
        public string Source { get; init; } = "scaffold";
    }

    public sealed class LdapScanResult
    {
        public string Message { get; init; } = "";
        public int CandidatesProbed { get; init; }
        public int ElapsedMs { get; init; }
        public List<LdapFinding> Findings { get; init; } = [];
        public bool HasFindings => Findings.Count > 0;
    }

    /// <summary>Filter breakouts and wildcards, in the order they most often pay.</summary>
    public static readonly string[] UserPayloads =
    [
        "*",
        "*)(objectClass=*",
        "*)(uid=*))(|(uid=*",
        "admin*",
        "*)(cn=*",
        "admin)(&)"
    ];

    /// <summary>LDAP library and directory error text. A hit needs the text in the attack and not in the baseline.</summary>
    public static readonly string[] ErrorSignatures =
    [
        "javax.naming.", "com.sun.jndi.ldap", "InvalidSearchFilterException", "LDAPException", "LdapException",
        "Bad search filter", "ldap_search", "ldap_bind", "Protocol error occurred", "unbalanced parenthes",
        "System.DirectoryServices", "DirectoryServicesCOMException", "Invalid DN syntax", "LDAP: error code"
    ];

    /// <summary>Login fields and body shape taken from a recorded login request.</summary>
    public sealed record LoginShape(string UserField, string PassField, bool Form, Dictionary<string, string> Extra);

    internal static LoginShape InferShape(string? requestBody, string? contentType)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        var form = contentType?.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) == true;
        var body = requestBody?.Trim() ?? "";
        if (body.StartsWith('{'))
        {
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(body);
                foreach (var p in doc.RootElement.EnumerateObject())
                    if (p.Value.ValueKind == System.Text.Json.JsonValueKind.String)
                        fields[p.Name] = p.Value.GetString() ?? "";
            }
            catch (System.Text.Json.JsonException) { }
            form = false;
        }
        else if (body.Contains('='))
        {
            foreach (var pair in body.Split('&'))
            {
                var eq = pair.IndexOf('=');
                if (eq > 0)
                    fields[Uri.UnescapeDataString(pair[..eq].Replace('+', ' '))] = Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' '));
            }
            form = true;
        }

        var pass = fields.Keys.FirstOrDefault(k => k.Contains("pass", StringComparison.OrdinalIgnoreCase)
                                                   || k.Equals("pwd", StringComparison.OrdinalIgnoreCase)) ?? "password";
        var user = fields.Keys.FirstOrDefault(k => k != pass && System.Text.RegularExpressions.Regex.IsMatch(
                       k, "user|login|email|uid|account|^name$|^cn$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                   ?? "username";
        var extra = fields.Where(kv => kv.Key != user && kv.Key != pass)
            .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);
        return new LoginShape(user, pass, form, extra);
    }

    internal static string? NewErrorSignature(string? baselineBody, string? attackBody)
    {
        if (string.IsNullOrEmpty(attackBody)) return null;
        return ErrorSignatures.FirstOrDefault(sig =>
            attackBody.Contains(sig, StringComparison.OrdinalIgnoreCase)
            && (baselineBody == null || !baselineBody.Contains(sig, StringComparison.OrdinalIgnoreCase)));
    }

    private Task<LoginInjectionHelpers.LoginProbeResponse> PostAsync(string url, LoginShape shape, string user, string pass, LdapScanOptions options, CancellationToken ct)
    {
        var body = new Dictionary<string, string>(shape.Extra, StringComparer.Ordinal)
        {
            [shape.UserField] = user,
            [shape.PassField] = pass
        };
        return shape.Form
            ? LoginInjectionHelpers.PostFormAsync(_ctx, url, body, null, options.TimeoutMs,
                followRedirects: false, options.IncludeBrowserCookies, ct)
            : LoginInjectionHelpers.PostJsonAsync(_ctx, url, body, null, options.TimeoutMs,
                followRedirects: false, options.IncludeBrowserCookies, ct);
    }

    public async Task<LdapScanResult> RunAsync(LdapScanOptions options, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var currentUrl = await _ctx.GetCurrentUrl();
        if (string.IsNullOrEmpty(currentUrl) || !Uri.TryCreate(currentUrl, UriKind.Absolute, out var currentUri))
            throw new InvalidOperationException("Navigate to a page before running ldap-scan.");

        var origin = currentUri.GetLeftPart(UriPartial.Authority);
        var urls = BuildLoginUrls(origin, options);
        var findings = new List<LdapFinding>();
        var probed = 0;

        foreach (var url in urls.Take(options.MaxCandidates))
        {
            ct.ThrowIfCancellationRequested();
            probed++;

            var recorded = _ctx.Network.Entries.FirstOrDefault(e =>
                e.Method.Equals("POST", StringComparison.OrdinalIgnoreCase)
                && string.Equals(e.Url, url, StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrEmpty(e.RequestBody));
            var recordedType = recorded?.RequestHeaders
                .FirstOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value;
            var shape = recorded != null ? InferShape(recorded.RequestBody, recordedType) : InferShape(null, null);

            var baseline = await PostAsync(url, shape, "clean_user_" + Guid.NewGuid().ToString("N")[..6], "clean_pass", options, ct);
            var rejected = baseline.Status is 401 or 403;
            var source = options.LoginUrls?.Contains(url) == true ? "explicit"
                : recorded != null ? "network" : "scaffold";

            foreach (var payload in UserPayloads)
            {
                ct.ThrowIfCancellationRequested();
                var attack = await PostAsync(url, shape, payload, "x", options, ct);

                if (rejected && LoginInjectionHelpers.LdapBypassSuspected(attack, baseline))
                {
                    var (hasSignal, detail) = LoginInjectionHelpers.ClassifyLdapAuthSignal(attack);
                    var severity = hasSignal ? (attack.Status == 200 ? "critical" : "high") : "medium";
                    var description = hasSignal
                        ? $"status flip 200 with auth signal ({detail}); payload '{payload}'"
                        : $"status flip from reject to 200 without auth signal; payload '{payload}'";
                    findings.Add(new LdapFinding
                    {
                        Severity = severity, Url = url,
                        BaselineStatus = baseline.Status, AttackStatus = attack.Status,
                        Detail = description, Source = source
                    });
                    _log($"  FLAG LDAP: {url} ({description})", "#F44747");
                    break;
                }

                var sig = NewErrorSignature(baseline.Body, attack.Body);
                if (sig != null)
                {
                    var description = $"LDAP error signature '{sig}' in response to payload '{payload}'";
                    findings.Add(new LdapFinding
                    {
                        Severity = "medium", Url = url,
                        BaselineStatus = baseline.Status, AttackStatus = attack.Status,
                        Detail = description, Source = source
                    });
                    _log($"  FLAG LDAP: {url} ({description})", "#F44747");
                    break;
                }
            }
        }

        return new LdapScanResult
        {
            Message = findings.Count > 0
                ? $"{findings.Count} LDAP injection indicator(s) across {probed} login URL(s)."
                : $"No LDAP injection indicators across {probed} login URL(s).",
            CandidatesProbed = probed,
            Findings = findings,
            ElapsedMs = (int)sw.ElapsedMilliseconds
        };
    }

    private List<string> BuildLoginUrls(string origin, LdapScanOptions options)
    {
        var urls = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (options.LoginUrls is { Count: > 0 })
        {
            foreach (var u in options.LoginUrls)
            {
                if (seen.Add(u)) urls.Add(u);
            }
        }

        foreach (var entry in _ctx.Network.Entries)
        {
            if (!entry.Method.Equals("POST", StringComparison.OrdinalIgnoreCase)) continue;
            if (!Uri.TryCreate(entry.Url, UriKind.Absolute, out var uri)) continue;
            if (!string.Equals(uri.GetLeftPart(UriPartial.Authority), origin, StringComparison.OrdinalIgnoreCase))
                continue;
            var path = uri.AbsolutePath.ToLowerInvariant();
            if (!path.Contains("login", StringComparison.Ordinal) && !path.Contains("auth", StringComparison.Ordinal))
                continue;
            if (seen.Add(entry.Url))
                urls.Add(entry.Url);
        }

        if (options.IncludeScaffold)
        {
            foreach (var u in InjectionScaffold.EnumerateLoginUrls(origin))
            {
                if (seen.Add(u))
                    urls.Add(u);
            }
        }

        return urls;
    }
}
