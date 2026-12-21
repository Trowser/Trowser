using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Finding = Trowser.Security.AutoScanPipeline.AutoScanFinding;

namespace Trowser.Security.ActiveScan;

/// <summary>
/// Judges auto-scan findings: how sure the scan is (confidence), whether the issue is exploitable,
/// a fix and a next step, and a stable id. A finding FAILs only when it is confirmed, exploitable and at
/// least medium severity; everything else is a lead for a manual look. One table for every caller of
/// <see cref="AutoScanPipeline"/>, so REST, MCP, scripts and the 3 Active Scan quicktest agree.
/// </summary>
public static class ActiveScanPolicy
{
    public const string VerdictFail = "fail";
    public const string VerdictLead = "lead";
    public const string VerdictInfo = "info";

    private static readonly Regex ParamRx = new(@"via '([^']*)'", RegexOptions.Compiled);
    private static readonly Regex DetailParamRx = new(@"Parameter '([^']*)'", RegexOptions.Compiled);
    private static readonly Regex ConfidenceRx = new(@"[Cc]onfidence:\s*(confirmed|likely|tentative)", RegexOptions.Compiled);
    private static readonly Regex IndicatorRx = new(@"indicator:\s*([\w.\-]+)", RegexOptions.Compiled);
    private static readonly Regex SqliTypeRx = new(@"SQL injection(?: scaffold)? \(([\w\-]+)\)", RegexOptions.Compiled);
    private static readonly Regex XssContextRx = new(@"XSS(?: scaffold)? via '[^']*' \(([\w\-]+)\)", RegexOptions.Compiled);
    private static readonly Regex IdSegmentRx = new(@"^(\d+|[0-9a-fA-F\-]{16,})$", RegexOptions.Compiled);

    /// <summary>SQLi mechanisms that on their own show the database parsed the input.</summary>
    private static readonly HashSet<string> StrongSqliTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "error-based", "union-based", "union-leak-suspected", "blind-boolean-confirmed", "expression-based", "random-boolean", "order-by"
    };

    private static readonly HashSet<string> ConfirmingPathIndicators = new(StringComparer.OrdinalIgnoreCase)
    {
        "etc-passwd-pattern", "win.ini-pattern", "win-ini-pattern", "proc-environ", "proc-cmdline", "etc-hostname"
    };

    /// <summary>Appended to an XSS finding detail when the browser ran the payload.</summary>
    public const string BrowserProofMarker = "Execution observed in the browser.";

    /// <summary>Reflection contexts where the payload runs as markup or script without further tricks.</summary>
    private static readonly HashSet<string> ExecutableXssContexts = new(StringComparer.OrdinalIgnoreCase)
    {
        "script", "event-handler", "html-markup", "html-attribute-unquoted"
    };

    /// <summary>Judge every finding in place. <paramref name="suppressed"/> (dedup losers) still counts as SQLi corroboration.</summary>
    public static void Apply(
        IReadOnlyList<Finding> findings,
        IEnumerable<Finding>? suppressed = null,
        string? minConfidence = SecurityConfidence.Confirmed)
    {
        var sqli = SqliMechanismIndex(findings.Concat(suppressed ?? []));
        foreach (var f in findings)
            Classify(f, sqli, minConfidence);
    }

    /// <summary>Judge one finding. <paramref name="sqliMechanisms"/> maps endpoint|param to the strong SQLi techniques seen there.</summary>
    public static void Classify(
        Finding f,
        IReadOnlyDictionary<string, HashSet<string>>? sqliMechanisms = null,
        string? minConfidence = SecurityConfidence.Confirmed)
    {
        var (confidence, tier, why) = Judge(f, sqliMechanisms);
        f.Confidence = confidence;
        f.Tier = tier;
        f.Why ??= why;
        var cls = ClassOf(f);
        f.Fix ??= FixFor(cls);
        f.Next ??= NextFor(cls, confidence);
        f.Id = Fingerprint(f);
        f.Repro ??= BuildRepro(f);
        f.Verdict = VerdictFor(f, minConfidence);
    }

    /// <summary>FAIL only for exploitable, medium-or-worse findings that meet <paramref name="minConfidence"/>.</summary>
    public static string VerdictFor(Finding f, string? minConfidence = SecurityConfidence.Confirmed)
    {
        if (f.Tier == SecurityFindingTier.Informational || SeverityRank(f.Severity) == 0)
            return VerdictInfo;
        if (f.Tier == SecurityFindingTier.Exploitable
            && SeverityRank(f.Severity) >= 2
            && SecurityConfidence.MeetsMinimum(f.Confidence, minConfidence ?? SecurityConfidence.Confirmed))
            return VerdictFail;
        return VerdictLead;
    }

    internal static (string Confidence, string Tier, string Why) Judge(
        Finding f, IReadOnlyDictionary<string, HashSet<string>>? sqliMechanisms)
    {
        const string C = SecurityConfidence.Confirmed, L = SecurityConfidence.Likely, T = SecurityConfidence.Tentative;
        const string X = SecurityFindingTier.Exploitable, H = SecurityFindingTier.Hygiene, I = SecurityFindingTier.Informational;
        var title = f.Title ?? "";
        var detail = f.Detail ?? "";
        var scaffold = title.Contains("scaffold", StringComparison.OrdinalIgnoreCase);

        // A finding a second, independent check proved is confirmed whatever the first signal was.
        if (f.Verified && !scaffold && !title.StartsWith("Suspected", StringComparison.OrdinalIgnoreCase))
            return (C, X, "Verified: " + Or(f.Verification ?? "", "an independent second check reproduced it."));

        switch (f.Scanner)
        {
            case "sqli":
            {
                var type = SqliTypeRx.Match(title) is { Success: true } m ? m.Groups[1].Value : "";
                if (!StrongSqliTypes.Contains(type)
                    || title.StartsWith("Suspected", StringComparison.OrdinalIgnoreCase)
                    || title.Contains("reflection explains", StringComparison.OrdinalIgnoreCase)
                    || title.Contains("Heuristic-only", StringComparison.OrdinalIgnoreCase))
                    return (T, X, $"Only a weak SQL signal ({Or(type, "heuristic")}); the response change may have another cause.");
                if (scaffold)
                    return (L, X, $"SQL signal ({type}) on a guessed endpoint, not one seen in your traffic.");
                var seen = sqliMechanisms != null && sqliMechanisms.TryGetValue(SqliKey(f), out var set) ? set.Count : 1;
                if (type.Equals("expression-based", StringComparison.OrdinalIgnoreCase))
                    return (C, X, "The database evaluated random arithmetic in the parameter, in two rounds with a control.");
                return seen >= 2
                    ? (C, X, $"{seen} independent SQL injection techniques worked on the same parameter.")
                    : (L, X, $"One SQL injection technique ({type}) worked; no second, different technique confirmed it.");
            }
            case "deferred-injection":
                return (T, I, "The value is stored and read elsewhere; only a follow-up read can show injection.");
            case "sqli-login-sweep":
                return title.Contains("session_cookie_minted") || title.Contains("logged_in_marker")
                                                               || title.Contains("redirect_to_authed_page")
                    ? (C, X, "The SQL payload in the login form produced a logged-in session.")
                    : (L, X, "The login response changed for the SQL payload, but no session was seen.");
            case "path-traversal":
            {
                var ind = IndicatorRx.Match(detail) is { Success: true } m ? m.Groups[1].Value.TrimEnd('.') : "";
                if (ConfirmingPathIndicators.Contains(ind))
                    return (C, X, $"The response contains the content of a system file ({ind}).");
                if (ind.Equals("resolved-path-echo", StringComparison.OrdinalIgnoreCase))
                    return (T, X, "The server echoed the resolved path, but no file content came back.");
                return (L, X, $"The response suggests a file read ({Or(ind, "indicator")}), but no known file content matched.");
            }
            case "ssrf":
            {
                var c = ParsedConfidence(detail) ?? L;
                var callback = (f.Evidence ?? "").Contains("correlation", StringComparison.OrdinalIgnoreCase);
                if (c == C && !callback)
                    c = L;
                return (c, X, c == C
                    ? "An out-of-band callback arrived from the server."
                    : "The response suggests the server fetched the URL; no out-of-band callback proves it.");
            }
            case "open-redirect":
            {
                var c = ParsedConfidence(detail) ?? L;
                return (c, X, c == C
                    ? "The server redirected to the attacker-chosen host."
                    : "The redirect target follows the parameter, but the final host was not proven.");
            }
            case "xss":
            {
                var context = XssContextRx.Match(title) is { Success: true } m ? m.Groups[1].Value : "";
                if (detail.Contains(BrowserProofMarker, StringComparison.Ordinal))
                    return (C, X, "The payload executed in the browser.");
                if (scaffold)
                    return (L, X, $"Payload reflected unencoded ({Or(context, "unknown context")}) on a guessed endpoint.");
                return ExecutableXssContexts.Contains(context)
                    ? (C, X, $"Payload reflected unencoded where the browser runs it ({context}).")
                    : (L, X, $"Payload reflected unencoded ({Or(context, "unknown context")}); script execution was not observed.");
            }
            case "xss-dom":
            case "csti-confirmed":
                return (C, X, "The payload executed in the browser.");
            case "xss-stored":
                return (L, X, "The stored value came back unencoded; script execution was not observed.");
            case "ssti":
            case "ssti-polyglot":
            case "ssti-stored":
            case "ssti-confirmed":
                if (title.Contains("random-expression confirmed", StringComparison.OrdinalIgnoreCase)
                    || title.Contains("B-ssti-arithmetic", StringComparison.Ordinal))
                    return (C, X, "A second expression with random numbers was evaluated by the server, so it is not a coincidence.");
                return title.Contains("error", StringComparison.OrdinalIgnoreCase)
                    ? (T, X, "Only a template error came back; the expression was not evaluated.")
                    : (L, X, "A template-syntax response came back, but no random-number expression was evaluated to prove it.");
            case "command-injection":
                var winOrPs = title.Contains("[fonts]") || title.Contains("16-bit app support")
                              || title.Contains("Volume Serial Number") || title.Contains("Get-Alias")
                              || detail.Contains("[fonts]") || detail.Contains("Volume Serial Number");
                return title.Contains("uid=") || title.Contains("gid=") || detail.Contains("uid=") || detail.Contains("gid=")
                       || winOrPs
                       || title.Contains("— computed", StringComparison.Ordinal)
                    ? (C, X, title.Contains("— computed", StringComparison.Ordinal)
                        ? "The shell computed a random arithmetic expression, so the command ran."
                        : "Command output (uid/gid, or a Windows file or directory listing) came back in the response.")
                    : (L, X, "The response shows a shell error for the payload, but no command output.");
            case "rce-deserialization":
                return (T, X, "Only a timing difference or gadget response was seen; network latency can cause the same.");
            case "deserialization-dos":
                return (L, X, "The parser accepted an expansion payload; resource exhaustion was not measured.");
            case "xxe-upload":
                return (L, X, "The upload parser reacted to an external entity; no out-of-band callback proves the fetch.");
            case "nextjs-rsc-rce":
                return (L, X, "The server action responded the way the vulnerable Next.js version does; version and exploitability need a check.");
            case "parser-differential":
            case "content-type-confusion":
                return (T, H, "The server parses the same body differently by content type; it matters only if a filter sees the other parse.");
            case "file-upload-oversize":
            case "file-upload-wrong-type":
            case "file-upload-polyglot":
                return (L, H, "The upload endpoint accepted a file it should have refused.");
            case "file-upload-spa-shell":
                return (T, I, "The endpoint is an SPA catch-all, not a real upload handler.");
            case "rce-indicator":
                return (T, X, "Only a timing difference was seen; network latency can cause the same.");
            case "callback-reflection":
            case "callback-browser-hit":
                return (T, X, "The callback canary was reflected or fetched by the browser, not proven from the server.");
            case "idor":
                return (T, X, "A changed id returned data with one session; only a second user proves whose data it is.");
            case "mass-assignment":
            case "mass-assignment-patch":
            case "mass-assignment-register":
                return title.Contains("persisted", StringComparison.OrdinalIgnoreCase)
                    ? (C, X, "The extra field was stored: a re-read returned the injected value.")
                    : (L, X, "The extra field was echoed back; persistence was not shown.");
            case "bfla-admin":
                return (L, X, "An admin-shaped endpoint accepted the current session; whether the role allows it needs a check.");
            case "jwt-acceptance-sweep":
                return title.Contains("alg:none", StringComparison.OrdinalIgnoreCase)
                    ? (C, X, "A token with alg:none (no signature) was accepted.")
                    : (L, X, "The endpoint answered without credentials; whether that data is private needs a check.");
            case "auth-enforcement":
                return title.Contains("fails open", StringComparison.OrdinalIgnoreCase)
                    ? (L, X, "An unsigned made-up token was accepted as if it were a valid login.")
                    : (L, X, "The same private-looking data came back with no credentials; whether it is meant to be public needs a check.");
            case "jwt-header-abuse":
                return title.Contains("parser exposure", StringComparison.OrdinalIgnoreCase)
                    ? (T, H, "A forged token header made the server show JWT parser internals; this does not prove it fetched the key URL.")
                    : (L, X, "A token with an unsigned body and a forged kid, jku or x5u header was accepted.");
            case "missing-parameter":
                return (L, H, "Leaving out a field made the server crash or leak an exception instead of returning a validation error.");
            case "swaggering":
                return (L, X, "A request built from the API's own OpenAPI document behaved in a way the spec does not allow.");
            case "host-header":
                return title.Contains("location", StringComparison.OrdinalIgnoreCase) || title.Contains("body-link", StringComparison.OrdinalIgnoreCase)
                                                                                      || title.Contains("body-url", StringComparison.OrdinalIgnoreCase)
                    ? (L, X, "The supplied Host value appears in a redirect or link; it matters if reset or invite emails use it.")
                    : (T, H, "The supplied Host value is reflected, but not in a redirect or link.");
            case "crlf":
                return (C, X, "An encoded line break in the parameter added a response header.");
            case "rest-scaffold":
            case "auth-bypass-pivot":
            case "nosql":
            case "bfla":
                return (L, X, "The response matched the attack pattern; manual confirmation is needed.");
            case "path-filter-bypass":
                return (L, X, "A blocked path answered when its spelling changed; whether the content is private needs a check.");
            case "ldap":
                return (T, X, "The login response changed for an LDAP filter payload.");
            case "trusted-header-bypass":
                return (L, X, "A blocked page answered once a spoofed client-IP or forwarding header was added.");
            case "cookie-prefix-bypass":
                return (C, X, "A cookie whose name only differs by invisible characters was accepted as the prefixed session cookie.");
            case "forced-error":
                return (L, SeverityRank(f.Severity) >= 2 ? X : H, "A malformed request made the server return internal details (stack trace, framework or path).");
            case "xssi":
                return (L, H, "An authenticated script or JSON response can be loaded cross-site as a script; whether it holds private data needs a check.");
            case "cors":
                return title.Contains("with credentials", StringComparison.OrdinalIgnoreCase)
                    ? (L, X, "The server allows any origin to read credentialed responses.")
                    : (T, H, "The CORS policy is permissive, but credentials are not allowed with it.");
            case "graphql":
                return (L, H, "The GraphQL endpoint exposes schema or accepts a query shape it should restrict.");
            case "websocket":
                return (T, H, "Passive audit of an observed WebSocket connection (origin, auth, TLS, frame contents).");
            case "sse":
                return (T, H, "Passive audit of an observed event stream.");
            case "http-methods":
                return (T, H, "A read-only method behaves in a risky way (for example TRACE enabled).");
            case "csrf":
                return (L, H, "A state-changing request has no visible CSRF protection; a SameSite cookie may still block it.");
            case "cache-map":
            case "correlation":
                return (L, I, "Context for other findings.");
            case "cache-deception":
                return (L, X, "A private page was cached under a static-looking URL.");
            case "passive-network-recall":
                return (T, H, "Seen in captured traffic, not caused by a probe.");
            case "custom-probe":
                return (C, X, "Your custom probe's fail condition matched.");
            case "prototype-pollution":
            case "deserialization-suspected":
                return (L, X, "The response changed the way this attack predicts; manual confirmation is needed.");
            default:
                return (T, X, "Heuristic match; manual confirmation is needed.");
        }
    }

    /// <summary>Group strong SQLi techniques by endpoint and parameter (cross-finding confirmation).</summary>
    internal static Dictionary<string, HashSet<string>> SqliMechanismIndex(IEnumerable<Finding> findings)
    {
        var index = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in findings.Where(f => f.Scanner == "sqli"))
        {
            var title = f.Title ?? "";
            if (title.StartsWith("Suspected", StringComparison.OrdinalIgnoreCase)
                || title.Contains("scaffold", StringComparison.OrdinalIgnoreCase)
                || title.Contains("reflection explains", StringComparison.OrdinalIgnoreCase))
                continue;
            if (SqliTypeRx.Match(title) is not { Success: true } m || !StrongSqliTypes.Contains(m.Groups[1].Value))
                continue;
            // union-leak-suspected is a union variant, not an independent technique.
            var type = m.Groups[1].Value.ToLowerInvariant();
            var mechanism = type.StartsWith("union", StringComparison.Ordinal) ? "union" : type;
            var key = SqliKey(f);
            if (!index.TryGetValue(key, out var set))
                index[key] = set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            set.Add(mechanism);
        }
        return index;
    }

    private static string SqliKey(Finding f) =>
        $"{(f.Method ?? "").ToUpperInvariant()}|{EndpointTemplate(f.Endpoint)}|{ParamOf(f)}";

    /// <summary>Vulnerability class used for fix/next text and the fingerprint.</summary>
    internal static string ClassOf(Finding f) => f.Scanner switch
    {
        "sqli" or "sqli-login-sweep" or "deferred-injection" => "sqli",
        "xss" or "xss-dom" or "xss-stored" or "csti-confirmed" => "xss",
        "ssti" or "ssti-polyglot" or "ssti-stored" or "ssti-confirmed" => "ssti",
        "command-injection" or "rce-indicator" or "callback-reflection" or "callback-browser-hit" => "cmd",
        "mass-assignment" or "mass-assignment-patch" or "mass-assignment-register" => "mass-assignment",
        "bfla-admin" or "bfla" => "bfla",
        "cache-deception" or "cache-map" => "cache",
        _ => f.Scanner ?? ""
    };

    private static string FixFor(string cls) => cls switch
    {
        "sqli" => "Use parameterized queries (prepared statements) for every value that reaches SQL.",
        "xss" => "Encode output for its context (HTML, attribute, JavaScript) and add a strict Content-Security-Policy.",
        "ssti" => "Never build templates from user input; pass input as template data, or use a sandboxed engine.",
        "cmd" => "Do not pass user input to a shell; call the program with an argument list and validate input.",
        "path-traversal" => "Resolve the path and check it stays inside the allowed folder; prefer ids over file names.",
        "ssrf" => "Allow-list outbound hosts and block internal address ranges on the server.",
        "open-redirect" => "Redirect only to relative paths or an allow-list of hosts.",
        "idor" => "Check on the server that the current user may read each object id.",
        "mass-assignment" => "Bind only an explicit allow-list of fields from the request body.",
        "bfla" => "Check the user's role for every admin function on the server, not only in the UI.",
        "jwt-acceptance-sweep" => "Verify token signatures with a fixed algorithm and require authentication on private endpoints.",
        "csrf" => "Require a CSRF token or SameSite=Lax/Strict cookies on state-changing requests.",
        "auth-enforcement" => "Require authentication on the server for every private endpoint, not only in the UI.",
        "host-header" => "Ignore the Host and X-Forwarded-Host headers when building links; use a configured base URL.",
        "crlf" => "Strip or reject CR and LF characters before putting input into a header, and use a framework header API.",
        "trusted-header-bypass" => "Do not trust X-Forwarded-For or similar headers from clients; set them only at your own proxy.",
        "jwt-header-abuse" => "Ignore kid, jku and x5u from the token header unless they match a fixed allow-list, and always verify the signature.",
        "missing-parameter" => "Validate required fields and return a 400 with a generic message; catch null values before use.",
        "swaggering" => "Make the API enforce what its OpenAPI document declares (auth, types, required fields).",
        "cookie-prefix-bypass" => "Reject cookie names containing whitespace or unusual characters before prefix checks.",
        "forced-error" => "Return a generic error body and log details server side; turn off debug mode.",
        "xssi" => "Serve private JSON with an unguessable CSRF token or a non-script content type and an anti-XSSI prefix.",
        "cors" => "Allow only a fixed list of origins and never combine a reflected origin with credentials.",
        "graphql" => "Disable introspection and field suggestions in production, and limit batching.",
        "websocket" or "sse" => "Check Origin and authentication on the handshake and avoid sensitive data in messages.",
        "http-methods" => "Disable TRACE and methods the application does not use.",
        "cache" => "Mark private responses Cache-Control: no-store and key caches on the full path.",
        "nosql" => "Reject objects and operators ($ne, $gt) where a plain string is expected.",
        "ldap" => "Escape LDAP filter special characters in user input.",
        "passive-network-recall" => "Do not return stack traces or SQL errors to the client.",
        _ => "Validate input on the server and apply least privilege."
    };

    private static string NextFor(string cls, string confidence)
    {
        if (cls == "idor")
            return "Run 4 Bola Across Sessions with two users to prove cross-user access.";
        if (confidence == SecurityConfidence.Confirmed)
            return cls switch
            {
                "xss" => "Open the request in the browser and check the payload runs; include it in the bug report.",
                _ => "Reproduce with the request shown and include it in the bug report."
            };
        return cls switch
        {
            "sqli" => "Send a true and a false condition (' AND 1=1-- vs ' AND 1=2--) and compare; or run 3 Endpoint Probe on this endpoint.",
            "xss" => "Use TraceInput on the parameter to see whether the payload executes.",
            "ssti" => "Send a new random product expression in the engine's syntax and check the computed value comes back.",
            "cmd" => "Retry with a 5 s sleep and then a 0 s sleep and compare response times.",
            "ssrf" => "Set up a callback host (Burp Collaborator, interactsh) and retest for an out-of-band hit.",
            "csrf" => "Check the session cookie's SameSite attribute and send the request from another origin.",
            "auth-enforcement" => "Open the URL in a private window without logging in and check the data is private.",
            "host-header" => "Trigger a password reset with a modified Host header and check the link in the email.",
            _ => "Reproduce the request manually and compare it with a normal value."
        };
    }

    /// <summary>
    /// Stable id: scanner, class, method, endpoint path template (ids replaced, query dropped) and parameter.
    /// Payloads and severities are left out so the same issue keeps its id across runs.
    /// </summary>
    public static string Fingerprint(Finding f)
    {
        // SQLi techniques (error-based, union-based, ...) share a scanner and parameter but are separate findings.
        var technique = ClassOf(f) == "sqli" && TechniqueRx.Match(f.Title ?? "") is { Success: true } t ? t.Groups[1].Value : "";
        var key = $"{f.Scanner}|{ClassOf(f)}|{technique}|{(f.Method ?? "").ToUpperInvariant()}|{EndpointTemplate(f.Endpoint)}|{ParamOf(f)}";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(key.ToLowerInvariant()));
        return "as-" + Convert.ToHexString(hash, 0, 6).ToLowerInvariant();
    }

    private static readonly Regex TechniqueRx = new(@"^SQL injection \(([^)]+)\)", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    internal static string ParamOf(Finding f) =>
        ParamRx.Match(f.Title ?? "") is { Success: true } m ? m.Groups[1].Value
        : DetailParamRx.Match(f.Detail ?? "") is { Success: true } d ? d.Groups[1].Value
        : "";

    /// <summary>Host + path with numeric and uuid-like segments replaced by {id}; query dropped.</summary>
    internal static string EndpointTemplate(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint)) return "";
        var s = endpoint.Trim();
        var path = Uri.TryCreate(s, UriKind.Absolute, out var u) && !string.IsNullOrEmpty(u.Host)
            ? u.Host + u.AbsolutePath
            : s.Split('?', '#')[0];
        var segments = path.Split('/').Select(seg => IdSegmentRx.IsMatch(seg) ? "{id}" : seg);
        return string.Join('/', segments).TrimEnd('/').ToLowerInvariant();
    }

    /// <summary>curl line for GET findings with a concrete URL. Body requests are left to the detail text.</summary>
    internal static string? BuildRepro(Finding f)
    {
        var method = string.IsNullOrWhiteSpace(f.Method) ? "GET" : f.Method.Trim().ToUpperInvariant();
        if (method != "GET"
            || f.Endpoint.Contains('{') || f.Endpoint.Contains('§')
            || !Uri.TryCreate(f.Endpoint, UriKind.Absolute, out var u)
            || (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps))
            return null;
        // Single quotes: no $()/backtick expansion in bash or PowerShell; a quote in the URL is percent-encoded.
        return $"curl -i '{u.AbsoluteUri.Replace("'", "%27")}'";
    }

    private static string? ParsedConfidence(string text)
    {
        var m = ConfidenceRx.Match(text);
        return m.Success ? SecurityConfidence.Normalize(m.Groups[1].Value) : null;
    }

    private static string Or(string value, string fallback) => string.IsNullOrEmpty(value) ? fallback : value;

    public static int SeverityRank(string? s) => (s ?? "").ToLowerInvariant() switch
    {
        "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => 0
    };
}
