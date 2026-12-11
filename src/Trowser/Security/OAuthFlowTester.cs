using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Trowser.Automation;

namespace Trowser.Security;

/// <summary>
/// Active and passive OAuth2/OIDC authorization-flow security testing.
/// Parses captured authorize/callback traffic from the network log, flags front-channel
/// weaknesses (state, PKCE, fragment tokens, mix-up indicators), and optionally probes
/// the authorization and token endpoints with manipulated parameters.
/// </summary>
public static class OAuthFlowTester
{
    private static readonly HttpClient Http = new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        ServerCertificateCustomValidationCallback = (_, _, _, _) => true
    })
    {
        Timeout = TimeSpan.FromSeconds(15)
    };

    private static readonly string[] EscalationScopes =
    [
        "admin", "offline_access", "write", "delete", "user:admin", "api:admin", "full_access"
    ];

    public sealed class OAuthFlowOptions
    {
        public string? AuthorizationUrl { get; set; }
        public string? TokenEndpoint { get; set; }
        public string? ClientId { get; set; }
        public string? RedirectUri { get; set; }
        public string? Issuer { get; set; }
        public bool AutoDetect { get; set; } = true;
        /// <summary>Only analyze network log and current page; no authorize/token probes.</summary>
        public bool PassiveOnly { get; set; }
        public bool CheckBrowserLeaks { get; set; } = true;
        public bool SkipRedirectUriTests { get; set; }
        public bool SkipStateTests { get; set; }
        public bool SkipPkceTests { get; set; }
        public bool SkipScopeTests { get; set; }
        public bool SkipResponseTypeTests { get; set; }
        public bool SkipTokenExchange { get; set; }
        /// <summary>When no captured authorization code exists, POST a forged code (legacy canary).</summary>
        public bool UseCanaryTokenExchange { get; set; }
        /// <summary>Active: pause callback handling and run binding probes (consumes the authorization code).</summary>
        public bool HoldCallback { get; set; }
        public int TimeoutMs { get; set; } = 15000;
        /// <summary>After HTTP probes, confirm flagged mutations in the browser (consumes auth codes).</summary>
        public bool FlowBreaker { get; set; }
        public int MaxBrowserSteps { get; set; } = 2;
        public IReadOnlyList<string>? FlowBreakerMutations { get; set; }
    }

    public sealed class OAuthFlowFinding
    {
        public string Category { get; set; } = "";
        public string Severity { get; set; } = "info";
        public string Title { get; set; } = "";
        public string Description { get; set; } = "";
        public string? Recommendation { get; set; }
        public object? Detail { get; set; }
    }

    public sealed class FlowProbe
    {
        public string Test { get; set; } = "";
        public string Url { get; set; } = "";
        public int? StatusCode { get; set; }
        public string? Location { get; set; }
        public string Verdict { get; set; } = "";
        public string? Notes { get; set; }
        /// <summary>Response body kept only while the probe is classified; never serialized.</summary>
        internal string? Body { get; set; }
    }

    public sealed class CapturedOAuthFlow
    {
        public string AuthorizationUrl { get; set; } = "";
        public string? TokenEndpoint { get; set; }
        public string ClientId { get; set; } = "";
        public string? RedirectUri { get; set; }
        public string? State { get; set; }
        public string? Nonce { get; set; }
        public string? CodeChallenge { get; set; }
        public string? CodeChallengeMethod { get; set; }
        public string? Scope { get; set; }
        public string? ResponseType { get; set; }
        public string? IssuerHost { get; set; }
        public List<string> CallbackUrls { get; set; } = [];
        /// <summary>Authorization codes observed on callbacks (for active replay only; not exported in API).</summary>
        internal List<string> CapturedAuthorizationCodes { get; set; } = [];
        /// <summary>Codes that appeared in a token-endpoint exchange (best candidate for replay probe).</summary>
        internal List<string> ExchangedAuthorizationCodes { get; set; } = [];
        /// <summary>redirect_uri and code_verifier the browser sent with each code it redeemed (for replay only).</summary>
        internal Dictionary<string, TokenRequestParams> ExchangeParams { get; } = new(StringComparer.Ordinal);
        /// <summary>
        /// True when the browser redeemed a code without client_secret, client_assertion, or Basic auth
        /// (a public client); false when it sent client credentials; null when no redemption was seen.
        /// </summary>
        public bool? IsPublicClient { get; set; }
    }

    internal sealed record TokenRequestParams(string? RedirectUri, string? CodeVerifier);

    public sealed class OAuthFlowSummary
    {
        public int Critical { get; set; }
        public int High { get; set; }
        public int Medium { get; set; }
        public int Low { get; set; }
        public int Info { get; set; }
        public int FlowsCaptured { get; set; }
        public int ProbesRun { get; set; }
    }

    public sealed class OAuthFlowResult
    {
        public DateTime Timestamp { get; set; } = DateTime.UtcNow;
        public List<CapturedOAuthFlow> CapturedFlows { get; set; } = [];
        public List<OAuthFlowFinding> Findings { get; set; } = [];
        public List<FlowProbe> Probes { get; set; } = [];
        public OAuthFlowSummary Summary { get; set; } = new();
        public List<string> Errors { get; set; } = [];
        /// <summary>SAML, OIDC discovery, or other federation hints when OAuth capture is empty or alongside OAuth.</summary>
        public List<FederatedAuthSignals.AuthSignal> AuthSignals { get; set; } = [];
        public List<string> NextActions { get; set; } = [];
        public OidcSessionDossier.DossierResult? Dossier { get; set; }
        public int ElapsedMs { get; set; }
    }

    public static async Task<OAuthFlowResult> RunAsync(
        AutomationContext? ctx, OAuthFlowOptions options, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var result = new OAuthFlowResult();

        if (ctx != null && options.AutoDetect)
            result.CapturedFlows = CaptureFlowsFromNetwork(ctx.Network.Entries, result);

        if (ctx != null)
        {
            result.AuthSignals = FederatedAuthSignals.ScanNetwork(ctx.Network);
            try
            {
                result.Dossier = await OidcSessionDossier.BuildAsync(ctx, ct: ct);
            }
            catch
            {
                /* dossier is best-effort */
            }
        }

        if (!string.IsNullOrEmpty(options.AuthorizationUrl))
        {
            var flow = ParseAuthorizeUrl(options.AuthorizationUrl);
            if (flow != null)
            {
                if (!string.IsNullOrEmpty(options.ClientId)) flow.ClientId = options.ClientId;
                if (!string.IsNullOrEmpty(options.RedirectUri)) flow.RedirectUri = options.RedirectUri;
                if (!string.IsNullOrEmpty(options.TokenEndpoint)) flow.TokenEndpoint = options.TokenEndpoint;
                MergeFlow(result.CapturedFlows, flow);
            }
        }

        if (result.CapturedFlows.Count == 0 && !string.IsNullOrEmpty(options.Issuer))
        {
            var fromDiscovery = await TryBuildFlowFromDiscoveryAsync(options.Issuer, options, ct);
            if (fromDiscovery != null)
                result.CapturedFlows.Add(fromDiscovery);
        }

        if (result.CapturedFlows.Count == 0)
        {
            if (result.AuthSignals.Any(s => s.Protocol.Equals("saml", StringComparison.OrdinalIgnoreCase)))
            {
                var modern = result.AuthSignals.Any(s =>
                    s.Binding.Equals("idp-api-bridge", StringComparison.OrdinalIgnoreCase));
                result.Errors.Add(modern
                    ? "No OAuth authorize flow captured. Modern SAML IdP API traffic is present (e.g. identity-response) — " +
                      "classic SAMLRequest/Response may not appear in the log; arm saml-capture before the next login."
                    : "No OAuth authorize flow captured. SAML SSO traffic is present — use SAML decode/replay tools " +
                      "(oauth-flow-test is OAuth/OIDC-specific; flowBreaker applies to authorize URLs only).");
            }
            else if (result.AuthSignals.Any(s =>
                         s.Protocol.Equals("oidc", StringComparison.OrdinalIgnoreCase)
                         && s.Binding is "bff-proxy" or "claims-only"))
            {
                result.Errors.Add(
                    "No OAuth authorize request in the log. An OIDC reverse-proxy login is present — " +
                    "the browser did not send /authorize. Pass issuer to oidc-analyze for the provider audit. " +
                    "Front-channel probes need an authorizationUrl.");
            }
            else
            {
                result.Errors.Add(
                    "No OAuth authorize flow found. Browse through login first (OAuth, SAML, or local — see authSignals), " +
                    "or provide authorizationUrl, clientId, and redirectUri.");
            }

            result.NextActions = FederatedAuthSignals.BuildNextActions(result.AuthSignals, oauthFlowsCaptured: false);
            result.ElapsedMs = (int)sw.ElapsedMilliseconds;
            return result;
        }

        RunPassiveAnalysis(result);

        if (options.CheckBrowserLeaks && ctx != null)
        {
            ct.ThrowIfCancellationRequested();
            await RunBrowserLeakChecksAsync(ctx, result, options.TimeoutMs);
        }

        if (!options.PassiveOnly)
        {
            ct.ThrowIfCancellationRequested();
            await RunActiveProbesAsync(ctx, result, options, ct);
        }

        if (options.FlowBreaker && ctx != null && result.CapturedFlows.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            await OAuthFlowBreaker.RunAsync(ctx, result, result.CapturedFlows[0],
                new OAuthFlowBreaker.BreakerOptions
                {
                    MaxBrowserSteps = options.MaxBrowserSteps,
                    TimeoutMs = options.TimeoutMs,
                    Mutations = options.FlowBreakerMutations
                }, ct);
        }

        result.NextActions = FederatedAuthSignals.BuildNextActions(result.AuthSignals, oauthFlowsCaptured: true);
        if (result.CapturedFlows.Count > 0)
        {
            result.NextActions.Add(
                "browser_postmessage_audit on callback/SPA pages — token landing via postMessage is common");
            if (result.Probes.Any(p => p.Verdict is "vulnerable" or "suspicious"))
                result.NextActions.Add(
                    "browser_security_oauth_flow_test with flowBreaker true and safetyMode active to confirm browser landing");
        }

        if (result.AuthSignals.Any(s => s.Protocol.Equals("saml", StringComparison.OrdinalIgnoreCase)))
        {
            result.Findings.Add(new OAuthFlowFinding
            {
                Category = "federation",
                Severity = "info",
                Title = "SAML traffic observed in the same session as OAuth",
                Description =
                    "Session includes SAML bindings. Run saml-decode on the network log for assertion analysis; " +
                    "OAuth flowBreaker does not replace SAML replay tests.",
                Recommendation = "browser_saml_decode with findAll; postMessage audit on ACS/callback pages if applicable."
            });
        }

        result.Summary = BuildSummary(result);
        result.ElapsedMs = (int)sw.ElapsedMilliseconds;
        return result;
    }

    public static List<CapturedOAuthFlow> CaptureFlowsFromNetwork(
        IEnumerable<NetworkEntry> entries, OAuthFlowResult? result = null)
    {
        var flows = new List<CapturedOAuthFlow>();
        result ??= new OAuthFlowResult();
        var callbacksByClient = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in entries)
        {
            if (IsAuthorizeUrl(entry.Url))
            {
                var flow = ParseAuthorizeUrl(entry.Url);
                if (flow != null)
                    MergeFlow(flows, flow);
            }

            if (IsOAuthCallback(entry.Url))
            {
                var code = ExtractQueryParamFromUrl(entry.Url, "code");
                var clientId = ExtractQueryParamFromUrl(entry.Url, "client_id")
                               ?? GuessClientFromCallback(entry.Url, flows);
                if (clientId != null)
                {
                    if (!callbacksByClient.ContainsKey(clientId))
                        callbacksByClient[clientId] = [];
                    callbacksByClient[clientId].Add(entry.Url);
                }
                else
                {
                    foreach (var f in flows)
                        f.CallbackUrls.Add(entry.Url);
                }

                if (!string.IsNullOrEmpty(code))
                {
                    var flow = clientId != null
                        ? flows.FirstOrDefault(f => f.ClientId.Equals(clientId, StringComparison.OrdinalIgnoreCase))
                        : flows.LastOrDefault();
                    flow?.CapturedAuthorizationCodes.Add(code);
                }
            }

            if (entry.Method.Equals("POST", StringComparison.OrdinalIgnoreCase)
                && entry.RequestBody != null
                && entry.RequestBody.Contains("grant_type=", StringComparison.OrdinalIgnoreCase)
                && entry.Url.Contains("token", StringComparison.OrdinalIgnoreCase))
            {
                var clientId = ExtractFormParam(entry.RequestBody, "client_id");
                var code = ExtractFormParam(entry.RequestBody, "code");
                if (!string.IsNullOrEmpty(clientId))
                {
                    var existing = flows.FirstOrDefault(f =>
                        f.ClientId.Equals(clientId, StringComparison.OrdinalIgnoreCase));
                    if (existing != null)
                        existing.TokenEndpoint = entry.Url;
                    else
                        flows.Add(new CapturedOAuthFlow
                        {
                            ClientId = clientId,
                            TokenEndpoint = entry.Url
                        });

                    var target = flows.First(f =>
                        f.ClientId.Equals(clientId, StringComparison.OrdinalIgnoreCase));
                    if (!string.IsNullOrEmpty(code)
                        && string.Equals(ExtractFormParam(entry.RequestBody, "grant_type"), "authorization_code", StringComparison.OrdinalIgnoreCase))
                    {
                        target.ExchangedAuthorizationCodes.Add(code);
                        target.ExchangeParams[code] = new TokenRequestParams(
                            ExtractFormParam(entry.RequestBody, "redirect_uri"),
                            ExtractFormParam(entry.RequestBody, "code_verifier"));
                        var hasSecret = !string.IsNullOrEmpty(ExtractFormParam(entry.RequestBody, "client_secret"))
                                        || !string.IsNullOrEmpty(ExtractFormParam(entry.RequestBody, "client_assertion"))
                                        || (OidcIssuerDetector.TryGetHeader(entry.RequestHeaders, "Authorization", out var authz)
                                            && authz.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase));
                        target.IsPublicClient = !hasSecret && target.IsPublicClient != false;
                    }
                }
            }

            CheckReferrerLeakage(entry, result);
        }

        foreach (var flow in flows)
        {
            if (callbacksByClient.TryGetValue(flow.ClientId, out var cbs))
                flow.CallbackUrls.AddRange(cbs.Where(u => !flow.CallbackUrls.Contains(u)));
        }

        return flows;
    }

    /// <summary>
    /// Flags a Referer that carries OAuth secrets to a different host. Same-origin Referers are the
    /// app talking to itself and are skipped; browsers strip the query from cross-origin Referers by
    /// default, so a cross-origin hit means the page loosened Referrer-Policy.
    /// </summary>
    internal static OAuthFlowFinding? ReferrerLeakFinding(NetworkEntry entry)
    {
        if (!OidcIssuerDetector.TryGetHeader(entry.RequestHeaders, "Referer", out var referer)) return null;
        if (!Uri.TryCreate(referer, UriKind.Absolute, out var refUri)
            || !Uri.TryCreate(entry.Url, UriKind.Absolute, out var reqUri))
            return null;
        if (string.Equals(refUri.Host, reqUri.Host, StringComparison.OrdinalIgnoreCase)) return null;

        var keys = QueryKeys(refUri.Query);
        string? leaked = null;
        var severity = "high";
        foreach (var k in new[] { "access_token", "id_token", "client_secret", "refresh_token" })
        {
            if (keys.Contains(k)) { leaked = k; break; }
        }

        if (leaked == null && keys.Contains("code") && IsOAuthCallback(referer))
            leaked = "code";

        if (leaked == null && keys.Contains("state") && IsAuthorizeUrl(referer))
        {
            leaked = "state";
            severity = "medium";
        }

        if (leaked == null) return null;
        if (severity == "high" && SameSite(refUri.Host, reqUri.Host))
            severity = "medium";

        return new OAuthFlowFinding
        {
            Category = "referrer-leakage",
            Severity = severity,
            Title = $"OAuth {leaked} leaked via Referer to another host",
            Description =
                $"Request to {reqUri.Host} sent a Referer whose query contains '{leaked}' (from {refUri.Host}{refUri.AbsolutePath}). "
                + (SameSite(refUri.Host, reqUri.Host) ? "The receiving host is on the same site." : "The receiving host is a third party."),
            Recommendation = "Set Referrer-Policy: no-referrer (or strict-origin) on authorize and callback pages, and clear OAuth parameters from the URL after reading them.",
            Detail = new { requestHost = reqUri.Host, refererPath = refUri.GetLeftPart(UriPartial.Path), parameter = leaked }
        };
    }

    private static void CheckReferrerLeakage(NetworkEntry entry, OAuthFlowResult result)
    {
        var finding = ReferrerLeakFinding(entry);
        if (finding == null) return;
        if (result.Findings.Any(f => f.Category == finding.Category && f.Title == finding.Title
                                     && f.Description == finding.Description))
            return;
        result.Findings.Add(finding);
    }

    private static bool SameSite(string a, string b)
    {
        static string Site(string h)
        {
            var parts = h.Split('.');
            return parts.Length <= 2 ? h : string.Join('.', parts[^2..]);
        }
        return string.Equals(Site(a), Site(b), StringComparison.OrdinalIgnoreCase);
    }

    internal static HashSet<string> ResponseTypeParts(string? responseType) =>
        (responseType ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    internal static void RunPassiveAnalysis(OAuthFlowResult result)
    {
        var flows = result.CapturedFlows;
        var issuers = flows.Select(f => f.IssuerHost).Where(h => h != null).Distinct().ToList();
        if (issuers.Count > 1)
        {
            result.Findings.Add(new OAuthFlowFinding
            {
                Category = "mix-up",
                Severity = "low",
                Title = "Multiple OAuth authorization servers in session",
                Description = $"Network log shows authorize traffic to {issuers.Count} distinct hosts: {string.Join(", ", issuers)}. " +
                              "A client that talks to several authorization servers is exposed to mix-up attacks unless it checks which server answered.",
                Recommendation = "Use a distinct redirect_uri per authorization server, or check the RFC 9207 iss parameter on the callback."
            });
        }

        var clientIds = flows.Select(f => f.ClientId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (clientIds.Count > 1 && flows.Count > 1)
        {
            result.Findings.Add(new OAuthFlowFinding
            {
                Category = "mix-up",
                Severity = "info",
                Title = "Multiple OAuth client_ids observed",
                Description = $"Captured flows for client_ids: {string.Join(", ", clientIds)}. Cross-client code substitution may be testable if redirect_uri checks are client-agnostic.",
                Recommendation = "Ensure authorization codes are bound to client_id and redirect_uri at the token endpoint."
            });
        }

        foreach (var flow in flows)
        {
            var rt = ResponseTypeParts(flow.ResponseType);
            var usesCode = rt.Count == 0 || rt.Contains("code");
            var hasS256 = !string.IsNullOrEmpty(flow.CodeChallenge)
                          && string.Equals(flow.CodeChallengeMethod, "S256", StringComparison.OrdinalIgnoreCase);
            var hasNonce = !string.IsNullOrEmpty(flow.Nonce);
            var isOidc = (flow.Scope ?? "").Split(' ').Contains("openid", StringComparer.OrdinalIgnoreCase);

            if (string.IsNullOrEmpty(flow.State))
            {
                // RFC 9700 2.1: PKCE (S256) or the OIDC nonce can stand in for state as CSRF protection.
                var (sev, why) = hasS256
                    ? ("low", "S256 PKCE is present, which RFC 9700 accepts as CSRF protection when the authorization server enforces it.")
                    : isOidc && hasNonce
                        ? ("medium", "An OIDC nonce is present, which binds the ID token but not a plain OAuth code to this browser.")
                        : ("high", "Neither PKCE nor a nonce is present, so nothing binds the callback to the browser that started the login.");
                result.Findings.Add(new OAuthFlowFinding
                {
                    Category = "state",
                    Severity = sev,
                    Title = "Authorize request missing state parameter",
                    Description = $"Captured authorize URL for client '{flow.ClientId}' has no state. {why}"
                                  + (flow.CallbackUrls.Any(cb => QueryKeys(cb).Contains("code")) ? " A code was returned on the callback." : ""),
                    Recommendation = "Send a random state and validate it on the callback, or rely on S256 PKCE only where the server enforces it.",
                    Detail = new { authorizationUrl = RedactAuthorizeUrl(flow.AuthorizationUrl) }
                });
            }
            else if (flow.State.Length < 8 || IsPredictableState(flow.State))
            {
                result.Findings.Add(new OAuthFlowFinding
                {
                    Category = "state",
                    Severity = hasS256 ? "low" : "medium",
                    Title = "Weak OAuth state parameter",
                    Description = $"State value '{Truncate(flow.State, 40)}' appears short or predictable for client '{flow.ClientId}'.",
                    Recommendation = "Use at least 128 bits of entropy (e.g. 32+ char random string)."
                });
            }

            if (rt.Contains("token"))
            {
                result.Findings.Add(new OAuthFlowFinding
                {
                    Category = "implicit-flow",
                    Severity = "high",
                    Title = $"Implicit flow (response_type={flow.ResponseType}) in use",
                    Description = "The authorize response returns an access token in the browser, where it can leak through history, Referer and scripts, and cannot be sender-constrained.",
                    Recommendation = "Use authorization code flow with PKCE instead of implicit flow."
                });
            }
            else if (rt.Contains("id_token"))
            {
                result.Findings.Add(new OAuthFlowFinding
                {
                    Category = "implicit-flow",
                    Severity = hasNonce ? "info" : "medium",
                    Title = rt.Contains("code")
                        ? $"Hybrid flow (response_type={flow.ResponseType})"
                        : "ID-token-only flow (response_type=id_token)",
                    Description = hasNonce
                        ? "The ID token comes back in the front channel. This is a standard OIDC flow; the nonce binds it to this login."
                        : "The ID token comes back in the front channel without a nonce, so a stolen ID token can be replayed. OIDC requires nonce for this response type.",
                    Recommendation = "Send and validate a nonce; prefer response_type=code with PKCE."
                });
            }

            if (string.IsNullOrEmpty(flow.CodeChallenge) && usesCode)
            {
                var publicNote = flow.IsPublicClient == true ? " The browser redeemed the code without a client secret, so this is a public client." : "";
                result.Findings.Add(new OAuthFlowFinding
                {
                    Category = "pkce",
                    Severity = isOidc && hasNonce && flow.IsPublicClient != true ? "low" : "medium",
                    Title = "Authorization code flow without PKCE",
                    Description = $"Authorize URL for '{flow.ClientId}' has no code_challenge. A leaked or injected code can be redeemed without proof of the original request."
                                  + (isOidc && hasNonce ? " The OIDC nonce partly mitigates code injection for the ID token." : "")
                                  + publicNote,
                    Recommendation = "Use PKCE with S256 for every client (RFC 9700); it is required for public clients."
                });
            }

            if (flow.CodeChallengeMethod?.Equals("plain", StringComparison.OrdinalIgnoreCase) == true)
            {
                result.Findings.Add(new OAuthFlowFinding
                {
                    Category = "pkce",
                    Severity = "high",
                    Title = "PKCE plain method used",
                    Description = "code_challenge_method=plain puts the verifier itself in the authorize URL, so anyone who sees that URL can redeem the code.",
                    Recommendation = "Set code_challenge_method=S256 only."
                });
            }

            foreach (var cb in flow.CallbackUrls)
            {
                if (!Uri.TryCreate(cb, UriKind.Absolute, out var cbUri)) continue;
                var frag = QueryKeys(cbUri.Fragment);
                if (frag.Contains("access_token") || frag.Contains("id_token"))
                {
                    var hasAccess = frag.Contains("access_token");
                    result.Findings.Add(new OAuthFlowFinding
                    {
                        Category = "fragment-exposure",
                        Severity = hasAccess ? "high" : "low",
                        Title = hasAccess ? "Access token exposed in URL fragment" : "ID token in URL fragment",
                        Description = $"Callback URL fragment contains {(hasAccess ? "an access token" : "an ID token")}: {RedactAuthorizeUrl(cb)}. Fragments stay in history and are readable by every script on the page.",
                        Recommendation = "Avoid implicit/hybrid flows; return codes in query string only and exchange server-side.",
                        Detail = new { callback = RedactAuthorizeUrl(cb) }
                    });
                    break;
                }
            }
        }
    }

    private static async Task RunBrowserLeakChecksAsync(
        AutomationContext ctx, OAuthFlowResult result, int timeoutMs)
    {
        const string script = """
            (function(){
              var out = { hasOpener: !!window.opener, referrer: document.referrer || '',
                href: location.href, hash: location.hash || '', search: location.search || '' };
              try { out.openerOrigin = window.opener ? window.opener.location.origin : null; } catch(e) { out.openerOrigin = 'blocked'; }
              return JSON.stringify(out);
            })()
            """;

        try
        {
            var json = await ctx.ExecuteJs(script);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var href = root.TryGetProperty("href", out var hr) ? hr.GetString() ?? "" : "";
            var onCallback = IsCallbackForCapturedFlow(href, result.CapturedFlows);

            if (onCallback && root.TryGetProperty("hasOpener", out var ho) && ho.GetBoolean())
            {
                var origin = root.TryGetProperty("openerOrigin", out var oo) ? oo.GetString() : "?";
                result.Findings.Add(new OAuthFlowFinding
                {
                    Category = "window-opener",
                    Severity = "medium",
                    Title = "OAuth callback page has window.opener",
                    Description = $"The current page is an OAuth callback opened as a popup and retains its opener ({origin}). A malicious opener can navigate this window or receive what it posts back.",
                    Recommendation = "Check the opener origin before posting results, and use Cross-Origin-Opener-Policy where the popup flow allows it."
                });
            }

            var hash = root.TryGetProperty("hash", out var h) ? h.GetString() ?? "" : "";
            var hashKeys = QueryKeys(hash);
            if (hashKeys.Contains("access_token") || hashKeys.Contains("id_token"))
            {
                var hasAccess = hashKeys.Contains("access_token");
                result.Findings.Add(new OAuthFlowFinding
                {
                    Category = "fragment-exposure",
                    Severity = hasAccess ? "high" : "low",
                    Title = hasAccess ? "Live page has an access token in location.hash" : "Live page has an ID token in location.hash",
                    Description = "The current URL fragment still holds an OAuth token, readable by every script on the page and kept in history.",
                    Recommendation = "Exchange code server-side; clear hash immediately after read if unavoidable."
                });
            }

            var referrer = root.TryGetProperty("referrer", out var r) ? r.GetString() ?? "" : "";
            if (Uri.TryCreate(referrer, UriKind.Absolute, out var refUri))
            {
                var keys = QueryKeys(refUri.Query);
                var hasSecret = keys.Contains("access_token") || keys.Contains("id_token")
                                || (keys.Contains("code") && IsOAuthCallback(referrer));
                if (hasSecret)
                {
                    var sameOrigin = Uri.TryCreate(href, UriKind.Absolute, out var here)
                                     && string.Equals(here.GetLeftPart(UriPartial.Authority), refUri.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase);
                    result.Findings.Add(new OAuthFlowFinding
                    {
                        Category = "referrer-leakage",
                        Severity = sameOrigin ? "low" : "high",
                        Title = "document.referrer contains OAuth credentials",
                        Description = sameOrigin
                            ? $"document.referrer still holds OAuth parameters from the same origin ({refUri.AbsolutePath}). Scripts on this page can read them."
                            : $"A page on another origin received a full Referer with OAuth parameters from {refUri.Host}{refUri.AbsolutePath}.",
                        Recommendation = "Set Referrer-Policy: no-referrer on OAuth callback pages and replace the callback URL once the code is read."
                    });
                }
            }
        }
        catch (Exception ex)
        {
            result.Errors.Add($"Browser leak check failed: {ex.Message}");
        }
    }

    private static bool IsCallbackForCapturedFlow(string href, IEnumerable<CapturedOAuthFlow> flows)
    {
        if (!Uri.TryCreate(href, UriKind.Absolute, out var here)) return false;
        if (IsOAuthCallback(href)) return true;
        foreach (var f in flows)
        {
            if (Uri.TryCreate(f.RedirectUri, UriKind.Absolute, out var r)
                && string.Equals(r.Host, here.Host, StringComparison.OrdinalIgnoreCase)
                && string.Equals(r.AbsolutePath.TrimEnd('/'), here.AbsolutePath.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static async Task RunActiveProbesAsync(
        AutomationContext? ctx, OAuthFlowResult result, OAuthFlowOptions options, CancellationToken ct)
    {
        var primary = result.CapturedFlows[0];
        var redirect = primary.RedirectUri;

        if (!options.SkipRedirectUriTests)
            await ProbeRedirectUriAsync(ctx, primary, result, options, ct);

        // The IdP cannot validate state (only the client can), so these only record what the IdP did.
        if (!options.SkipStateTests)
        {
            await ProbeAuthorizeMutationAsync(ctx, primary, result, options, "state-removed",
                url => RemoveQueryParam(url, "state"),
                loc => CodeInRedirect(loc, redirect, url: primary.AuthorizationUrl),
                "info", "Authorization endpoint issued a code without state",
                "Expected: state is optional at the IdP. Whether the callback rejects a missing state is a client check; test it by replaying the callback without state.");

            await ProbeAuthorizeMutationAsync(ctx, primary, result, options, "state-fixed",
                url => SetQueryParam(url, "state", "fixedstate00000000000001"),
                loc => CodeInRedirect(loc, redirect, url: primary.AuthorizationUrl),
                "info", "Authorization endpoint echoed a fixed state",
                "Expected: the IdP echoes whatever state it receives. The client must bind state to the browser session.");
        }

        if (!options.SkipPkceTests)
        {
            var pkceSeverity = primary.IsPublicClient == true ? "medium" : "low";
            var clientNote = primary.IsPublicClient == true
                ? " This is a public client (no client secret in the browser's token request), so PKCE is its only code-injection defence."
                : " Client type is unknown or confidential; client authentication at the token endpoint still protects the code.";

            await ProbeAuthorizeMutationAsync(ctx, primary, result, options, "pkce-stripped",
                url =>
                {
                    url = RemoveQueryParam(url, "code_challenge");
                    return RemoveQueryParam(url, "code_challenge_method");
                },
                loc => CodeInRedirect(loc, redirect, url: primary.AuthorizationUrl),
                pkceSeverity, "Authorization endpoint issued a code without PKCE",
                "The IdP does not require PKCE for this client at the authorize step. Token-endpoint enforcement was not tested." + clientNote);

            // 43 characters: the RFC 7636 minimum, so a compliant server cannot reject it for length.
            const string plainChallenge = "trowserPkcePlainProbe0000000000000000000000";
            await ProbeAuthorizeMutationAsync(ctx, primary, result, options, "pkce-plain",
                url =>
                {
                    url = SetQueryParam(url, "code_challenge", plainChallenge);
                    return SetQueryParam(url, "code_challenge_method", "plain");
                },
                loc => CodeInRedirect(loc, redirect, url: primary.AuthorizationUrl),
                pkceSeverity, "PKCE plain method accepted",
                "The IdP issued a code for code_challenge_method=plain, so a client can be downgraded from S256." + clientNote);
        }

        if (!options.SkipScopeTests)
        {
            var escalated = string.Join(" ", EscalationScopes);
            if (!string.IsNullOrEmpty(primary.Scope))
                escalated = primary.Scope + " " + escalated;

            await ProbeAuthorizeMutationAsync(ctx, primary, result, options, "scope-escalation",
                url => SetQueryParam(url, "scope", escalated),
                loc => CodeInRedirect(loc, redirect, url: primary.AuthorizationUrl),
                "info", "Authorization endpoint issued a code for extra scopes",
                "Many IdPs silently drop scopes the client may not have, so a code proves nothing by itself. Redeem it and read the granted scope in the token response to know.");
        }

        if (!options.SkipResponseTypeTests)
        {
            await ProbeAuthorizeMutationAsync(ctx, primary, result, options, "implicit-downgrade",
                url => SetQueryParam(url, "response_type", "token"),
                loc => LocationHasKey(loc, primary.AuthorizationUrl, "access_token"),
                "critical", "Implicit flow (response_type=token) accepted",
                "The IdP returned an access token in the front channel for a client that uses the code flow.");
        }

        if (!options.SkipTokenExchange)
            await ProbeTokenExchangeAsync(ctx, primary, result, options, ct);

        if (options.HoldCallback)
            result.Errors.Add(
                "holdCallback is reserved for a future callback-intercept flow; use code replay (default) after login completes.");
    }

    private static async Task ProbeRedirectUriAsync(
        AutomationContext? ctx, CapturedOAuthFlow flow, OAuthFlowResult result,
        OAuthFlowOptions options, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(flow.AuthorizationUrl)) return;

        foreach (var (evilUri, label) in BuildRedirectUriVariants(flow.RedirectUri))
        {
            ct.ThrowIfCancellationRequested();
            var testUrl = SetQueryParam(flow.AuthorizationUrl, "redirect_uri", evilUri);
            var probe = await SendAuthorizeProbeAsync(ctx, testUrl, options.TimeoutMs);
            probe.Test = $"redirect-uri-{label}";
            var verdict = ClassifyRedirectProbe(testUrl, evilUri, label, probe.StatusCode, probe.Location, probe.Body);
            probe.Verdict = verdict.Verdict;
            probe.Notes = verdict.Notes;
            probe.Body = null;
            result.Probes.Add(probe);

            if (verdict.Severity != null)
            {
                result.Findings.Add(new OAuthFlowFinding
                {
                    Category = "redirect-uri",
                    Severity = verdict.Severity,
                    Title = $"redirect_uri manipulation accepted ({label})",
                    Description = $"Authorize request with redirect_uri={evilUri} returned: {verdict.Notes}",
                    Recommendation = "Enforce exact redirect_uri match against client registration; reject open redirects.",
                    Detail = new { evilUri, location = probe.Location == null ? null : RedactAuthorizeUrl(probe.Location), probe.StatusCode }
                });
            }
        }
    }

    internal static List<(string Uri, string Label)> BuildRedirectUriVariants(string? redirectUri)
    {
        var list = new List<(string, string)>
        {
            ("https://evil.com/callback", "arbitrary-origin"),
            ("https://attacker.example/oauth/callback", "attacker-domain"),
        };

        if (!string.IsNullOrEmpty(redirectUri) && Uri.TryCreate(redirectUri, UriKind.Absolute, out var legit))
        {
            var authority = legit.IsDefaultPort ? legit.Host : $"{legit.Host}:{legit.Port}";
            list.Add(($"{legit.Scheme}://evil.{authority}{legit.PathAndQuery}", "subdomain-attack"));
            list.Add(($"{legit.Scheme}://{legit.Host}.evil.com{legit.PathAndQuery}", "suffix-attack"));
            if (legit.Scheme == Uri.UriSchemeHttps)
                list.Add(($"http://{authority}{legit.PathAndQuery}", "scheme-downgrade"));
            list.Add(($"{legit.Scheme}://{authority}{legit.AbsolutePath}/../{legit.AbsolutePath.Trim('/')}?next=https://evil.com", "path-traversal"));
            list.Add(($"{legit.Scheme}://{authority}{legit.AbsolutePath}?redirect=https://evil.com", "callback-query-redirect"));
        }

        return list;
    }

    internal sealed record RedirectVerdict(string Verdict, string? Severity, string Notes);

    /// <summary>
    /// Decides whether the IdP actually sent the browser to the manipulated redirect_uri. Only the
    /// Location target counts: a login page on the IdP host that carries the evil URI inside its own
    /// query (Okta fromURI, Entra state) is not a redirect to the attacker.
    /// </summary>
    internal static RedirectVerdict ClassifyRedirectProbe(
        string authorizeUrl, string evilUri, string label, int? status, string? location, string? body)
    {
        if (location == null)
        {
            if (status is >= 300 and < 400)
                return new("inconclusive", null, "Redirect without Location header captured");
            if (status is >= 400)
                return new("rejected", null, $"HTTP {status}");
            if (body != null && Regex.IsMatch(body, @"redirect_uri|redirect uri|reply url|AADSTS50011|invalid_request|invalid redirect", RegexOptions.IgnoreCase))
                return new("rejected", null, $"HTTP {status} error page about the redirect URI");
            return new("inconclusive", null,
                $"HTTP {status} page without redirect (login or consent). Log in at the IdP first so the probe can see where a code would be sent.");
        }

        if (!Uri.TryCreate(authorizeUrl, UriKind.Absolute, out var authUri))
            return new("inconclusive", null, "Unparseable authorize URL");
        var target = Uri.TryCreate(location, UriKind.Absolute, out var abs) && abs.Scheme is "http" or "https"
            ? location
            : authUri.GetLeftPart(UriPartial.Authority) + (location.StartsWith('/') ? location : "/" + location);
        if (!Uri.TryCreate(target, UriKind.Absolute, out var locUri) || !Uri.TryCreate(evilUri, UriKind.Absolute, out var evil))
            return new("inconclusive", null, "Unparseable Location");

        var locKeys = QueryKeys(locUri.Query);
        locKeys.UnionWith(QueryKeys(locUri.Fragment));
        var hasCode = locKeys.Contains("code") || locKeys.Contains("access_token") || locKeys.Contains("id_token");
        var isError = locKeys.Contains("error");
        var shortLoc = Truncate(RedactAuthorizeUrl(target), 140);

        var sameHostAsEvil = string.Equals(locUri.Host, evil.Host, StringComparison.OrdinalIgnoreCase)
                             && string.Equals(locUri.Scheme, evil.Scheme, StringComparison.OrdinalIgnoreCase);

        switch (label)
        {
            case "arbitrary-origin" or "attacker-domain" or "subdomain-attack" or "suffix-attack":
                if (sameHostAsEvil)
                {
                    if (hasCode) return new("vulnerable", "critical", $"Code or token sent to the attacker host: {shortLoc}");
                    if (isError) return new("suspicious", "medium", $"IdP redirected an error to the unregistered host (open redirect): {shortLoc}");
                    return new("vulnerable", "high", $"IdP redirected to the unregistered host: {shortLoc}");
                }
                break;

            case "scheme-downgrade":
                if (sameHostAsEvil && locUri.Scheme == Uri.UriSchemeHttp)
                    return hasCode
                        ? new("vulnerable", "high", $"Code sent over plain HTTP: {shortLoc}")
                        : new("suspicious", "low", $"IdP redirected to the http:// variant: {shortLoc}");
                break;

            case "path-traversal":
                if (string.Equals(locUri.Host, evil.Host, StringComparison.OrdinalIgnoreCase)
                    && (target.Contains("/../", StringComparison.Ordinal) || locKeys.Contains("next")))
                    return hasCode
                        ? new("vulnerable", "high", $"Code sent to a redirect_uri with an altered path or extra query: {shortLoc}")
                        : new("suspicious", "low", $"IdP kept the altered redirect_uri: {shortLoc}");
                break;

            case "callback-query-redirect":
                if (string.Equals(locUri.Host, evil.Host, StringComparison.OrdinalIgnoreCase) && locKeys.Contains("redirect"))
                    return hasCode
                        ? new("suspicious", "medium", $"IdP accepted an extra 'redirect' query on the registered callback and sent the code there. Exploitable only if the callback follows that parameter: {shortLoc}")
                        : new("suspicious", "low", $"IdP kept an extra query on the registered callback: {shortLoc}");
                break;
        }

        if (string.Equals(locUri.Host, authUri.Host, StringComparison.OrdinalIgnoreCase))
            return isError
                ? new("rejected", null, $"IdP returned an error on its own host: {shortLoc}")
                : new("inconclusive", null, $"IdP sent the browser to its own login or consent page; no SSO session, or validation happens later: {shortLoc}");

        if (isError)
            return new("rejected", null, $"Error sent to the registered redirect_uri: {shortLoc}");

        return new("inconclusive", null, $"Redirected elsewhere: {shortLoc}");
    }

    private static async Task ProbeAuthorizeMutationAsync(
        AutomationContext? ctx, CapturedOAuthFlow flow, OAuthFlowResult result,
        OAuthFlowOptions options, string testName, Func<string, string> mutateUrl,
        Func<string?, bool> accepted, string severity, string title, string description)
    {
        if (string.IsNullOrEmpty(flow.AuthorizationUrl)) return;

        var testUrl = mutateUrl(flow.AuthorizationUrl);
        var probe = await SendAuthorizeProbeAsync(ctx, testUrl, options.TimeoutMs);
        probe.Test = testName;
        probe.Body = null;
        result.Probes.Add(probe);
        if (probe.Verdict == "error") return;

        if (accepted(probe.Location))
        {
            var informational = severity == "info";
            probe.Verdict = informational ? "accepted" : "vulnerable";
            probe.Notes = description;
            result.Findings.Add(new OAuthFlowFinding
            {
                Category = testName.Split('-')[0],
                Severity = severity,
                Title = title,
                Description = description + $" Location: {Truncate(RedactAuthorizeUrl(probe.Location ?? ""), 150)}",
                Recommendation = informational ? null : "Reject malformed or policy-violating authorize requests.",
                Detail = new { testUrl = RedactAuthorizeUrl(testUrl), probe.StatusCode }
            });
        }
        else if (probe.StatusCode is >= 400)
        {
            probe.Verdict = "rejected";
        }
        else if (probe.Location != null && LocationHasKey(probe.Location, flow.AuthorizationUrl, "error"))
        {
            probe.Verdict = "rejected";
            probe.Notes = $"error redirect: {Truncate(RedactAuthorizeUrl(probe.Location), 120)}";
        }
        else
        {
            probe.Verdict = "inconclusive";
            probe.Notes = probe.Location == null
                ? $"HTTP {probe.StatusCode} without redirect (login page?). Needs an SSO session at the IdP."
                : $"Redirect to {Truncate(RedactAuthorizeUrl(probe.Location), 120)}";
        }
    }

    private static async Task ProbeTokenExchangeAsync(
        AutomationContext? ctx, CapturedOAuthFlow flow, OAuthFlowResult result,
        OAuthFlowOptions options, CancellationToken ct)
    {
        var tokenEndpoint = flow.TokenEndpoint ?? options.TokenEndpoint;
        if (string.IsNullOrEmpty(tokenEndpoint))
        {
            result.Errors.Add("Token replay skipped: no token_endpoint in network log or request.");
            return;
        }

        ct.ThrowIfCancellationRequested();

        var replayCode = flow.ExchangedAuthorizationCodes.LastOrDefault();
        var exchangedByBrowser = replayCode != null;
        replayCode ??= flow.CapturedAuthorizationCodes.LastOrDefault();
        var canary = false;
        if (string.IsNullOrEmpty(replayCode))
        {
            if (!options.UseCanaryTokenExchange)
            {
                result.Errors.Add(
                    "Token replay skipped: no authorization code in the network log. Complete login first, or set useCanaryTokenExchange true for a forged-code canary.");
                return;
            }

            replayCode = "stolen_or_replayed_code_00000000000000000000";
            canary = true;
        }

        flow.ExchangeParams.TryGetValue(replayCode, out var original);
        var body = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = replayCode,
            ["client_id"] = flow.ClientId,
        };
        var redirectUri = original?.RedirectUri ?? flow.RedirectUri;
        if (!string.IsNullOrEmpty(redirectUri))
            body["redirect_uri"] = redirectUri;
        // Without the original verifier a PKCE-bound code is refused for the wrong reason and
        // single-use is never tested.
        if (!string.IsNullOrEmpty(original?.CodeVerifier))
            body["code_verifier"] = original.CodeVerifier;

        var form = string.Join("&", body.Select(kv =>
            $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));

        string responseJson;
        try
        {
            if (ctx != null)
            {
                var headers = new Dictionary<string, string>
                {
                    ["Content-Type"] = "application/x-www-form-urlencoded"
                };
                responseJson = await ctx.Fetch(tokenEndpoint, "POST", headers, form, options.TimeoutMs);
            }
            else
            {
                responseJson = await HttpPostFormAsync(tokenEndpoint, form, options.TimeoutMs, ct);
            }
        }
        catch (Exception ex)
        {
            result.Errors.Add($"Token replay probe failed: {ex.Message}");
            return;
        }

        using var doc = JsonDocument.Parse(responseJson);
        var root = doc.RootElement;
        var status = root.TryGetProperty("status", out var st) && st.TryGetInt32(out var stv) ? stv : 0;
        var respBody = root.TryGetProperty("body", out var b) ? b.GetString() ?? "" : "";

        var probe = new FlowProbe
        {
            Test = canary ? "token-exchange-canary-code" : "token-exchange-code-replay",
            Url = tokenEndpoint,
            StatusCode = status
        };
        var (verdict, notes) = ClassifyTokenReplay(status, respBody, !string.IsNullOrEmpty(original?.CodeVerifier),
            flow.CodeChallenge != null);
        probe.Verdict = verdict;
        probe.Notes = notes;

        if (verdict == "vulnerable")
        {
            result.Findings.Add(new OAuthFlowFinding
            {
                Category = "token-exchange",
                Severity = canary || exchangedByBrowser ? "critical" : "high",
                Title = canary
                    ? "Token endpoint issued tokens for invalid authorization code"
                    : "Token endpoint accepted replay of an authorization code",
                Description = canary
                    ? "POST with a forged authorization code returned access_token/id_token."
                    : exchangedByBrowser
                        ? "The browser had already redeemed this code; redeeming it again returned tokens (single-use violation, RFC 6749 4.1.2)."
                        : "A code from the callback URL returned tokens. The redemption was not seen in the browser; if the app redeems codes server-side this is a replay, otherwise Trowser made the first redemption.",
                Recommendation = "Make codes single-use and revoke tokens already issued for a replayed code."
            });
        }

        result.Probes.Add(probe);
    }

    /// <summary>
    /// Reads the token endpoint answer to a code replay. Only invalid_grant means the code was
    /// refused; client-authentication and request errors stop the server before the code is checked.
    /// </summary>
    internal static (string Verdict, string Notes) ClassifyTokenReplay(int status, string body, bool sentVerifier, bool flowUsedPkce)
    {
        string? error = null;
        var hasToken = false;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (doc.RootElement.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String)
                    error = e.GetString();
                hasToken = doc.RootElement.TryGetProperty("access_token", out _)
                           || doc.RootElement.TryGetProperty("id_token", out _);
            }
        }
        catch { /* not JSON */ }

        if (status is >= 200 and < 300 && hasToken)
            return ("vulnerable", "Tokens returned for a replayed code");

        switch (error)
        {
            case "invalid_grant":
                return flowUsedPkce && !sentVerifier
                    ? ("inconclusive", "invalid_grant, but the code_verifier was not captured, so the refusal may be the PKCE check rather than single-use")
                    : ("rejected", "invalid_grant: code refused on replay");
            case "invalid_client" or "unauthorized_client":
                return ("inconclusive", $"{error}: the server needs client authentication Trowser does not have, so the code was never checked");
            case "invalid_request":
                return ("inconclusive", "invalid_request: request shape refused before the code was checked");
        }

        if (status == 401)
            return ("inconclusive", "HTTP 401: client authentication required");
        return ("inconclusive", $"HTTP {status} {Truncate(body, 120)}");
    }

    private static async Task<FlowProbe> SendAuthorizeProbeAsync(
        AutomationContext? ctx, string url, int timeoutMs)
    {
        var probe = new FlowProbe { Url = url };

        try
        {
            string json;
            if (ctx != null)
                json = await ctx.Fetch(url, "GET", null, null, timeoutMs, "manual");
            else
                json = await HttpGetManualAsync(url, timeoutMs);

            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            probe.StatusCode = root.TryGetProperty("status", out var st) && st.TryGetInt32(out var s) ? s : null;

            if (root.TryGetProperty("headers", out var hdrs) && hdrs.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in hdrs.EnumerateObject())
                {
                    if (prop.Name.Equals("Location", StringComparison.OrdinalIgnoreCase))
                    {
                        probe.Location = prop.Value.GetString();
                        break;
                    }
                }
            }

            probe.Body = root.TryGetProperty("body", out var b) ? b.GetString() : null;
            probe.Verdict = "inconclusive";
            probe.Notes = probe.Location != null ? Truncate(RedactAuthorizeUrl(probe.Location), 120) : $"HTTP {probe.StatusCode}";
        }
        catch (Exception ex)
        {
            probe.Verdict = "error";
            probe.Notes = ex.Message;
        }

        return probe;
    }

    private static async Task<string> HttpGetManualAsync(string url, int timeoutMs)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        var resp = await Http.SendAsync(req, cts.Token);
        var body = await resp.Content.ReadAsStringAsync(cts.Token);
        var headers = new Dictionary<string, string>();
        foreach (var h in resp.Headers)
            headers[h.Key] = string.Join(", ", h.Value);
        return JsonSerializer.Serialize(new
        {
            ok = resp.IsSuccessStatusCode,
            status = (int)resp.StatusCode,
            headers,
            body
        });
    }

    private static async Task<string> HttpPostFormAsync(
        string url, string form, int timeoutMs, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        using var content = new StringContent(form, Encoding.UTF8, "application/x-www-form-urlencoded");
        var resp = await Http.PostAsync(url, content, cts.Token);
        var body = await resp.Content.ReadAsStringAsync(cts.Token);
        return JsonSerializer.Serialize(new { status = (int)resp.StatusCode, body });
    }

    private static async Task<CapturedOAuthFlow?> TryBuildFlowFromDiscoveryAsync(
        string issuer, OAuthFlowOptions options, CancellationToken ct)
    {
        try
        {
            var discovery = await OidcDiscoveryFetcher.TryFetchAsync(issuer, options.TimeoutMs, ct);
            if (!discovery.Found || discovery.Configuration is not { } root)
                return null;
            var authEp = root.TryGetProperty("authorization_endpoint", out var ae) ? ae.GetString() : null;
            if (string.IsNullOrEmpty(authEp)) return null;

            var clientId = options.ClientId ?? "test-client";
            var redirect = options.RedirectUri ?? "https://localhost/callback";
            var url = $"{authEp}?client_id={Uri.EscapeDataString(clientId)}" +
                      $"&redirect_uri={Uri.EscapeDataString(redirect)}" +
                      "&response_type=code&scope=openid";

            var flow = ParseAuthorizeUrl(url);
            if (flow == null) return null;
            if (root.TryGetProperty("token_endpoint", out var te))
                flow.TokenEndpoint = te.GetString();
            return flow;
        }
        catch
        {
            return null;
        }
    }

    private static CapturedOAuthFlow? ParseAuthorizeUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return null;
        if (!IsAuthorizeUrl(url)) return null;

        var clientId = ExtractQueryParamFromUrl(url, "client_id");
        if (string.IsNullOrEmpty(clientId)) return null;

        return new CapturedOAuthFlow
        {
            AuthorizationUrl = url,
            ClientId = clientId,
            RedirectUri = ExtractQueryParamFromUrl(url, "redirect_uri"),
            State = ExtractQueryParamFromUrl(url, "state"),
            Nonce = ExtractQueryParamFromUrl(url, "nonce"),
            CodeChallenge = ExtractQueryParamFromUrl(url, "code_challenge"),
            CodeChallengeMethod = ExtractQueryParamFromUrl(url, "code_challenge_method"),
            Scope = ExtractQueryParamFromUrl(url, "scope"),
            ResponseType = ExtractQueryParamFromUrl(url, "response_type"),
            IssuerHost = uri.Host
        };
    }

    internal static bool IsAuthorizeUrl(string url) =>
        OidcIssuerDetector.IsAuthorizeUrl(url);

    internal static bool IsOAuthCallback(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
        var frag = QueryKeys(uri.Fragment);
        if (frag.Contains("access_token") || frag.Contains("id_token")) return true;
        var query = QueryKeys(uri.Query);
        if (query.Contains("access_token") || query.Contains("id_token")) return true;
        if (!query.Contains("code") && !frag.Contains("code")) return false;
        if (query.Contains("state") || frag.Contains("state")) return true;
        var path = uri.AbsolutePath;
        return path.Contains("callback", StringComparison.OrdinalIgnoreCase)
               || path.Contains("redirect", StringComparison.OrdinalIgnoreCase)
               || path.Contains("oauth", StringComparison.OrdinalIgnoreCase)
               || path.Contains("signin", StringComparison.OrdinalIgnoreCase)
               || path.Contains("auth", StringComparison.OrdinalIgnoreCase);
    }

    private static Uri? ResolveLocation(string? location, string? baseUrl)
    {
        if (string.IsNullOrEmpty(location)) return null;
        if (Uri.TryCreate(location, UriKind.Absolute, out var abs) && abs.Scheme is "http" or "https") return abs;
        if (Uri.TryCreate(baseUrl, UriKind.Absolute, out var b) && Uri.TryCreate(b, location, out var rel)) return rel;
        return null;
    }

    private static bool LocationHasKey(string? location, string? baseUrl, string key)
    {
        var loc = ResolveLocation(location, baseUrl);
        if (loc == null) return false;
        return QueryKeys(loc.Query).Contains(key) || QueryKeys(loc.Fragment).Contains(key);
    }

    /// <summary>True when the IdP redirected back to the client's redirect_uri host with a code.</summary>
    private static bool CodeInRedirect(string? location, string? legitRedirect, string? url)
    {
        var loc = ResolveLocation(location, url);
        if (loc == null) return false;
        var keys = QueryKeys(loc.Query);
        keys.UnionWith(QueryKeys(loc.Fragment));
        if (!keys.Contains("code") || keys.Contains("error")) return false;
        if (Uri.TryCreate(legitRedirect, UriKind.Absolute, out var r))
            return string.Equals(r.Host, loc.Host, StringComparison.OrdinalIgnoreCase);
        return !(Uri.TryCreate(url, UriKind.Absolute, out var a) && string.Equals(a.Host, loc.Host, StringComparison.OrdinalIgnoreCase));
    }

    internal static HashSet<string> QueryKeys(string queryOrFragmentOrUrl)
    {
        var s = queryOrFragmentOrUrl;
        if (Uri.TryCreate(s, UriKind.Absolute, out var u) && u.Scheme is "http" or "https")
            s = u.Query;
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        s = s.TrimStart('?', '#');
        if (string.IsNullOrEmpty(s)) return set;
        foreach (var pair in s.Split('&'))
        {
            var eq = pair.IndexOf('=');
            var key = eq >= 0 ? pair[..eq] : pair;
            if (key.Length == 0) continue;
            try { set.Add(Uri.UnescapeDataString(key)); }
            catch { set.Add(key); }
        }
        return set;
    }

    private static bool IsPredictableState(string state) =>
        Regex.IsMatch(state, @"^(test|123|abc|state|fixed)", RegexOptions.IgnoreCase)
        || state.All(c => c == state[0]);

    private static string? GuessClientFromCallback(string callbackUrl, List<CapturedOAuthFlow> flows)
    {
        if (!Uri.TryCreate(callbackUrl, UriKind.Absolute, out var cb)) return null;
        foreach (var f in flows)
        {
            if (string.IsNullOrEmpty(f.RedirectUri)) continue;
            if (!Uri.TryCreate(f.RedirectUri, UriKind.Absolute, out var r)) continue;
            if (string.Equals(r.Host, cb.Host, StringComparison.OrdinalIgnoreCase)
                && r.AbsolutePath.Equals(cb.AbsolutePath, StringComparison.OrdinalIgnoreCase))
                return f.ClientId;
        }
        return flows.Count == 1 ? flows[0].ClientId : null;
    }

    private static void MergeFlow(List<CapturedOAuthFlow> flows, CapturedOAuthFlow incoming)
    {
        var existing = flows.FirstOrDefault(f =>
            f.ClientId.Equals(incoming.ClientId, StringComparison.OrdinalIgnoreCase)
            && f.AuthorizationUrl == incoming.AuthorizationUrl);
        if (existing != null)
        {
            if (string.IsNullOrEmpty(existing.TokenEndpoint) && incoming.TokenEndpoint != null)
                existing.TokenEndpoint = incoming.TokenEndpoint;
            return;
        }
        flows.Add(incoming);
    }

    private static string SetQueryParam(string url, string name, string value)
    {
        var uri = new UriBuilder(url);
        var query = ParseQuery(uri.Query);
        query[name] = value;
        uri.Query = string.Join("&", query.Select(kv =>
            $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
        return uri.Uri.ToString();
    }

    private static string RemoveQueryParam(string url, string name)
    {
        var uri = new UriBuilder(url);
        var query = ParseQuery(uri.Query);
        query.Remove(name);
        uri.Query = query.Count == 0
            ? ""
            : string.Join("&", query.Select(kv =>
                $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
        return uri.Uri.ToString();
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var q = query.TrimStart('?');
        if (string.IsNullOrEmpty(q)) return dict;
        foreach (var pair in q.Split('&'))
        {
            var eq = pair.IndexOf('=');
            if (eq < 0) continue;
            var key = Uri.UnescapeDataString(pair[..eq]);
            var val = Uri.UnescapeDataString(pair[(eq + 1)..]);
            dict[key] = val;
        }
        return dict;
    }

    private static string? ExtractQueryParamFromUrl(string url, string name)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return null;
        return ExtractQueryParam(uri.Query, name);
    }

    private static string? ExtractQueryParam(string query, string name)
    {
        var q = query.TrimStart('?');
        foreach (var pair in q.Split('&'))
        {
            var eq = pair.IndexOf('=');
            if (eq < 0) continue;
            var key = Uri.UnescapeDataString(pair[..eq]);
            if (key.Equals(name, StringComparison.OrdinalIgnoreCase))
                return Uri.UnescapeDataString(pair[(eq + 1)..]);
        }
        return null;
    }

    private static string? ExtractFormParam(string body, string name)
    {
        foreach (var pair in body.Split('&'))
        {
            var eq = pair.IndexOf('=');
            if (eq < 0) continue;
            var key = Uri.UnescapeDataString(pair[..eq]);
            if (key.Equals(name, StringComparison.OrdinalIgnoreCase))
                return Uri.UnescapeDataString(pair[(eq + 1)..]);
        }
        return null;
    }

    private static OAuthFlowSummary BuildSummary(OAuthFlowResult result)
    {
        var s = new OAuthFlowSummary { FlowsCaptured = result.CapturedFlows.Count, ProbesRun = result.Probes.Count };
        foreach (var f in result.Findings)
        {
            switch (f.Severity.ToLowerInvariant())
            {
                case "critical": s.Critical++; break;
                case "high": s.High++; break;
                case "medium": s.Medium++; break;
                case "low": s.Low++; break;
                default: s.Info++; break;
            }
        }
        return s;
    }

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..max] + "…";

    public static string RedactAuthorizeUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return url;
        var sensitive = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "state", "nonce", "code_challenge", "code", "code_challenge_method" };
        var kept = uri.Query.TrimStart('?').Split('&')
            .Where(p =>
            {
                var eq = p.IndexOf('=');
                var key = eq < 0 ? p : p[..eq];
                return !sensitive.Contains(key);
            });
        var path = uri.GetLeftPart(UriPartial.Path);
        var qb = string.Join("&", kept);
        return string.IsNullOrEmpty(qb) ? path : $"{path}?{qb}";
    }

    public static string Format(OAuthFlowResult result)
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== OAuth/OIDC Flow Security Test ===");
        sb.AppendLine($"Flows captured: {result.CapturedFlows.Count}");
        sb.AppendLine($"Probes run: {result.Probes.Count}");
        sb.AppendLine($"Elapsed: {result.ElapsedMs}ms");
        sb.AppendLine();

        if (result.CapturedFlows.Count > 0)
        {
            sb.AppendLine("CAPTURED FLOWS:");
            foreach (var f in result.CapturedFlows)
            {
                sb.AppendLine($"  client_id={f.ClientId} redirect_uri={f.RedirectUri ?? "(none)"}");
                sb.AppendLine($"    authorize: {Truncate(f.AuthorizationUrl, 100)}");
                if (f.TokenEndpoint != null)
                    sb.AppendLine($"    token: {f.TokenEndpoint}");
            }
            sb.AppendLine();
        }

        if (result.Findings.Count > 0)
        {
            sb.AppendLine($"FINDINGS: {result.Findings.Count}");
            sb.AppendLine($"  Critical: {result.Summary.Critical}, High: {result.Summary.High}, " +
                           $"Medium: {result.Summary.Medium}, Low: {result.Summary.Low}, Info: {result.Summary.Info}");
            sb.AppendLine();
            foreach (var f in result.Findings.OrderByDescending(x => SeverityRank(x.Severity)))
            {
                sb.AppendLine($"[{f.Severity.ToUpper()}] [{f.Category}] {f.Title}");
                sb.AppendLine($"  {f.Description}");
                if (f.Recommendation != null)
                    sb.AppendLine($"  Recommendation: {f.Recommendation}");
                sb.AppendLine();
            }
        }
        else
        {
            sb.AppendLine("No findings.");
        }

        if (result.Probes.Count > 0)
        {
            sb.AppendLine("PROBES:");
            foreach (var p in result.Probes)
                sb.AppendLine($"  [{p.Verdict}] {p.Test} HTTP {p.StatusCode} {Truncate(p.Notes ?? "", 80)}");
        }

        if (result.Errors.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("ERRORS:");
            foreach (var e in result.Errors)
                sb.AppendLine($"  - {e}");
        }

        return sb.ToString().TrimEnd();
    }

    private static int SeverityRank(string s) => s.ToLowerInvariant() switch
    {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1
    };
}
