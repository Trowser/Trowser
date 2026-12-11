// @title 3 OAuth OIDC From Network
// @shadow never
// @effects mutates
// OAuth 2.0 / OpenID Connect from the network log. Log in through the app first.
//
// Step 1 is passive (the default):
//   a. Session posture. What this browser saw: an authorize redirect, a bearer token,
//      or a reverse-proxy / BFF login (session cookie, a hop to the login UI, no
//      /authorize request). Tokens in URLs, ID-token claims (iss, aud, nonce, exp),
//      signatures against the issuer's JWKS, and APIs that accept expired tokens.
//      Claim values are not printed.
//   b. Provider audit when discovery exists (grants, PKCE, signing, endpoints).
//      Advertised-only weaknesses are low; what the flow actually used is graded in c.
//      Many IdPs do not publish /.well-known/openid-configuration. Auto-detect uses
//      discovery traffic, JWT iss, or an authorize URL. A BFF login does not reveal the
//      issuer, and the login UI host is not a substitute. Set it yourself:
//
//          string? issuer = "https://login.example.com/realms/myrealm";
//
//      Same value as the `issuer` field on POST /api/security/oidc-analyze.
//   c. Front-channel flow. Captured /authorize and callback traffic: state, PKCE,
//      response_type, tokens in fragments, cross-site Referer leaks, mix-up hints.
//
// Step 2 is active and off by default. Set runActiveProbes = true only on a lab or an
// authorised target. It sends crafted /authorize requests with tampered redirect_uri
// values and replays the authorization code the browser already exchanged (with its
// own code_verifier). An IdP that follows RFC 6749 may revoke the tokens from that
// code, so you may have to log in again. State, PKCE, scope and response_type
// mutation probes stay off; use POST /api/security/oauth-flow-test for those.

string? issuer = null;
bool runActiveProbes = false;

var url = await GetCurrentUrl();
var title = await GetTitle();
Log($"OAuth / OIDC analysis (from network): {title}");
Log($"URL: {url}");
Log("");

Assert.Section("1a. OIDC session visible to the browser");
var session = await PrintOidcSessionReport();
AssertOidcSessionClean(session, minSeverity: "medium");

Assert.Section("1b. OpenID Connect discovery document & provider checks");
var resolved = string.IsNullOrWhiteSpace(issuer) ? session.Issuer : issuer.Trim();
if (!string.IsNullOrWhiteSpace(resolved) || !session.Observed)
{
    var provider = await PrintOidcAnalysisReport(includeDetails: false, issuer: resolved, testGrantTypes: false);
    AssertOidcAnalysisClean(provider, minSeverity: "medium");
}
else
{
    Log("Provider audit skipped. Set issuer at the top of this script (see the header comment) and run again.");
    Assert.Pass("Provider audit skipped — issuer was not in the browser");
}

Assert.Section("1c. OAuth front-channel flow (passive)");
var flow = await PrintOAuthFlowReport(new OAuthFlowTester.OAuthFlowOptions { PassiveOnly = true }, includeDetails: true);
AssertOAuthFlowClean(flow, minSeverity: "medium");

Assert.Section("2. Active probes: redirect_uri and code replay");
if (!runActiveProbes)
{
    Log("Skipped. Set runActiveProbes = true at the top of this script (lab or authorised targets only).");
    Assert.Pass("Active probes skipped (runActiveProbes = false)");
}
else if (flow.CapturedFlows.Count == 0)
{
    Log("Skipped. No /authorize request was captured — log in through the app with the network log on, then run again.");
    Assert.Pass("Active probes skipped — no captured authorize flow");
}
else
{
    var active = await RunOAuthFlowTest(new OAuthFlowTester.OAuthFlowOptions
    {
        PassiveOnly = false,
        CheckBrowserLeaks = false,
        SkipStateTests = true,
        SkipPkceTests = true,
        SkipScopeTests = true,
        SkipResponseTypeTests = true,
    });

    foreach (var p in active.Probes)
    {
        var color = p.Verdict switch
        {
            "vulnerable" => "#F44747",
            "suspicious" or "inconclusive" => "#CCA700",
            _ => "#888888",
        };
        Log($"  {p.Test,-28} {p.Verdict,-12} {(p.StatusCode?.ToString() ?? "-"),4}  {p.Notes}", color);
    }

    var activeFindings = active.Findings
        .Where(f => f.Category is "redirect-uri" or "token-exchange")
        .ToList();
    foreach (var f in activeFindings)
        Log($"  [{f.Severity.ToUpper()}] {f.Title}");

    var flagged = activeFindings.Where(f => f.Severity is "critical" or "high" or "medium").ToList();
    var inconclusive = active.Probes.Count(p => p.Verdict == "inconclusive");
    if (flagged.Count > 0)
        Assert.Fail($"redirect_uri / code replay: {flagged.Count} finding(s)");
    else if (active.Probes.Count == 0)
        Assert.Pass("No active probe could run (no authorize URL or token endpoint captured)");
    else if (inconclusive == active.Probes.Count)
        Assert.Pass($"All {inconclusive} probe(s) inconclusive — log in at the IdP in this browser so it redirects instead of showing a login page, then run again");
    else
        Assert.Pass($"redirect_uri and code replay probes found nothing notable ({active.Probes.Count} probe(s), {inconclusive} inconclusive)");
}
