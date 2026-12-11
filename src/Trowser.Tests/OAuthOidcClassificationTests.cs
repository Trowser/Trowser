using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Trowser.Automation;
using Trowser.Security;
using Xunit;

namespace Trowser.Tests;

/// <summary>Classification rules in the OAuth/OIDC engine that decide between a finding and a false positive.</summary>
public sealed class OAuthOidcClassificationTests
{
    const string Authorize = "https://idp.example/oauth2/v1/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=s1234567890";

    [Fact]
    public void Redirect_probe_landing_on_the_idp_login_page_is_inconclusive()
    {
        // Okta keeps the whole authorize request, including the evil redirect_uri, in fromURI.
        var location = "/login/login.htm?fromURI=%2Foauth2%2Fv1%2Fauthorize%3Fredirect_uri%3Dhttps%253A%252F%252Fevil.com%252Fcallback%26code%3Dx";
        var v = OAuthFlowTester.ClassifyRedirectProbe(Authorize, "https://evil.com/callback", "arbitrary-origin", 302, location, null);
        Assert.Equal("inconclusive", v.Verdict);
        Assert.Null(v.Severity);
    }

    [Fact]
    public void Redirect_probe_sending_a_code_to_the_foreign_host_is_critical()
    {
        var v = OAuthFlowTester.ClassifyRedirectProbe(Authorize, "https://evil.com/callback", "arbitrary-origin", 302,
            "https://evil.com/callback?code=abc&state=s1234567890", null);
        Assert.Equal(("vulnerable", "critical"), (v.Verdict, v.Severity));
    }

    [Fact]
    public void Redirect_probe_error_page_about_redirect_uri_is_rejected()
    {
        var v = OAuthFlowTester.ClassifyRedirectProbe(Authorize, "https://evil.com/callback", "arbitrary-origin", 200, null,
            "<h1>Error</h1><p>AADSTS50011: The redirect URI does not match.</p>");
        Assert.Equal("rejected", v.Verdict);
    }

    [Theory]
    [InlineData(200, "{\"access_token\":\"x\",\"token_type\":\"Bearer\"}", true, true, "vulnerable")]
    [InlineData(400, "{\"error\":\"invalid_grant\"}", true, true, "rejected")]
    [InlineData(400, "{\"error\":\"invalid_grant\"}", false, true, "inconclusive")]
    [InlineData(401, "{\"error\":\"invalid_client\"}", true, false, "inconclusive")]
    public void Code_replay_verdicts(int status, string body, bool sentVerifier, bool flowUsedPkce, string expected)
    {
        Assert.Equal(expected, OAuthFlowTester.ClassifyTokenReplay(status, body, sentVerifier, flowUsedPkce).Verdict);
    }

    [Fact]
    public void Hybrid_response_type_with_nonce_is_not_high()
    {
        var result = new OAuthFlowTester.OAuthFlowResult
        {
            CapturedFlows =
            [
                new OAuthFlowTester.CapturedOAuthFlow
                {
                    AuthorizationUrl = Authorize, ClientId = "app", RedirectUri = "https://app.example/cb",
                    State = "s1234567890abcdef", Nonce = "n-123", Scope = "openid profile",
                    ResponseType = "code id_token", CodeChallenge = new string('a', 43), CodeChallengeMethod = "S256",
                    IssuerHost = "idp.example"
                }
            ]
        };
        OAuthFlowTester.RunPassiveAnalysis(result);
        Assert.DoesNotContain(result.Findings, f => f.Severity is "high" or "critical");
    }

    [Theory]
    [InlineData("https://app.example/cb?code=abc&state=xyz", "https://app.example/api/me", null)]
    [InlineData("https://app.example/cb?code=abc&state=xyz", "https://cdn.thirdparty.example/lib.js", "high")]
    [InlineData("https://app.example/cb?code=abc&state=xyz", "https://static.app.example/lib.js", "medium")]
    [InlineData("https://app.example/search?decode=1&code_page=3", "https://cdn.thirdparty.example/lib.js", null)]
    public void Referer_leak_needs_another_host_and_an_exact_oauth_key(string referer, string requestUrl, string? severity)
    {
        var entry = new NetworkEntry
        {
            Method = "GET", Url = requestUrl, StatusCode = 200,
            RequestHeaders = new Dictionary<string, string> { ["Referer"] = referer }
        };
        Assert.Equal(severity, OAuthFlowTester.ReferrerLeakFinding(entry)?.Severity);
    }

    [Theory]
    [InlineData("invalid_client", 401, "inconclusive")]
    [InlineData("invalid_grant", 400, "allowed")]
    [InlineData("unauthorized_client", 400, "blocked")]
    [InlineData("invalid_request", 400, "unknown")]
    public void Grant_type_probe_verdicts(string error, int status, string expected)
    {
        var probe = new OidcAnalyzer.GrantTypeProbe { ErrorCode = error, StatusCode = status };
        Assert.Equal(expected, OidcAnalyzer.ClassifyGrantTypeResponse(probe));
    }

    [Fact]
    public void Entra_tenant_template_issuer_matches_a_concrete_tenant()
    {
        Assert.True(OidcAnalyzer.IssuerMatchesDiscoveryPrefix(
            "https://login.microsoftonline.com/{tenantid}/v2.0",
            "https://login.microsoftonline.com/0f1e2d3c-aaaa-bbbb-cccc-1234567890ab/v2.0"));
        Assert.False(OidcAnalyzer.IssuerMatchesDiscoveryPrefix(
            "https://login.microsoftonline.com/{tenantid}/v2.0", "https://evil.example/tenant/v2.0"));
    }

    [Fact]
    public void Acr_test_pattern_matches_whole_words_only()
    {
        Assert.False(OidcAnalyzer.ContainsToken("urn:example:device", "dev"));
        Assert.True(OidcAnalyzer.ContainsToken("urn:example:mock-mfa", "mock"));
    }

    [Theory]
    [InlineData("https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize?client_id=app",
        "https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0")]
    [InlineData("https://dev-1.okta.com/oauth2/default/v1/authorize?client_id=app", "https://dev-1.okta.com/oauth2/default")]
    public void Authorize_url_yields_the_provider_issuer(string url, string issuer)
    {
        Assert.Equal(issuer, OidcIssuerDetector.IssuerFromAuthorizeUrl(url));
    }

    [Fact]
    public void Access_token_for_an_api_audience_is_not_an_audience_finding()
    {
        var token = Jwt(new { alg = "RS256", kid = "k" },
            new { iss = "https://idp.example", aud = "https://api.example", scp = "read", exp = Future });
        var findings = OidcRpTokenValidator.CheckClaims(token, "access_token", "header:authorization",
            new OidcRpTokenValidator.RpTokenOptions { ExpectedClientIds = ["app"], ExpectedIssuer = "https://idp.example" },
            DateTimeOffset.UtcNow);
        Assert.DoesNotContain(findings, f => f.Title.Contains("audience", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Id_token_for_another_client_is_medium()
    {
        var token = Jwt(new { alg = "RS256", kid = "k" },
            new { iss = "https://idp.example", aud = "other-app", nonce = "n1", exp = Future });
        var findings = OidcRpTokenValidator.CheckClaims(token, "id_token", "storage",
            new OidcRpTokenValidator.RpTokenOptions { ExpectedClientIds = ["app"], ExpectedNonces = ["n1"], ExpectedIssuer = "https://idp.example" },
            DateTimeOffset.UtcNow);
        Assert.Contains(findings, f => f.Severity == "medium" && f.Title.Contains("audience", StringComparison.Ordinal));
    }

    [Fact]
    public void Expired_bearer_token_accepted_by_an_api_is_reported_once_per_host()
    {
        var sent = DateTime.UtcNow;
        var token = Jwt(new { alg = "RS256" },
            new { iss = "https://idp.example", aud = "api", exp = new DateTimeOffset(sent).ToUnixTimeSeconds() - 3600 });
        NetworkEntry Call(string path, int status) => new()
        {
            Method = "GET", Url = "https://api.example" + path, StatusCode = status, Timestamp = sent,
            RequestHeaders = new Dictionary<string, string> { ["Authorization"] = "Bearer " + token }
        };
        var findings = OidcRpTokenValidator.FindExpiredTokenAcceptance(
            [Call("/a", 200), Call("/b", 200), Call("/c", 401)],
            new OidcRpTokenValidator.RpTokenOptions { ExpectedIssuer = "https://idp.example" });
        Assert.Single(findings);
        Assert.Equal("medium", findings[0].Severity);
    }

    [Fact]
    public void Es256_signature_verifies_and_an_unknown_kid_is_not_a_failure()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = ec.ExportParameters(false);
        var jwks = JsonSerializer.Serialize(new
        {
            keys = new[] { new { kty = "EC", crv = "P-256", kid = "k1", use = "sig", x = B64(p.Q.X!), y = B64(p.Q.Y!) } }
        });

        string Signed(string kid)
        {
            var input = $"{B64Json(new { alg = "ES256", kid })}.{B64Json(new { iss = "https://idp.example" })}";
            var sig = ec.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return input + "." + B64(sig);
        }

        Assert.True(OidcRpTokenValidator.VerifyWithJwks(Signed("k1"), jwks));
        Assert.Null(OidcRpTokenValidator.VerifyWithJwks(Signed("rotated"), jwks));

        var tampered = Signed("k1");
        tampered = tampered[..^4] + (tampered[^4] == 'A' ? "B" : "A") + tampered[^3..];
        Assert.False(OidcRpTokenValidator.VerifyWithJwks(tampered, jwks));
    }

    static long Future => DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds();

    static string Jwt(object header, object payload) => $"{B64Json(header)}.{B64Json(payload)}.c2lnbmF0dXJlLXNpZ25hdHVyZQ";

    static string B64Json(object o) => B64(JsonSerializer.SerializeToUtf8Bytes(o));

    static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
