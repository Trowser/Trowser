using Trowser.Automation;
using Trowser.Security;
using Xunit;

namespace Trowser.Tests.Security;

public class SecretsHarvestNoiseTests
{
    [Fact]
    public void StorageAudit_SkipsConsentKeySsnFalsePositive()
    {
        var checker = new StorageAuditChecker();
        var result = checker.Run(
            "https://example.test/",
            localStorage: new Dictionary<string, string>
            {
                ["_sp_user_consent_4595"] = "{\"groups\":\"1,2,3\",\"date\":\"19990101-1234\"}"
            },
            sessionStorage: []);

        Assert.DoesNotContain(result.Findings, f => f.Category == "SsnInStorage");
    }

    [Fact]
    public void StorageAudit_SkipsPortalSessionIdAsAuthToken()
    {
        var checker = new StorageAuditChecker();
        var result = checker.Run(
            "https://www.wikipedia.org/",
            localStorage: new Dictionary<string, string> { ["portal_session_id"] = "9ca89b287643ce52" },
            sessionStorage: []);

        Assert.DoesNotContain(result.Findings, f => f.Category == "AuthTokenInStorage");
    }

    [Fact]
    public void StorageAudit_SkipsPiiChecksOnSdkCachesAndEpochs()
    {
        var checker = new StorageAuditChecker();
        var result = checker.Run(
            "https://example.test/",
            localStorage: new Dictionary<string, string>
            {
                ["statsig.cached.evaluations.123"] = "{\"user\":{\"email\":\"a.tester@example.test\"},\"hash\":\"123-45-6789\"}",
                ["ajs_user_traits"] = "{\"email\":\"a.tester@example.test\"}",
                ["lastSeen"] = "1234567890",
                ["profile"] = "ssn 123-45-6789"
            },
            sessionStorage: []);

        Assert.DoesNotContain(result.Findings, f => f.Key.StartsWith("statsig", StringComparison.Ordinal) || f.Key == "ajs_user_traits");
        Assert.DoesNotContain(result.Findings, f => f.Key == "lastSeen" && f.Category == "SsnInStorage");
        Assert.Contains(result.Findings, f => f.Key == "profile" && f.Category == "SsnInStorage");
    }

    [Fact]
    public void StorageAudit_SkipsNumericUnleashSessionId()
    {
        var checker = new StorageAuditChecker();
        var result = checker.Run(
            "https://example.test/",
            localStorage: new Dictionary<string, string> { ["unleash:repository:sessionId"] = "799480600" },
            sessionStorage: []);

        Assert.DoesNotContain(result.Findings, f => f.Category == "AuthTokenInStorage");
    }

    [Theory]
    [InlineData("000-12-3456", false)]
    [InlineData("666-12-3456", false)]
    [InlineData("900-12-3456", false)]
    [InlineData("123-45-6789", true)]
    public void UsSsnHeuristic_RejectsInvalidAreas(string ssn, bool plausible)
    {
        Assert.Equal(plausible, StorageAuditChecker.TryGetPlausibleSsnMatch(ssn, out _));
    }

    [Fact]
    public void Heuristics_SuppressesChromiumOriginTrialBase64()
    {
        var snippet =
            "{\"origin\":\"https://doubleclick.net:443\",\"feature\":\"WebViewXRequestedWithDeprecation\",\"expiry\":1774310400}";
        var finding = new SecretsHarvestPipeline.SecretFinding
        {
            Category = "base64-decoded-url-or-secret",
            Snippet = snippet
        };

        Assert.True(SecretsHarvestHeuristics.ShouldHardSuppress(finding));
    }

    [Fact]
    public void Heuristics_SuppressesPrebidCurrencyCreditCard()
    {
        var finding = new SecretsHarvestPipeline.SecretFinding
        {
            Category = "credit-card",
            Location = "response:https://cdn.jsdelivr.net/gh/prebid/currency-file@1/latest.json?date=20261003",
            Snippet = "***********4375"
        };

        Assert.True(SecretsHarvestHeuristics.ShouldHardSuppress(finding));
    }

    [Fact]
    public void Heuristics_DowngradesHttpOnlyJwtCookie()
    {
        var finding = new SecretsHarvestPipeline.SecretFinding
        {
            Source = "cookies-storage",
            Category = "jwt-token",
            Severity = "high",
            Location = "httpOnlyCookie:cis-jwt",
            Description = "JWT (HS256): test issue"
        };

        SecretsHarvestHeuristics.CalibrateFinding(finding);

        Assert.Equal("low", finding.Severity);
    }

    private const string SampleJwt =
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0cm93c2VyLXRlc3QifQ.b8RpOamNdE-74IqW2Q4kXRDkT8mmhObd3c";

    [Fact]
    public void RequestUrl_FlagsOidcLogoutIdTokenHint()
    {
        var url = "https://idp.example.test/connect/endsession?id_token_hint=" + SampleJwt
                  + "&post_logout_redirect_uri=https%3A%2F%2Fapp.example.test";
        var result = HarvestUrls(
            "https://app.example.test/home",
            new NetworkEntry { Method = "GET", Url = url, ResourceType = "Document", StatusCode = 302 });

        var hit = Assert.Single(result.Findings);
        Assert.Equal("jwt-in-url", hit.Category);
        Assert.Equal("low", hit.Severity);
        Assert.Equal("network-request-url", hit.Source);
        Assert.Contains("id_token_hint", hit.Description, StringComparison.Ordinal);
        Assert.Contains("jwt.io", hit.Description, StringComparison.Ordinal);
        Assert.Contains("/connect/endsession?id_token_hint=", hit.Location, StringComparison.Ordinal);
        Assert.Equal(SampleJwt, hit.Snippet);
        Assert.DoesNotContain(SampleJwt, hit.Location);
        Assert.Equal("credential-exposure", SecretsCategoryMapper.ToVpxCategory(hit.Category));
    }

    [Fact]
    public void RequestUrl_FlagsIdTokenHintWhenLogoutHostIsNotTheApp()
    {
        var url = "https://login.example.test/connect/endsession?id_token_hint=" + SampleJwt;
        var result = HarvestUrls(
            "https://app.example.test/",
            new NetworkEntry { Method = "GET", Url = url, StatusCode = 302 });

        var hit = Assert.Single(result.Findings);
        Assert.Equal("low", hit.Severity);
        Assert.Contains("login.example.test", hit.Location, StringComparison.Ordinal);
    }

    [Fact]
    public void RequestUrl_AccessTokenInQueryIsMedium()
    {
        var url = "https://app.example.test/callback?access_token=" + SampleJwt;
        var result = HarvestUrls(new NetworkEntry { Method = "GET", Url = url, StatusCode = 200 });

        var hit = Assert.Single(result.Findings);
        Assert.Equal("medium", hit.Severity);
        Assert.Contains("access_token", hit.Description, StringComparison.Ordinal);
    }

    [Fact]
    public void RequestUrl_IdTokenInFragmentIsMedium()
    {
        var url = "https://app.example.test/callback#id_token=" + SampleJwt;
        var result = HarvestUrls(new NetworkEntry { Method = "GET", Url = url, StatusCode = 200 });

        var hit = Assert.Single(result.Findings);
        Assert.Equal("medium", hit.Severity);
        Assert.Contains("#id_token=", hit.Location, StringComparison.Ordinal);
    }

    [Fact]
    public void RequestUrl_DecodesPercentEncodedJwt()
    {
        var encoded = SampleJwt.Replace(".", "%2E", StringComparison.Ordinal);
        var url = "https://idp.example.test/connect/endsession?id_token_hint=" + encoded;
        var result = HarvestUrls(new NetworkEntry { Method = "GET", Url = url, StatusCode = 302 });

        var hit = Assert.Single(result.Findings);
        Assert.Equal(SampleJwt, hit.Snippet);
    }

    [Fact]
    public void RequestUrl_IgnoresUrlsWithoutAJwt()
    {
        var result = HarvestUrls(
            new NetworkEntry
            {
                Method = "GET",
                Url = "https://app.example.test/connect/endsession?post_logout_redirect_uri=https%3A%2F%2Fapp.example.test",
                StatusCode = 302
            });

        Assert.Empty(result.Findings);
    }

    [Fact]
    public void RequestUrl_SkipsWellKnownThirdPartyHosts()
    {
        var url = "https://cdnjs.cloudflare.com/ajax/libs/lib.js?token=" + SampleJwt;
        var result = HarvestUrls(new NetworkEntry { Method = "GET", Url = url, StatusCode = 200 });

        Assert.Empty(result.Findings);
    }

    [Fact]
    public void RequestUrl_DedupesTheSameTokenAcrossRedirects()
    {
        var logout = "https://idp.example.test/connect/endsession?id_token_hint=" + SampleJwt;
        var result = HarvestUrls(
            new NetworkEntry { Method = "GET", Url = logout, StatusCode = 302 },
            new NetworkEntry { Method = "GET", Url = logout + "&state=abc", StatusCode = 302 });

        Assert.Single(result.Findings);
    }

    [Fact]
    public void RequestUrl_FlagsJwtOnTheCurrentPageWhenTheLogMissedIt()
    {
        var result = HarvestUrls(
            "https://idp.example.test/connect/endsession?id_token_hint=" + SampleJwt);

        var hit = Assert.Single(result.Findings);
        Assert.Equal("page-url", hit.Source);
        Assert.Equal("low", hit.Severity);
    }

    [Fact]
    public void CalibrateFinding_LeavesJwtInUrlSeverityAlone()
    {
        var finding = new SecretsHarvestPipeline.SecretFinding
        {
            Source = "network-request-url",
            Category = "jwt-in-url",
            Severity = "low",
            Location = "https://idp.example.test/connect/authorize?client_id=app&grant_type=code",
            Description = "JWT in URL query string parameter 'id_token_hint'."
        };

        SecretsHarvestHeuristics.CalibrateFinding(finding);

        Assert.Equal("low", finding.Severity);
        Assert.Equal("jwt-in-url", finding.Category);
    }

    private static SecretsHarvestPipeline.HarvestResult HarvestUrls(params NetworkEntry[] entries)
        => HarvestUrls(pageUrl: null, entries);

    [Fact]
    public void RequestUrl_FlagsClientSecretInQueryAsHigh()
    {
        const string secret = "s3cr3t-client-secret-value-9a8b";
        var url = "https://app.example.test/oauth/callback?client_secret=" + secret;
        var result = HarvestUrls(new NetworkEntry { Method = "GET", Url = url, StatusCode = 200 });

        var hit = Assert.Single(result.Findings);
        Assert.Equal("sensitive-query-param", hit.Category);
        Assert.Equal("high", hit.Severity);
        Assert.Equal(secret, hit.Snippet);
    }

    [Fact]
    public void RequestUrl_FlagsApiKeyInQueryAsHigh()
    {
        const string key = "sk_live_abcd1234efgh5678";
        var url = "https://app.example.test/embed?api_key=" + key;
        var result = HarvestUrls(new NetworkEntry { Method = "GET", Url = url, StatusCode = 200 });

        var hit = Assert.Single(result.Findings);
        Assert.Equal("high", hit.Severity);
        Assert.Contains("api_key", hit.Description, StringComparison.Ordinal);
    }

    [Fact]
    public void RequestUrl_SkipsOAuthStateParam()
    {
        var url = "https://app.example.test/callback?state=" + new string('A', 32);
        var result = HarvestUrls(new NetworkEntry { Method = "GET", Url = url, StatusCode = 200 });
        Assert.Empty(result.Findings);
    }

    [Fact]
    public void RequestUrl_SkipsCsrfUserTokenParam()
    {
        var url = "https://app.example.test/submit?user_token=" + new string('a', 32);
        var result = HarvestUrls(new NetworkEntry { Method = "GET", Url = url, StatusCode = 200 });
        Assert.Empty(result.Findings);
    }

    [Fact]
    public void RequestUrl_SkipsPlaceholderPasswordInQuery()
    {
        var url = "https://app.example.test/legacy?password=changeme";
        var result = HarvestUrls(new NetworkEntry { Method = "GET", Url = url, StatusCode = 200 });
        Assert.Empty(result.Findings);
    }

    [Fact]
    public void RequestUrl_JwtTakesPrecedenceOverGenericSecretParamName()
    {
        var url = "https://app.example.test/callback?secret=" + SampleJwt;
        var result = HarvestUrls(new NetworkEntry { Method = "GET", Url = url, StatusCode = 200 });
        Assert.Single(result.Findings);
        Assert.Equal("jwt-in-url", result.Findings[0].Category);
    }

    private static SecretsHarvestPipeline.HarvestResult HarvestUrls(string? pageUrl, params NetworkEntry[] entries)
    {
        var result = new SecretsHarvestPipeline.HarvestResult();
        SecretsHarvestPipeline.CollectJwtInUrlFindings(entries, pageUrl, result);
        SecretsHarvestPipeline.CollectSensitiveQueryParamFindings(entries, pageUrl, result);
        foreach (var finding in result.Findings)
            SecretsHarvestHeuristics.CalibrateFinding(finding);
        return result;
    }

    [Fact]
    public void MaskValue_KeepsFullJwtForReportSnippets()
    {
        Assert.Equal(SampleJwt, SecretsHarvestValueGates.MaskValue(SampleJwt));
        Assert.Equal(SampleJwt, SecretsHarvestValueGates.MaskValue("Bearer " + SampleJwt));
    }

    [Fact]
    public void ValueGates_IdentifierLikeApiKeyIsNotReported()
    {
        var result = new SecretsHarvestPipeline.HarvestResult();
        SecretsHarvestPipeline.ScanTextForSecrets(
            "config = { apiKey: \"getApiKeyFromStore\" };",
            "https://app.example.test/bundle.js",
            "js-bundle",
            result,
            mode: SecretsHarvestPipeline.TextScanMode.Full,
            scopeHost: "app.example.test");

        foreach (var f in result.Findings)
            SecretsHarvestHeuristics.CalibrateFinding(f, "app.example.test");

        Assert.DoesNotContain(result.Findings, f => f.Category == "api-key");
    }

    [Fact]
    public void ValueGates_SkLivePrefixIsLeak()
    {
        var result = new SecretsHarvestPipeline.HarvestResult();
        var secret = "sk_live_" + "Qm7xT2vLp9RkZ4wN8sYc3HdJ6bFa";
        SecretsHarvestPipeline.ScanTextForSecrets(
            $"var k=\"{secret}\";",
            "https://app.example.test/app.js",
            "js-bundle",
            result,
            mode: SecretsHarvestPipeline.TextScanMode.AnchoredOnly,
            scopeHost: "app.example.test");

        foreach (var f in result.Findings)
            SecretsHarvestHeuristics.CalibrateFinding(f, "app.example.test");

        var hit = Assert.Single(result.Findings);
        Assert.Equal("leak", hit.Role);
        Assert.Equal("critical", hit.Severity);
        Assert.DoesNotContain(secret, hit.Snippet);
    }

    [Fact]
    public void ValueGates_GoogleBrowserKeyIsContext()
    {
        var key = "AIza" + "z9w3QlY7Zkuvqdt7s8Stqcbnr3yBdGBLEPH";
        var result = new SecretsHarvestPipeline.HarvestResult();
        SecretsHarvestPipeline.ScanTextForSecrets(key, "https://app.example.test/", "page-text", result,
            scopeHost: "app.example.test");
        foreach (var f in result.Findings)
            SecretsHarvestHeuristics.CalibrateFinding(f, "app.example.test");

        Assert.Contains(result.Findings, f => f.Category == "public-client-key" && f.Role == "context");
    }

    [Fact]
    public void ValueGates_NpmWebpackModuleIdIsNotPublishToken()
    {
        var result = new SecretsHarvestPipeline.HarvestResult();
        SecretsHarvestPipeline.ScanTextForSecrets(
            "var x = \"npm__react-simple-code-editor\";",
            "https://jwt.io/bundle.js",
            "js-bundle",
            result,
            mode: SecretsHarvestPipeline.TextScanMode.AnchoredOnly,
            scopeHost: "jwt.io");
        Assert.DoesNotContain(result.Findings, f => f.Category == "format-anchored-secret");
    }

    [Fact]
    public void CredentialExposure_FindsSmtpPasswordInJson()
    {
        var json = "{\"smtpPassword\":\"Mail!Pass123\",\"hasPassword\":true}";
        var hits = ResponseBodySecurityHeuristics.DetectCredentialExposure(json);
        Assert.Contains(hits, h => h.Kind.Contains("plaintext-password", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("{\"MANDATORY_PASSWORD\":\"Please provide a password\",\"LABEL_PASSWORD\":\"Password\"}", false)]
    [InlineData("{\"hint\":{\"password\":\"Password must be {{length}} characters long\"}}", false)]
    [InlineData("{\"passwordHelp\":\"Please choose a strong password.\"}", false)]
    [InlineData("{\"DB_PASSWORD\":\"hunter2!x\"}", true)]
    public void CredentialExposure_ignores_translated_ui_text(string json, bool expected)
    {
        var hits = ResponseBodySecurityHeuristics.DetectCredentialExposure(json);
        Assert.Equal(expected, hits.Any(h => h.Kind == "plaintext-password-in-json"));
    }

    [Fact]
    public void DeduplicateFindings_KeepsDistinctValuesWithSharedPrefix()
    {
        var a = "sk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        var b = "sk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        var result = new SecretsHarvestPipeline.HarvestResult();
        SecretsHarvestPipeline.ScanTextForSecrets($"{a}\n{b}", "https://app.example.test/x.js", "js-bundle",
            result, mode: SecretsHarvestPipeline.TextScanMode.AnchoredOnly);
        foreach (var f in result.Findings)
            SecretsHarvestHeuristics.CalibrateFinding(f, "app.example.test");
        SecretsHarvestPipeline.DeduplicateFindings(result);

        Assert.Equal(2, result.Findings.Count);
    }

    [Fact]
    public void RequestUrlScan_skips_entries_left_by_another_site()
    {
        NetworkEntry E(int id, string url, string? referer = null) => new()
        {
            Id = id, Url = url,
            RequestHeaders = referer == null ? new() : new() { ["Referer"] = referer }
        };
        var leftover = E(1, "https://cdn.weglot.example/translate?api_key=wg_123");
        var ownApi = E(2, "https://app.example.test/api/items");
        var fromScope = E(3, "https://maps.vendor.example/js?key=abc", referer: "https://app.example.test/page");
        var onPage = E(4, "https://cdn.other.example/lib.js");

        var kept = SecretsHarvestPipeline.EntriesForRequestUrlScan([leftover, ownApi, fromScope, onPage], [onPage], "app.example.test");

        Assert.Equal([2, 3, 4], kept.Select(e => e.Id).ToArray());
    }

    [Fact]
    public void SessionScripts_skip_scripts_loaded_by_another_site()
    {
        NetworkEntry S(int id, string url, string? referer = null) => new()
        {
            Id = id, Url = url, StatusCode = 200, ResourceType = "Script",
            RequestHeaders = referer == null ? new() : new() { ["Referer"] = referer }
        };
        var otherSite = S(1, "https://cdn.othersite.example/app.js", referer: "https://othersite.example/");
        var own = S(2, "https://app.example.test/static/main.js");
        var loadedByApp = S(3, "https://cdn.vendor.example/widget.js", referer: "https://app.example.test/page");

        var kept = SecretsHarvestScriptCollector.SessionScriptEntries([otherSite, own, loadedByApp], "app.example.test");

        Assert.Equal([2, 3], kept.Select(e => e.Id).Order().ToArray());
    }
}
