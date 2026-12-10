using System.Text;
using Trowser.Security;
using Xunit;

namespace Trowser.Tests.Security;

/// <summary>
/// Golden corpus for the secrets harvest: Table A (false-positive shapes from real sites, must not produce a
/// medium+ leak) and Table B (shapes from a deliberately leaky API, must be found). All values are synthetic.
/// </summary>
public class SecretsHarvestCorpusTests
{
    private const string Scope = "trowser-regression.test";
    private const string Bundle = "https://trowser-regression.test/static/app.js";

    private static List<SecretsHarvestPipeline.SecretFinding> Harvest(
        string text, SecretsHarvestPipeline.TextScanMode mode, string location = Bundle, string source = "js-bundle")
    {
        var result = new SecretsHarvestPipeline.HarvestResult();
        SecretsHarvestPipeline.ScanTextForSecrets(text, location, source, result, mode: mode, scopeHost: Scope);
        foreach (var f in result.Findings)
            SecretsHarvestHeuristics.CalibrateFinding(f, Scope);
        SecretsHarvestPipeline.DeduplicateFindings(result);
        return result.Findings;
    }

    private static List<SecretsHarvestPipeline.SecretFinding> MediumLeaks(IEnumerable<SecretsHarvestPipeline.SecretFinding> f) =>
        f.Where(x => x.Role == "leak" && x.Severity is "medium" or "high" or "critical").ToList();

    // ---- Table A: no medium+ leak ----

    [Theory]
    [InlineData("const LOGIN_PASSWORD=\"login/password\",SIGNUP_PASSWORD_LABEL=\"signup.password.label\";")]
    [InlineData("e.USER_RESET_PASSWORD=\"network_action_user_reset_password\";")]
    [InlineData("var r={removePassword:\"/remove-password\",changePassword:\"/change-password\"};")]
    [InlineData("scrub({password:\"%filtered%\",token:\"[Filtered]\",secret:\"<redacted>\"});")]
    [InlineData("search:{appId:\"1FCF9AYYAT\",apiKey:\"e8451218980a351815563de007648b00\",indexName:\"beta-react\"}")]
    [InlineData("var u=\"https://api.example.test/v1?api_key=\"+n.api_key,q=1;")]
    [InlineData("init({apiKey: cfg.searchApiKey, appId: cfg.appId});")]
    [InlineData("const tokenType=\"Bearer\",tokenUrl=\"https://auth.example.test/oauth/token\",csrfToken=\"csrf-token\";")]
    [InlineData("i18n.t(\"auth.password.reset.title\");var passwordField=\"password\";")]
    [InlineData("const SECRET_KEY_ID=\"a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d\";")]
    [InlineData("var apiKey=\"YOUR_API_KEY_HERE\",token=\"xxxxxxxxxxxxxxxxxxxx\";")]
    [InlineData("var buildHash=\"5d41402abc4b2a76b9719d911017c592\",apiVersion=\"2023-10-16\";")]
    public void TableA_ScriptShapesProduceNoMediumLeak(string js)
    {
        var findings = Harvest(js, SecretsHarvestPipeline.TextScanMode.Script);
        Assert.Empty(MediumLeaks(findings));
    }

    [Fact]
    public void TableA_PublicKeyOnThirdPartyScriptIsNotALeak()
    {
        var js = "var s=\"https://cdn.weglot.com/weglot.min.js?api_key=wg_a4c123b1612dd272d1371c17149d4395\";";
        var findings = Harvest(js, SecretsHarvestPipeline.TextScanMode.Script, "https://cdn.weglot.com/weglot.min.js");
        Assert.Empty(MediumLeaks(findings));
    }

    [Fact]
    public void TableA_GenericKeyInThirdPartyScriptIsDropped()
    {
        var js = "var cfg={clientSecret:\"Zx8Kq2Lm9Pw4Rt7Yb3Nc6Vd1\"};";
        var findings = Harvest(js, SecretsHarvestPipeline.TextScanMode.Script, "https://cdn.vendor-widget.example/w.js");
        Assert.Empty(MediumLeaks(findings));
    }

    [Fact]
    public void TableA_CommentMinerIgnoresUrlsInsideCode()
    {
        var js = "var a=\"https://cdn.example.test/admin/secret/internal/resources/really/long/path/to/asset.png\";";
        var hits = AssetSecretsCommentMiner.ScanText(js, Bundle);
        Assert.Empty(hits);
    }

    [Fact]
    public void TableA_ContextRowsNeverShowAboveLow()
    {
        var f = new SecretsHarvestPipeline.SecretFinding
        {
            Source = "source-maps", Category = "source-map-exposed", Severity = "high",
            Location = Bundle + ".map", Description = "Source map exposed"
        };
        SecretsHarvestHeuristics.CalibrateFinding(f, Scope);
        Assert.Equal("context", f.Role);
        Assert.Equal("low", f.Severity);

        var comment = new SecretsHarvestPipeline.SecretFinding
        {
            Source = "html-comments", Category = "comment-hygiene", Severity = "medium", Location = "page-html"
        };
        SecretsHarvestHeuristics.CalibrateFinding(comment, Scope);
        Assert.Equal("context", comment.Role);
        Assert.Equal("info", comment.Severity);
    }

    // ---- Table B: found ----

    private static readonly string LeakyApi = """
        {
          "facebook": "EAACXrHZzor66ftpwhz1g9QxJkPVdGL5cTynTS80YAD8mHEJFfW2rBwPJf96rvzP1F9Js0I1RhUdVPQhEVZiX40ovrhXdShH72vbTrSb9jSSMGguwYCAcsh5kKnB",
          "google_oauth": "ya29.a0p4fynAHWFI6CqYTo-NDJjBMQzXQ05UDQiOGaUMHVTX480_Zv86N5VfFplqrGXiKJyjC",
          "outlook": "https://outlook.office.com/webhook/fb813921-3716-1c16-b00f-d7bb4ecadea2@d510bb04-32d9-0dcd-57bb-7d973ac4da9a/IncomingWebhook/a4c123b1612dd272d1371c17149d4395/fb813921-3716-1c16-b00f-d7bb4ecadea2",
          "paypal": "access_token$production$q8w2e4r6t8y0u2i4$a4c123b1612dd272d1371c17149d4395",
          "codeclimate": "CODECLIMATE_REPO_TOKEN=5ec84d8dbc74254770f58904dba41ecccc3fc1626e53a13043b026c48bbf33fe",
          "google_b64": "__B64__",
          "database": "postgres://app_user:Xk7pQ2vR9mLs@db.trowser-regression.test:5432/app"
        }
        """;

    [Fact]
    public void TableB_LeakyApiShapesAreFound()
    {
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("AIza" + "z9w3QlY7Zkuvqdt7s8Stqcbnr3yBdGBLEPH"));
        var body = LeakyApi.Replace("__B64__", b64);
        var findings = Harvest(body, SecretsHarvestPipeline.TextScanMode.NetworkBody,
            "response:https://trowser-regression.test/api/secrets", "network-response");

        Assert.Contains(findings, f => f.RuleId == "facebook-page-token" && f.Role == "leak");
        Assert.Contains(findings, f => f.Snippet != null && f.Snippet.StartsWith("ya29", StringComparison.Ordinal) && f.Role == "leak");
        Assert.Contains(findings, f => f.RuleId == "outlook-legacy-webhook" && f.Role == "leak");
        Assert.Contains(findings, f => f.RuleId == "braintree-access-token" && f.Severity == "critical");
        Assert.Contains(findings, f => f.RuleId == "codeclimate-repo-token" && f.Role == "leak");
        Assert.Contains(findings, f => f.RuleId == "google-api-key" && f.Description.Contains("base64", StringComparison.Ordinal)
                                       && f.KeyPath == "google_b64");
        Assert.Contains(findings, f => f.Category == "connection-string" && f.Severity == "critical");

        Assert.DoesNotContain(findings, f => f.Category == "email-address");

        // Values never reach the report.
        Assert.DoesNotContain(findings, f => (f.Snippet ?? "").Contains("Xk7pQ2vR9mLs", StringComparison.Ordinal));
        Assert.DoesNotContain(findings, f => (f.Description + f.Snippet).Contains("q8w2e4r6t8y0u2i4$a4c123b1612dd272d1371c17149d4395", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("mapboxgl.accessToken=\"pk.eyJSPvX0zWljxVORZoa58XNjmc4htILq_A7x5FN9zM5gC4ngjAnWQnDLCUpUEFK.HFg1Wj_2hOr1hCzs5b3gqS\";", "mapbox-public-token")]
    [InlineData("posthog.init(\"phc_nI1AauYfKwYoTZ9GWBrEuYmHlCA3PtF49JnPdNUACk1\");", "posthog-project-key")]
    [InlineData("analytics.load(\"QpBenQtYh5Xj8TPQxjq4i9DoV8gz4FkQ\");", "segment-write-key")]
    [InlineData("datadogRum.init({applicationId:\"fb813921-3716-1c16-b00f-d7bb4ecadea2\",clientToken:\"puba4c123b1612dd272d1371c17149d4395\"});", "datadog-rum-client-token")]
    [InlineData("amplitude.getInstance().init(\"a4c123b1612dd272d1371c17149d4395\");", "amplitude-api-key")]
    [InlineData("docsearch({appId:\"64P2G158Z6\",apiKey:\"a4c123b1612dd272d1371c17149d4395\",indexName:\"docs\"});", "algolia-search-key")]
    [InlineData("grecaptcha.render(el,{sitekey:\"6L1qhT61qtc4xatws8phP9nhFyJfm5di4PzJ59FH\"});", "recaptcha-site-key")]
    [InlineData("Weglot.initialize({api_key:\"wg_a4c123b1612dd272d1371c17149d4395\"});", "weglot-api-key")]
    [InlineData("Stripe(\"pk_live_51IeSEO3q26BAi02fWM6SwQsIOcpiPqLPARVl6pVrSIkpaCVZYSKcEyG6RIj4nHUGWjsapgjSRX1g7v4iPT9m6HHOCrLKOhvBRNiV\");", "stripe-pub-key-live")]
    public void TableB_PublicKeysAreInventoriedAsContext(string js, string ruleId)
    {
        var findings = Harvest(js, SecretsHarvestPipeline.TextScanMode.Script);
        var hit = Assert.Single(findings, f => f.RuleId == ruleId);
        Assert.Equal("context", hit.Role);
        Assert.Equal("info", hit.Severity);
        Assert.Empty(MediumLeaks(findings));
    }

    [Fact]
    public void Generic_FirstPartySecretAssignmentIsAtMostMedium()
    {
        var js = "const cfg={clientSecret:\"Zx8Kq2Lm9Pw4Rt7Yb3Nc6Vd1\"};";
        var findings = Harvest(js, SecretsHarvestPipeline.TextScanMode.Script);
        var hit = Assert.Single(findings, f => f.RuleId != null && f.RuleId.StartsWith("generic-", StringComparison.Ordinal));
        Assert.Equal("medium", hit.Severity);
        Assert.Equal("leak", hit.Role);
        Assert.Equal("clientSecret", hit.KeyPath);
        Assert.DoesNotContain("Zx8Kq2Lm9Pw4Rt7Yb3Nc6Vd1", hit.Snippet);
    }

    [Fact]
    public void Aws_KeyIdAloneIsMediumAndPairedIsCritical()
    {
        var id = "AKIA" + "QX7RZ2M4N6P5T3VW";
        var alone = Harvest($"var k=\"{id}\";", SecretsHarvestPipeline.TextScanMode.Script);
        Assert.Contains(alone, f => f.Category == "aws-access-key" && f.Severity == "medium");

        var secret = "Tq8vZ3kLm2Rx9Wn4Pb7Yc1Hd6Gf5Js0Ka3Ue8Mi2";
        var paired = Harvest($"var c={{accessKeyId:\"{id}\",secretAccessKey:\"{secret}\"}};", SecretsHarvestPipeline.TextScanMode.Script);
        Assert.Contains(paired, f => f.Category == "aws-key-pair" && f.Severity == "critical");
        Assert.DoesNotContain(paired, f => f.RuleId == "generic-secret-assignment");
    }

    [Fact]
    public void Jwt_ServiceRoleIsCritical()
    {
        static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var jwt = $"{B64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}")}.{B64("{\"role\":\"service_role\",\"iss\":\"supabase\"}")}.c2lnbmF0dXJlLXZhbHVlLXNpZ25hdHVyZQ";
        var findings = Harvest($"const k=\"{jwt}\";", SecretsHarvestPipeline.TextScanMode.Script);
        Assert.Contains(findings, f => f.Category == "jwt-token" && f.Severity == "critical" && f.Role == "leak");
    }

    [Theory]
    [InlineData(500, "Example", 5000, true)]
    [InlineData(200, "Application Error", 40, true)]
    [InlineData(200, "502 Bad Gateway", 120, true)]
    [InlineData(200, "Acme dashboard", 40, false)]
    [InlineData(200, "Application Error handling guide", 20000, false)]
    public void ErrorPageDetection(int status, string title, int textLength, bool expected)
    {
        var (looks, _) = SecretsHarvestPipeline.LooksLikeErrorPage(status, title, textLength);
        Assert.Equal(expected, looks);
    }

    [Fact]
    public void Memory_TriageSuppressesAssertAndFlagsNew()
    {
        var dir = Path.Combine(Path.GetTempPath(), "trowser-harvest-mem-" + Guid.NewGuid().ToString("N"));
        try
        {
            var mem = new SecretsHarvestMemory(dir);
            var first = Harvest("var k=\"sk_live_Qm7xT2vLp9RkZ4wN8sYc3HdJ6bFa\";", SecretsHarvestPipeline.TextScanMode.Script);
            mem.Apply(Scope, first);
            Assert.All(first, f => Assert.False(f.IsNew));

            var leak = first.Single(f => f.RuleId == "stripe-secret-key");
            mem.Triage(Scope, leak.Fingerprint, "accepted");

            var second = Harvest("var k=\"sk_live_Qm7xT2vLp9RkZ4wN8sYc3HdJ6bFa\";var j=\"sk_live_Wn4Pb7Yc1Hd6Gf5Js0Ka3Ue8\";",
                SecretsHarvestPipeline.TextScanMode.Script);
            var triaged = mem.Apply(Scope, second);
            Assert.Equal(1, triaged);
            var result = new SecretsHarvestPipeline.HarvestResult { Findings = second };
            var leaks = result.GetLeaksByMinSeverity("medium");
            var only = Assert.Single(leaks);
            Assert.True(only.IsNew);

            var stored = File.ReadAllText(Directory.GetFiles(dir).Single());
            Assert.DoesNotContain("Qm7xT2vLp9RkZ4wN8sYc3HdJ6bFa", stored);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }
}
