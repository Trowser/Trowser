// Security: Retire.js, secrets harvest (rule pack, surfaces, coverage, memory), JWT analysis.

await ResetBrowserState();

Assert.Section("Retire.js - vulnerable jQuery 1.6.0");
var jqStub = "/*! jQuery v1.6.0 jquery.com | jquery.org/license */\n" +
             "var jQuery = function(){}; jQuery.fn = jQuery.prototype = {};\n" +
             "jQuery.fn.jquery = '1.6.0'; window.jQuery = window.$ = jQuery;\n";
SetupPage(FixtureUrl("/retire-bad"),
    MinimalHtml("Retire Bad", "<h1>JQ</h1><script src=\"/vendor/jquery-1.6.0.js\"></script>"),
    SecureHeaders());
MockResponse("*/vendor/jquery-1.6.0.js", statusCode: 200, body: jqStub,
    headers: new Dictionary<string, string> { ["Content-Type"] = "application/javascript" });
await Navigate(FixtureUrl("/retire-bad"));
await WaitForIdle();
await Sleep(400);
var bad = await CheckSecurity();
Log($"Retire bad: libs={bad.LibraryCount} vulnerable={bad.VulnerableCount}");
foreach (var lib in bad.Libraries)
    Log($"  {lib.Name} {lib.Version} vuln={lib.IsVulnerable}");
Assert.True(bad.VulnerableCount > 0 || bad.Libraries.Any(l => l.IsVulnerable),
    "Retire.js flags jQuery 1.6.0 (or detects library)");

Assert.Section("Retire.js - Bootstrap 3.4.1 + jQuery UI in one minified bundle (no standalone filename)");
ClearMocks();
var bundledJs =
    "/*! jQuery v3.6.0 | (c) OpenJS Foundation */\n" +
    "var jQuery=function(){};jQuery.fn=jQuery.prototype={};jQuery.fn.jquery='3.6.0';\n" +
    "window.jQuery=window.$=jQuery;\n" +
    "jQuery.ui={version:'1.10.4'};\n" +
    "/*! Bootstrap v3.4.1 (https://getbootstrap.com/) */\n" +
    "var Modal=function(){};Modal.VERSION='3.4.1';jQuery.fn.modal=function(){};jQuery.fn.modal.Constructor=Modal;\n" +
    "var Tooltip=function(){};Tooltip.VERSION='3.4.1';jQuery.fn.tooltip=function(){};jQuery.fn.tooltip.Constructor=Tooltip;\n";
SetupPage(FixtureUrl("/retire-bundled"),
    MinimalHtml("Retire Bundled", "<h1>App</h1><script src=\"/js/app.bundle.min.js\"></script>"),
    SecureHeaders());
MockResponse("*/js/app.bundle.min.js", statusCode: 200, body: bundledJs,
    headers: new Dictionary<string, string> { ["Content-Type"] = "application/javascript" });
await Navigate(FixtureUrl("/retire-bundled"));
await WaitForIdle();
await Sleep(400);
var bundled = await CheckSecurity();
Log($"Retire bundled: libs={bundled.LibraryCount} vulnerable={bundled.VulnerableCount} caveats={bundled.Caveats.Count} fileContent={bundled.FileContentScanned}");
foreach (var lib in bundled.Libraries)
    Log($"  {lib.Name} {lib.Version} via={lib.DetectionMethod} vuln={lib.IsVulnerable}");
foreach (var c in bundled.Caveats)
    Log("  caveat: " + c);
Assert.True(bundled.Libraries.Any(l => l.Name.Equals("bootstrap", StringComparison.OrdinalIgnoreCase) && l.Version.StartsWith("3.4.1")),
    "Detects Bootstrap 3.4.1 inside app.bundle.min.js");
Assert.True(bundled.Libraries.Any(l => l.Name.Equals("jquery-ui", StringComparison.OrdinalIgnoreCase)),
    "Detects jQuery UI in the same bundle via func");
Assert.True(
    bundled.Libraries.Where(l => l.Name.Equals("bootstrap", StringComparison.OrdinalIgnoreCase))
        .Any(l => l.IsVulnerable),
    "Bootstrap 3.4.1 is reported as vulnerable");
Assert.True(bundled.HasBundledScripts || bundled.Caveats.Count > 0,
    "Surfaces a bundled-JS caveat so testers do not treat a clean result as complete");

Assert.Section("Retire.js - Bootstrap in bundle via func only (banner stripped)");
ClearMocks();
var funcOnlyJs =
    "var jQuery=function(){};jQuery.fn={};window.jQuery=window.$=jQuery;\n" +
    "var Modal=function(){};Modal.VERSION='3.4.1';jQuery.fn.modal=function(){};jQuery.fn.modal.Constructor=Modal;\n";
SetupPage(FixtureUrl("/retire-bs-func"),
    MinimalHtml("Retire BS func", "<h1>App</h1><script src=\"/js/app.bundle.min.js\"></script>"),
    SecureHeaders());
MockResponse("*/js/app.bundle.min.js", statusCode: 200, body: funcOnlyJs,
    headers: new Dictionary<string, string> { ["Content-Type"] = "application/javascript" });
await Navigate(FixtureUrl("/retire-bs-func"));
await WaitForIdle();
await Sleep(400);
var funcOnly = await CheckSecurity();
var bsFunc = funcOnly.Libraries.FirstOrDefault(l => l.Name.Equals("bootstrap", StringComparison.OrdinalIgnoreCase));
Log($"Retire func-only bootstrap: {(bsFunc == null ? "MISSING" : bsFunc.Version + " via=" + bsFunc.DetectionMethod)}");
Assert.True(bsFunc != null && bsFunc.Version.StartsWith("3.4.1"),
    "Bootstrap 3.4.1 detected from $.fn.modal.Constructor.VERSION without a license banner");
Assert.Equal("func", bsFunc!.DetectionMethod, "Prefers live-DOM func fingerprint when the plugin API is present");

Assert.Section("Retire.js - Bootstrap in bundle via filecontent only (no runtime VERSION)");
ClearMocks();
var contentOnlyJs =
    "/*! Bootstrap v3.4.1 (https://getbootstrap.com/) */\n" +
    "function bootModal(){this.close=function(){}};\n";
SetupPage(FixtureUrl("/retire-bs-content"),
    MinimalHtml("Retire BS content", "<h1>App</h1><script src=\"/js/app.bundle.min.js\"></script>"),
    SecureHeaders());
MockResponse("*/js/app.bundle.min.js", statusCode: 200, body: contentOnlyJs,
    headers: new Dictionary<string, string> { ["Content-Type"] = "application/javascript" });
await Navigate(FixtureUrl("/retire-bs-content"));
await WaitForIdle();
await Sleep(400);
var contentOnly = await CheckSecurity();
var bsContent = contentOnly.Libraries.FirstOrDefault(l => l.Name.Equals("bootstrap", StringComparison.OrdinalIgnoreCase));
Log($"Retire filecontent bootstrap: {(bsContent == null ? "MISSING" : bsContent.Version + " via=" + bsContent.DetectionMethod)} fileContentScanned={contentOnly.FileContentScanned}");
Assert.True(bsContent != null && bsContent.Version.StartsWith("3.4.1"),
    "Bootstrap 3.4.1 detected from bundled filecontent banner when no runtime API exists");
Assert.Equal("filecontent", bsContent!.DetectionMethod, "Uses filecontent when func/uri/filename cannot see Bootstrap");

Assert.Section("Retire.js - clean page with no libs");
ClearMocks();
SetupPage(FixtureUrl("/retire-good"),
    MinimalHtml("Retire Good", "<h1>Clean</h1><script>window.__app=1;</script>"),
    ScriptableHeaders());
await Navigate(FixtureUrl("/retire-good"));
await WaitForIdle();
var good = await CheckSecurity();
Log($"Retire good: vulnerable={good.VulnerableCount}");
NoFindings(good.VulnerableCount, "retire.js");

Assert.Section("Secrets harvest - JWT in localStorage");
ClearMocks();
SetupPage(FixtureUrl("/secrets"), MinimalHtml("Secrets", "<h1>S</h1>"), SecureHeaders());
await Navigate(FixtureUrl("/secrets"));
await WaitForIdle();
await SetStorageItem("local", "access_token", SeedJwtAlgNone());
await SetStorageItem("local", "api_key", "AKIAiosfaketestKEYEXAMPLE");
var harvest = await RunSecretsHarvest(
    includeJsBundles: false,
    includeNetworkResponses: false,
    includePageText: false,
    includeSourceMaps: false);
Log($"Secrets findings: {harvest.TotalFindings}");
foreach (var f in harvest.Findings.Take(8))
    Log($"  [{f.Severity}] [{f.Source}] {f.Description}");
ExpectFindings(harvest.TotalFindings, "secrets-harvest");
Assert.True(
    harvest.Findings.Any(f => f.Category.Contains("jwt", StringComparison.OrdinalIgnoreCase) && f.Role == "context"),
    "JWT in localStorage is exposure context, not a failed credential leak assert");

Assert.Section("Secrets clean twin");
await ClearStorage("local");
await ClearStorage("session");
var harvestGood = await RunSecretsHarvest(
    includeJsBundles: false,
    includeNetworkResponses: false,
    includePageText: false,
    includeSourceMaps: false);
Log($"Secrets clean: {harvestGood.TotalFindings}");
Assert.True(harvestGood.TotalFindings < harvest.TotalFindings,
    "Clean storage yields fewer secret findings");

Assert.Section("JWT analysis - alg none + expired");
await SetStorageItem("local", "token", SeedJwtAlgNone());
var jwtBad = await RunJwtAnalysis();
Log($"JWT tokens found: {jwtBad.Tokens.Count}");
foreach (var t in jwtBad.Tokens)
{
    Log($"  alg={t.HeaderAlg} issues={t.Issues.Count} source={t.Source}");
    foreach (var i in t.Issues) Log("    ! " + i);
}
Assert.True(jwtBad.Tokens.Count >= 1, "JWT discovered in storage");
var hasNoneOrExpiry = jwtBad.Tokens.Any(t =>
{
    var alg = t.HeaderAlg ?? "";
    if (alg.Equals("none", StringComparison.OrdinalIgnoreCase)) return true;
    return t.Issues.Any(i =>
        i.IndexOf("none", StringComparison.OrdinalIgnoreCase) >= 0
        || i.IndexOf("expir", StringComparison.OrdinalIgnoreCase) >= 0);
});
Assert.True(hasNoneOrExpiry, "alg none or expiry issue flagged");

Assert.Section("JWT analysis - cleaner HS256 token");
await ClearStorage("local");
await SetStorageItem("local", "token", SeedJwtHs256Clean());
var jwtGood = await RunJwtAnalysis();
Log($"JWT clean tokens: {jwtGood.Tokens.Count}");
foreach (var t in jwtGood.Tokens)
    Log($"  alg={t.HeaderAlg} issues={string.Join("; ", t.Issues)}");
Assert.True(jwtGood.Tokens.Count >= 1, "Clean JWT still discovered");
Assert.False(
    jwtGood.Tokens.Any(t => (t.HeaderAlg ?? "").Equals("none", StringComparison.OrdinalIgnoreCase)),
    "Clean twin is not alg none");

Assert.Section("Secrets harvest - leaky fixture app (bundle, SSR blob, API JSON, base64, decoys)");
await ClearStorage("local");
ClearMocks();
// Synthetic values, split so the literal never appears whole in this file.
var stripeSecret = "sk_" + "live_" + "Qm7xT2vLp9RkZ4wN8sYc3HdJ6bFa";
var slackHook = "https://hooks.slack.com/services/" + "T0RG7QX2B/B0RG7QX2C/" + "Zx8Kq2Lm9Pw4Rt7Yb3Nc6Vd1";
var codeClimate = "5ec84d8dbc74254770f58904dba41ecc" + "cc3fc1626e53a13043b026c48bbf33fe";
var googleKey = "AIza" + "z9w3QlY7Zkuvqdt7s8Stqcbnr3yBdGBLEPH";
var googleKeyB64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(googleKey));
var bundleJs =
    "var cfg={payments:{secret:\"" + stripeSecret + "\"}};\n" +
    // Table A decoys: route, i18n key, key echo, redaction, identifier — none may become a leak.
    "var r={removePassword:\"/remove-password\",LOGIN_PASSWORD:\"login/password\",label:\"auth.password.reset.title\"};\n" +
    "e.USER_RESET_PASSWORD=\"network_action_user_reset_password\";scrub({password:\"%filtered%\"});\n" +
    "init({apiKey: cfg.searchApiKey});\n" +
    "mapboxgl.accessToken=\"pk.eyJSPvX0zWljxVORZoa58XNjmc4htILq_A7x5FN9zM5gC4ngjAnWQnDLCUpUEFK.HFg1Wj_2hOr1hCzs5b3gqS\";\n";
var ssr = "{\"props\":{\"pageProps\":{\"notify\":{\"webhook\":\"" + slackHook + "\"}}}}";
var apiJson = "{\"ci\":{\"codeclimate\":\"CODECLIMATE_REPO_TOKEN=" + codeClimate + "\"},\"maps\":{\"blob\":\"" + googleKeyB64 + "\"}}";
SetupPage(FixtureUrl("/leaky"),
    MinimalHtml("Leaky App",
        "<h1>Leaky</h1><div id=app>Dashboard with enough visible text to not look like an error page. " +
        string.Join(" ", Enumerable.Repeat("Lorem ipsum dolor sit amet.", 30)) + "</div>" +
        "<script id=\"__NEXT_DATA__\" type=\"application/json\">" + ssr + "</script>" +
        "<script src=\"/static/app.js\"></script>" +
        "<script>fetch('/api/config').then(r=>r.json()).then(j=>window.__cfg=j);</script>"),
    ScriptableHeaders());
MockResponse("*/static/app.js", statusCode: 200, body: bundleJs,
    headers: new Dictionary<string, string> { ["Content-Type"] = "application/javascript" });
SetupApi("*/api/config", body: apiJson);
await Navigate(FixtureUrl("/leaky"));
await WaitForIdle();
await Sleep(600);
var leaky = await RunSecretsHarvest(includeSourceMaps: false, useMemory: false);
var lc = leaky.Coverage;
Log($"Leaky: total={leaky.TotalFindings} leaks={leaky.LeakCount} context={leaky.ContextCount} " +
    $"scripts={lc.ScriptsScanned}/{lc.ScriptsDiscovered} capture={lc.ScriptsFromCapture} inline={lc.InlineScripts} ssr={lc.SsrBlobs} " +
    $"responses={lc.ResponsesScanned} rules={lc.RulesLoaded} errorPage={lc.PageLooksLikeError}");
foreach (var f in leaky.Findings.Take(25))
    Log($"  [{f.Role}/{f.Severity}] {f.RuleId ?? f.Category} key={f.KeyPath} @ {f.Location} :: {f.Snippet}");
Assert.True(lc.RulesLoaded >= 100, "Rule pack loaded");
Assert.False(lc.PageLooksLikeError, "Fixture page is not reported as an error page");
Assert.True(leaky.Findings.Any(f => f.RuleId == "stripe-secret-key" && f.Severity == "critical"),
    "Stripe secret key in a first-party bundle is a critical leak");
Assert.True(leaky.Findings.Any(f => f.RuleId != null && f.RuleId.StartsWith("slack-webhook") && f.Role == "leak"),
    "Slack webhook in the __NEXT_DATA__ SSR blob is found");
Assert.True(leaky.Findings.Any(f => f.RuleId == "codeclimate-repo-token" && f.Role == "leak"),
    "CodeClimate token in API JSON is found via the JSON deep-walk");
Assert.True(leaky.Findings.Any(f => f.RuleId == "google-api-key" && f.Description.Contains("base64")),
    "Base64-wrapped Google API key is found by the one-level rescan");
Assert.True(leaky.Findings.Any(f => f.RuleId == "mapbox-public-token" && f.Role == "context" && f.Severity == "info"),
    "Mapbox public token is inventoried as context, not a leak");
var decoyLeaks = leaky.GetLeaksByMinSeverity("medium")
    .Where(f => f.Category.Contains("password") || (f.RuleId ?? "").StartsWith("generic-")).ToList();
foreach (var d in decoyLeaks) Log($"  DECOY LEAK: {d.RuleId} {d.KeyPath} {d.Snippet}");
Assert.Equal(0, decoyLeaks.Count, "Route, i18n, key-echo, redaction and identifier decoys produce no medium+ leak");
Assert.False(leaky.Findings.Any(f => (f.Snippet ?? "").Contains(stripeSecret) || f.Description.Contains(stripeSecret)),
    "Secret values are masked in snippets and descriptions");

Assert.Section("Secrets harvest - memory: triage suppresses the assert, new fingerprints are flagged");
await ClearSecretsHarvestMemory();
var run1 = await RunSecretsHarvest(includeSourceMaps: false);
Assert.Equal(0, run1.NewCount, "First run has no baseline, so nothing is new");
var stripeFinding = run1.Findings.First(f => f.RuleId == "stripe-secret-key");
var entry = await SecretsHarvestTriage(stripeFinding.Fingerprint, "accepted", "regression: known test key");
Assert.Equal("accepted", entry.State, "Triage state stored");
var run2 = await RunSecretsHarvest(includeSourceMaps: false);
Log($"Run 2: triaged={run2.TriagedCount} new={run2.NewCount}");
Assert.True(run2.TriagedCount >= 1, "Accepted fingerprint counted as triaged");
Assert.False(run2.GetLeaksByMinSeverity("medium").Any(f => f.RuleId == "stripe-secret-key"),
    "Accepted finding no longer fails the leak assert");
Assert.True(run2.Findings.Any(f => f.RuleId == "stripe-secret-key" && f.Triage == "accepted"),
    "Accepted finding is still listed");
var memory = await GetSecretsHarvestMemory();
Assert.True(memory.Entries.Count > 0 && memory.Runs >= 2, "Memory records fingerprints and runs");
await ClearSecretsHarvestMemory();

Assert.Section("Secrets harvest - error page is reported, not silently clean");
ClearMocks();
SetupPage(FixtureUrl("/broken"), MinimalHtml("Application Error", "<h1>Application Error</h1>"), HtmlHeaders(), statusCode: 500);
await Navigate(FixtureUrl("/broken"));
await WaitForIdle();
var broken = await RunSecretsHarvest(includeSourceMaps: false, useMemory: false);
Log($"Error page: looksLikeError={broken.Coverage.PageLooksLikeError} reason={broken.Coverage.PageErrorReason} status={broken.Coverage.PageStatus}");
foreach (var w in broken.Warnings) Log("  WARN: " + w);
Assert.True(broken.Coverage.PageLooksLikeError, "Error page is flagged in coverage");
Assert.True(broken.Warnings.Any(w => w.Contains("error page")), "Error page produces a warning");
ClearMocks();
