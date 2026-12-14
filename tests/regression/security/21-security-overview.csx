// Security: 1 Security Scan engine (RunSecurityOverview) — broken app fails, hardened twin has no FAIL.

await ResetBrowserState();

var overviewOptions = new SecurityOverviewOptions
{
    UseMemory = false,
    IncludeShadow = false,
    MaxSeconds = 60,
    SkipSections = ["methods", "sitewide"]
};

Assert.Section("Broken app → FAIL");
var badHeaders = VulnerableHeaders();
badHeaders["Set-Cookie"] = InsecureCookie("sessionid", "insecure-session-0123456789");
SetupPage(FixtureUrl("/overview-bad"), MinimalHtml("Overview Bad",
    "<h1>Account</h1><form method=post action=/save><input name=q><button>Save</button></form>"), badHeaders);
MockResponse(FixtureUrl("/.env"), statusCode: 200,
    body: "APP_NAME=shop\nDB_PASSWORD=regression-not-a-secret\n",
    headers: new Dictionary<string, string> { ["Content-Type"] = "text/plain" });
await Navigate(FixtureUrl("/overview-bad"));
await WaitForIdle();
await SetCookie("sessionid", "insecure-session-0123456789", domain: "trowser-regression.test",
    path: "/", secure: false, httpOnly: false, sameSite: null);

var bad = await PrintSecurityOverview(new SecurityOverviewOptions
{
    UseMemory = false,
    IncludeShadow = false,
    MaxSeconds = 60,
    SkipSections = ["methods", "sitewide"],
    AuthCookieNames = ["sessionid"]
});
Assert.True(bad.FailCount > 0, $"Broken app has FAIL findings ({bad.FailCount})");
Assert.True(bad.Section("cookies")?.Verdict == OverviewVerdict.Fail,
    $"Login cookie without HttpOnly/Secure fails (cookies: {bad.Section("cookies")?.Verdict})");
Assert.True(bad.Section("headers")?.Verdict == OverviewVerdict.Warn,
    $"Missing CSP/HSTS is a warning, not a failure (headers: {bad.Section("headers")?.Verdict})");
Assert.True(bad.AllFindings.All(f => !string.IsNullOrEmpty(f.Fingerprint)), "Every finding has an id");

// The mocked page answers the same with or without the cookie, so a name guess alone is only a WARN.
var guessed = await RunSecurityOverview(new SecurityOverviewOptions { UseMemory = false, Sections = ["cookies"] });
Assert.True(guessed.AuthCookieCheck == "not-confirmed",
    $"Cookie removal check runs and finds no difference (authCookieCheck: {guessed.AuthCookieCheck})");
Assert.True(guessed.Section("cookies")?.Verdict == OverviewVerdict.Warn,
    $"Unconfirmed login cookie is WARN, not FAIL (cookies: {guessed.Section("cookies")?.Verdict})");

Assert.Section("Hardened twin → no FAIL");
await ResetBrowserState();
var goodHeaders = SecureHeaders();
goodHeaders["Set-Cookie"] = SecureCookie("sessionid", "secure-session-0123456789");
SetupPage(FixtureUrl("/overview-good"), MinimalHtml("Overview Good", "<h1>Account</h1>"), goodHeaders);
// SPA catch-all: /.env answers 200 with the app shell — must not count as an exposed file.
MockResponse(FixtureUrl("/.env"), statusCode: 200,
    body: MinimalHtml("Overview Good", "<div id=app></div>"), headers: HtmlHeaders());
await Navigate(FixtureUrl("/overview-good"));
await WaitForIdle();
await SetCookie("sessionid", "secure-session-0123456789", domain: "trowser-regression.test",
    path: "/", secure: true, httpOnly: true, sameSite: "Strict");

var good = await PrintSecurityOverview(overviewOptions);
foreach (var f in good.AllFindings.Where(f => f.Verdict == OverviewVerdict.Fail))
    Log($"  unexpected FAIL: [{f.Section}] {f.Title} — {f.Evidence}");
Assert.True(good.FailCount == 0, $"Hardened twin has no FAIL findings ({good.FailCount})");
Assert.True(good.Section("cookies")?.Verdict is OverviewVerdict.Pass or OverviewVerdict.Info,
    $"Secure login cookie passes (cookies: {good.Section("cookies")?.Verdict})");
Assert.True(!good.AllFindings.Any(f => f.Section == "exposure" && f.Title.Contains("Environment")),
    "SPA shell on /.env is not reported as an exposed file");
// The fixture host never resolves for Trowser's own HTTP client: path checks must say so, never pass silently.
Assert.True(good.Section("exposure")?.Verdict == OverviewVerdict.NotTested,
    $"Unreachable path checks are NOT TESTED, not PASS (exposure: {good.Section("exposure")?.Verdict})");
ClearMocks();
