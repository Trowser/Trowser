// @title Link Check
// @shadow light
// @effects none
// Single-page link check on the rendered DOM (including open shadow roots).
// Fails on: broken HTTP status, timeout/DNS errors, missing in-page #fragment targets.
// Reported only (no fail): warnings (javascript:, bare #, hash routes, http on https, long URLs),
// redirects after follow, 401/403 inconclusive, HTTP 429 rate limits, skipped schemes.
// Rate-limit knobs: concurrency (global), perHostConcurrency, delayMs (per host).

var concurrency = 4;
var perHostConcurrency = 2;
var delayMs = 100;

var url = await GetCurrentUrl();
var title = await GetTitle();
Log($"Link check: {title}");
Log($"URL: {url}");
Log($"Concurrency: {concurrency} (global), {perHostConcurrency} per host, delay {delayMs}ms per host");
Log("");

Assert.Section("Anchor Links");
var result = await CheckLinks(scope: "anchors", concurrency: concurrency,
    perHostConcurrency: perHostConcurrency, delayMs: delayMs);
await PrintLinkCheckReport(result, includeDetails: true);
await AssertLinksValid(result);