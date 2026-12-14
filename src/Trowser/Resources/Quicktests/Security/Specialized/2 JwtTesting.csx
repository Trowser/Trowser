// @title 2 Jwt Testing
// @shadow never
// @effects mutates
// JWT testing: discovers JWT-shaped tokens in cookies (including HttpOnly), localStorage,
// and sessionStorage; decodes header/payload and flags hygiene issues (alg none, expired exp, etc.).
// Navigate and authenticate first if tokens only exist after login.
//
// Forging is OFF by default: set includeForging = true below (or edit this script in the Script
// Console) to also replay the discovered token — forged alg:none/variant and unsigned
// jku/x5u/kid-abuse requests — against 1-2 auto-picked candidate endpoints. This sends real,
// unauthenticated/forged requests to the live server; only enable it when you mean to.

var includeForging = false;
var maxForgingEndpoints = 2; // raise in the Script Console if you want a wider sweep

var url = await GetCurrentUrl();
var title = await GetTitle();
Log($"JWT testing: {title}");
Log($"URL: {url}");
Log("");

Assert.Section("JWT token hygiene");
var jwt = await PrintJwtAnalysisReport(includePayload: false);
await AssertJwtAnalysisClean(jwt, minSeverity: "medium", logResults: false);

if (includeForging)
{
    Log("");
    Assert.Section("JWT forging / acceptance (active)");
    await PrintJwtForgingReport(maxEndpoints: maxForgingEndpoints);
}
else
{
    Log("");
    Log("Forging skipped (includeForging = false). Edit this script to turn it on.", "#888888");
}
