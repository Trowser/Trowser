// @title 3 Active Scan
// @shadow never
// @effects mutates
// Active scan: a first-pass attack on the endpoints you visited, in about three minutes.
// It ranks the requests in the network log (logins, searches and record lookups first), tests the best
// ones for SQL injection, XSS, command and template injection, path traversal, SSRF, open redirect, IDOR,
// CSRF and NoSQL/LDAP injection, and splits the results:
//   FAIL — confirmed vulnerability (proven, with evidence and a fix)
//   WARN — lead: something looked wrong but is not proven; check it by hand
// It stays inside a time and request budget and slows down or skips endpoints when the server is
// slow, rate-limits or blocks it. Endpoints left out are listed under Coverage.
//
// Before you run it: log in and use the flows you care about (search, open records, submit forms).
// It only tests what is in the network log; it does not guess URLs.
// NOTE: sends real attack payloads to the server. By default it does not write data (no stored
// XSS, no mass assignment, no admin calls); set AllowWrites = true on a test system to add those.

var options = new ActiveScanOptions
{
    // Depth = "standard",            // quick (~1.5 min) | standard (~3 min) | thorough (~15 min, all checks)
    // MaxSeconds = 180,              // 0 = depth default
    // MaxRequests = 1000,            // probe request budget; 0 = depth default
    // MaxEndpoints = 12,             // endpoints to test, best first
    // Scope = { "/api/*" },          // only these paths
    // SkipPaths = { "/admin/*" },    // never these paths
    // KnownPublicIds = { "/api/products/*" },  // public by design: no IDOR lead
    // Retest = true,               // only re-run what the last scan found, to confirm a fix
    // AllowWrites = true,            // stored XSS/SSTI, mass assignment, admin-function checks (test systems only)
    // OnlyChecks = { "sqli", "xss" },// see ActiveScanDefaults.CheckNames
    // SkipChecks = { "csrf" },
    // MinConfidence = "likely",      // also FAIL on likely findings (default: confirmed only)
};

Log($"Active scan: {await GetTitle()}");
Log($"URL: {await GetCurrentUrl()}");
Log("");

Assert.Section("Active Scan");
var result = await PrintActiveScan(options);
AssertActiveScan(result, logResults: false);
