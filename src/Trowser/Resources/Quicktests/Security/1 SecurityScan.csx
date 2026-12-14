// @title 1 Security Scan
// @shadow never
// @effects mutates
// Are there obvious security problems in this web application that I should know about?
//
// Open the site (log in first for the most useful result), browse a few pages, then run this.
// Each finding is judged:
//   FAIL  likely exploitable — fix these first
//   WARN  hygiene gap or not confirmed — worth a look
//   INFO  context only (shown with includeInfo: true)
//   NOT TESTED  the section could not run here (never counted as a pass)
//
// Sections: secrets, JS libraries, headers (CSP graded), login cookies, session tokens,
// HTTPS/TLS/mixed content, CORS, caching of private data, exposed files (content verified),
// clickjacking, HTTP methods, DOM leads, Shadow findings from other pages of this host.
//
// What it sends (safe mode, the default): only GET / HEAD / OPTIONS / TRACE requests without
// bodies — a path wordlist, CORS origin probes, a cookieless re-fetch for cache checks, and one
// TLS handshake. Passive sends nothing. Active also tries PUT / DELETE / PATCH.
//
// Per-host memory marks findings as new or fixed since the last run. Accept a known risk or a
// false positive by its Id:  SecurityOverviewTriage("<id>", "accepted", "reason")
//
// This is the quick security scan, there are loads of additional tests to do.

var options = new SecurityOverviewOptions
{
    // SafetyMode = Trowser.Security.Orchestration.SafetyMode.Passive,
    // SafetyMode = Trowser.Security.Orchestration.SafetyMode.Active,
    // Sections = ["cookies", "headers", "secrets"],      // only these
    // SkipSections = ["exposure", "methods"],
    // MaxSeconds = 45,                                    // sections still running then are NOT TESTED
    // MaxRequests = 150,                                 // cap on the scan's own probe requests
    // AuthCookieNames = ["MYAPP_AUTH"],                  // the login cookie, when the name is unusual or a FAIL shows as "Possible login cookie"
    // IgnoreCookieNames = ["_ga"],
    // ExtraPaths = ["/backup.zip", "/admin/config.json"],
};

var r = await PrintSecurityOverview(options, includeInfo: false);
AssertSecurityOverview(r, logResults: false);
