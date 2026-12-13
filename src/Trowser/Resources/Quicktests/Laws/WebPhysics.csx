// @title Web physics
// @shadow light
// @effects none
// @see Reliability/ConsoleAndNetworkErrors.csx
//
// Things that hold for every well-behaved web app. Response Laws see only first-party traffic
// (the page's own site), so third-party trackers and CDNs do not trigger them.

Law("Document has a title")
    .OnPage("*")
    .Expect(p => !string.IsNullOrWhiteSpace(p.Title))
    .Severity(Severity.Low)
    .Tags("generic");

Law("First-party requests do not fail with a server error (5xx)")
    .OnResponse("*")
    .Forbid(r => r.Status >= 500)
    .Severity(Severity.Low)
    .Tags("generic", "errors");

Law("JSON responses are valid JSON")
    .OnResponse("*")
    .When(r => r.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase)
               && !string.IsNullOrWhiteSpace(r.Body)
               && !r.Truncated
               && r.Status != 204 && r.Status != 304)
    .Expect(r => r.Json.IsValid)
    .Severity(Severity.Low)
    .Tags("generic", "api");