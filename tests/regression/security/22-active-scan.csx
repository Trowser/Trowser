// Security: Active Scan (quicktest 3). Structural: this checks the contract — a bounded run returns,
// coverage is honest, and the budget lists what it did not test. Differential oracles live in 07-mock-intercept-fetch (variants) and unit tests.

await ResetBrowserState();

ClearMocks();
SetupPage(FixtureUrl("/app"), MinimalHtml("App", "<h1>App</h1>"), SecureHeaders());
SetupApi("*/api/items*", statusCode: 200, body: "{\"items\":[{\"id\":1,\"name\":\"a\"}]}");
await Navigate(FixtureUrl("/app"));
await WaitForIdle();
try { await Fetch(FixtureUrl("/api/items?q=a"), "GET", null, null); } catch { }
try { await Fetch(FixtureUrl("/api/items/1"), "GET", null, null); } catch { }

Assert.Section("Active Scan - bounded run is honest");
try
{
    var result = await RunActiveScan(new ActiveScanOptions
    {
        Depth = "quick",
        MaxRequests = 60,
        MaxSeconds = 60,
        Scope = ["/api/*"],
        KnownPublicIds = ["/api/items/*"]
    });
    Log($"endpoints={result.EndpointsScanned} run=[{string.Join(", ", result.ScannersRun)}] skipped=[{string.Join(", ", result.ScannersSkipped)}]");
    Assert.True(result.ScannersRun != null && result.ScannersSkipped != null, "run reports its coverage lists");
    Assert.True(result.Findings.All(f => f.Scanner != "idor" || !f.Endpoint.Contains("/api/items/")), "known public ids are not reported as IDOR");
    Assert.True(result.Findings.All(f => f.Verdict != ""), "every finding has a verdict");
    Assert.True(result.Since != null, "a standalone run records what changed since last time");
    PrintActiveScanResult(result, includeDetails: false);
}
catch (Exception ex)
{
    Log($"RunActiveScan: {ex.Message}");
    Assert.Fail("Active Scan threw: " + ex.Message);
}

Assert.Section("Active Scan - retest with nothing remembered");
try
{
    var retest = await RunActiveScan(new ActiveScanOptions { Retest = true, Host = "never-scanned.trowser-regression.test" });
    Assert.True(retest.Findings.Count == 0 && retest.AgentNotes.Any(n => n.StartsWith("Retest:")), "retest explains when there is nothing to re-test");
}
catch (Exception ex)
{
    Assert.Fail("Retest threw: " + ex.Message);
}

ClearMocks();
