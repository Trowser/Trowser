// Functional: Request fuzzer — starter payload set, bare FUZZ marker, auto encoding,
// calibration, clusters (5xx cluster + collapsed baseline cluster), and the user payload library.

await ResetBrowserState();

Assert.Section("Fuzz a query value with starter/quick-check");
var page = FixtureUrl("/fuzz-home");
SetupPage(page, MinimalHtml("Fuzz", "<h1>Fuzz</h1>"), SecureHeaders());
// First match wins: a payload that starts with a quote (auto-encoded as %27) breaks the "SQL".
SetupApi("*/api/search?q=%27*", statusCode: 500, body: "{\"error\":\"SQLSTATE[42000]: syntax error near '\"}");
SetupApi("*/api/search*", statusCode: 200, body: "{\"results\":[]}");
await Navigate(page);
await WaitForIdle();

var payloads = FuzzPayloads("starter/quick-check");
Assert.True(payloads.Length >= 20, "starter/quick-check ships with Trowser");

var result = await RunFuzzerTest(new FuzzerOptions
{
    Request = new FuzzerRequestTemplate { Url = FixtureUrl("/api/search?q=FUZZ") },
    InjectionPoints = new Dictionary<string, FuzzerInjectionPoint>
    {
        ["FUZZ"] = new FuzzerInjectionPoint { PayloadSet = "starter/quick-check", BaseValue = "shoes", Encoding = FuzzEncoding.Auto },
    },
    MaxConcurrency = 2,
    Calibrate = true,
    TimeoutMs = 8000,
});
PrintFuzzerReport(result, includeDetails: false);

Assert.Equal(payloads.Length, result.Completed, "every payload was sent");
Assert.Equal(3, result.CalibrationRequests, "baseline + 2 calibration requests");
Assert.Equal("query", result.Positions[0].Location, "FUZZ detected as a query value");

var serverErrors = result.Clusters.FirstOrDefault(c => c.Category == FuzzCategory.ServerError);
Assert.True(serverErrors != null && serverErrors.Status == 500 && !serverErrors.Collapsed, "5xx cluster reported");
Assert.True(serverErrors!.RequestIndices.Any(i => result.Results.First(r => r.Index == i).Payload == "'"),
    "the single-quote payload is in the 5xx cluster");

var baseline = result.Clusters.FirstOrDefault(c => c.Category == FuzzCategory.BaselineLike);
Assert.True(baseline != null && baseline.Collapsed && baseline.Count > 0, "baseline-like cluster is collapsed");
Assert.Equal(serverErrors.Count, result.Interesting, "only the 5xx rows are interesting");

var quoteRow = result.Results.First(r => r.Payload == "\"");
Assert.Contains("q=%22", quoteRow.InjectedUrl ?? "", "auto encoding percent-encodes the query value");

Assert.Section("Raw encoding keeps today's behavior");
var raw = await RunFuzzerTest(new FuzzerOptions
{
    Request = new FuzzerRequestTemplate { Url = FixtureUrl("/api/search?q=§Q§") },
    PayloadSets = new Dictionary<string, List<string>> { ["mine"] = new List<string> { "a b" } },
    MaxConcurrency = 1,
});
Assert.Equal(1, raw.Completed, "inline payload set ran");
Assert.Equal(1, raw.CalibrationRequests, "no calibration unless asked");
Assert.Contains("q=a", raw.Results[0].InjectedUrl ?? "", "raw payload spliced as written");

Assert.Section("User payload library round-trip");
var saved = SaveFuzzPayloads("regression/ids", new[] { "1", "2", "2", "1001" }, "regression fixture", null, overwrite: true);
Assert.Equal("user/regression/ids", saved.Id, "saved under My payloads");
Assert.Equal(3, FuzzPayloads("user/regression/ids").Length, "duplicates removed");
Assert.True(ListFuzzPayloads().Any(s => s.Id == "user/regression/ids" && s.Editable), "listed as editable");
Assert.True(DeleteFuzzPayloads("user/regression/ids", out _), "deleted");
Assert.True(ListFuzzPayloads().All(s => s.Id != "user/regression/ids"), "gone after delete");
