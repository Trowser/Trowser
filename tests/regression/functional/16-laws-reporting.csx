// Functional: Laws v2 Phase 7 — outcome ledger, Laws report (JSON/Markdown/HTML/JUnit), WriteLawsJUnit,
// and AssertLaws throwing LawAssertionException (what makes `Trowser.exe --run` exit 1).
// A violating page and its clean twin, so a broken report cannot hide behind a failing Law.

await ResetBrowserState();
ResetLawMemory();

const string held = "Report16 heading is present";
const string broken = "Report16 total is <not> negative";
const string never = "Report16 never exercised";

Law(held)
    .OnPage("/laws-report/*")
    .Expect(p => p.Exists("h1"));

Law(broken)
    .OnPage("/laws-report/*")
    .Expect(p => p.Money("#total") >= 0);

Law(never)
    .OnPage("/no-such-section/*")
    .Expect(p => p.Exists("h1"));

Assert.Section("Clean twin and violating page");
SetupPage(FixtureUrl("/laws-report/ok"), MinimalHtml("Ok", "<h1>Ok</h1><b id=\"total\">$5.00</b>"), SecureHeaders());
await Navigate(FixtureUrl("/laws-report/ok"));
await WaitForIdle();
var ok = await CheckLaws();
Assert.Equal(0, ok.Failed, "Clean page holds every Law");

SetupPage(FixtureUrl("/laws-report/bad"), MinimalHtml("Bad", "<h1>Bad</h1><b id=\"total\">-3.00</b>"), SecureHeaders());
await Navigate(FixtureUrl("/laws-report/bad"));
await WaitForIdle();
var bad = await CheckLaws();
Assert.Equal(1, bad.Failed, "Negative total violates one Law");

Assert.Section("Report formats");
var json = System.Text.Json.JsonDocument.Parse(LawsReport("json")).RootElement;
System.Text.Json.JsonElement Entry(string name) =>
    json.GetProperty("laws").EnumerateArray().Single(l => l.GetProperty("name").GetString() == name);
Assert.Equal("pass", Entry(held).GetProperty("status").GetString(), "Held Law reported as pass");
Assert.Equal("fail", Entry(broken).GetProperty("status").GetString(), "Broken Law reported as fail");
Assert.Equal("not-exercised", Entry(never).GetProperty("status").GetString(), "Unmatched Law reported as never exercised");
var locations = Entry(broken).GetProperty("locations").EnumerateArray().ToList();
Assert.Equal(1, locations.Count(l => l.GetProperty("failed").GetInt32() > 0), "One failing location");
Assert.Equal(1, locations.Count(l => l.GetProperty("failed").GetInt32() == 0 && l.GetProperty("passed").GetInt32() > 0), "Clean twin is a passing location");

var md = LawsReport("markdown");
Assert.Contains("### Violated", md, "Markdown groups violations");
Assert.Contains("### Never exercised", md, "Markdown lists unexercised Laws");

var html = LawsReport("html");
Assert.Contains("&lt;not&gt;", html, "HTML encodes the Law name");
Assert.False(html.Contains("<not>"), "No raw markup from Law names in HTML");

var junitPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"trowser-laws-{Guid.NewGuid():N}.xml");
try
{
    var written = WriteLawsJUnit(junitPath);
    var xml = System.Xml.Linq.XDocument.Load(written);
    var suite = xml.Root!.Elements("testsuite").Single(s => (string?)s.Attribute("name") == broken);
    Assert.Equal("1", (string?)suite.Attribute("failures"), "JUnit suite has one failure");
    Assert.Equal(2, suite.Elements("testcase").Count(), "One testcase per location");
    var skipped = xml.Root.Elements("testsuite").Single(s => (string?)s.Attribute("name") == never);
    Assert.Equal("1", (string?)skipped.Attribute("skipped"), "Never-exercised Law is a skipped testcase");
}
finally
{
    if (System.IO.File.Exists(junitPath))
        System.IO.File.Delete(junitPath);
}

Assert.Section("AssertLaws throws a LawAssertionException");
Trowser.Laws.LawAssertionException? thrown = null;
try
{
    await AssertLaws();
}
catch (Trowser.Laws.LawAssertionException ex)
{
    thrown = ex;
}
Assert.True(thrown != null, "AssertLaws throws on a violation");
Assert.True(thrown?.LawNames.Contains(broken) == true, "Exception names the broken Law");
Assert.False(thrown?.LawNames.Contains(held) == true, "Exception does not name the held Law");

SetupPage(FixtureUrl("/laws-report/ok"), MinimalHtml("Ok", "<h1>Ok</h1><b id=\"total\">$5.00</b>"), SecureHeaders());
await Navigate(FixtureUrl("/laws-report/ok"));
await WaitForIdle();
await AssertLaws(); // clean twin: no exception

Log("Laws reporting regression OK");
