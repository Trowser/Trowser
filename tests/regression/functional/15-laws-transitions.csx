// Functional: Laws v2 transitions and explore — reload keeps state, a click adds exactly one, double submit
// creates one, and Explore finds a planted bug, shrinks the steps and writes a repro.
// Each case has a clean twin that must pass, so a broken oracle cannot hide behind a failing Law.

await ResetBrowserState();
ResetLawMemory();

Law("Reload keeps the count")
    .OnPage("/laws-tr/reload*")
    .Across(Transition.Reload)
    .Expect((b, a) => Must.Equal(a.Text("#count"), b.Text("#count")));

Law("Add adds exactly one")
    .OnPage("/laws-tr/badge*")
    .After(LawAction.Click("#add"))
    .Expect((b, a) => Must.Equal(a.Number("#badge"), b.Number("#badge") + 1));

Law("Save creates one entry")
    .OnPage("/laws-tr/save*")
    .Across(Transition.DoubleSubmit("#save"))
    .Expect((b, a) => Must.Equal(a.Number("#created"), b.Number("#created") + 1));

async Task<LawCheckResult> CheckT(string law, string safetyMode = "safe")
{
    var summary = await CheckTransitionLaws(law, safetyMode: safetyMode);
    return summary.Results.Single(r => r.Name == law);
}

async Task Open(string path, string body)
{
    SetupPage(FixtureUrl(path), MinimalHtml("Laws transitions", body), ScriptableHeaders());
    await Navigate(FixtureUrl(path));
    await WaitForIdle();
}

Assert.Section("Reload keeps state");
await Open("/laws-tr/reload-ok", "<b id=\"count\">3</b>");
Assert.Equal("Pass", (await CheckT("Reload keeps the count")).Verdict.ToString(), "Fixed count survives reload");

// Every load shows a new number: the state is lost on reload.
await Open("/laws-tr/reload-bad", @"<b id=""count""></b>
<script>var n = (+sessionStorage.getItem('n') || 0) + 1; sessionStorage.setItem('n', n);
document.getElementById('count').textContent = n;</script>");
var reload = await CheckT("Reload keeps the count");
Assert.Equal("Fail", reload.Verdict.ToString(), "Count changes on reload");
Assert.Contains("reload", reload.Evidence ?? "", "Evidence names the transition");
Assert.Contains("/laws-tr/reload-bad", await GetCurrentUrl(), "Back on the start page afterwards");

Assert.Section("A click adds exactly one");
string Badge(int step) => $@"<span id=""badge"">0</span> <button id=""add"">Add</button>
<script>document.getElementById('add').addEventListener('click', function () {{
  var b = document.getElementById('badge'); b.textContent = (+b.textContent) + {step}; }});</script>";
await Open("/laws-tr/badge-ok", Badge(1));
Assert.Equal("Pass", (await CheckT("Add adds exactly one")).Verdict.ToString(), "Badge goes up by one");

await Open("/laws-tr/badge-bad", Badge(2));
var badge = await CheckT("Add adds exactly one");
Assert.Equal("Fail", badge.Verdict.ToString(), "Badge goes up by two");
Assert.Contains("click", badge.Evidence ?? "", "Evidence names the action");

Assert.Section("Passive: the tester's own click is checked");
async Task<LawCheckResult?> ClickByHand()
{
    LawCheckResult? seen = null;
    Action<LawCheckResult> onChecked = r => { if (r.Name == "Add adds exactly one") seen = r; };
    Laws!.PassiveTransitionChecked += onChecked;
    try
    {
        await Laws.ArmPassiveTransitionLawsAsync(); // Shadow does this after every navigation
        await Click("#add");
        for (var i = 0; i < 50 && seen == null; i++)
            await Task.Delay(100);
        return seen;
    }
    finally
    {
        Laws.PassiveTransitionChecked -= onChecked;
    }
}
await Open("/laws-tr/badge-ok", Badge(1));
Assert.Equal("Pass", (await ClickByHand())?.Verdict.ToString(), "Passive check holds for a +1 click");
await Open("/laws-tr/badge-bad", Badge(2));
Assert.Equal("Fail", (await ClickByHand())?.Verdict.ToString(), "Passive check catches a +2 click");

Assert.Section("Double submit creates one entry");
string Save(bool guard) => $@"<span id=""created"">0</span> <button id=""save"">Save</button>
<script>document.getElementById('save').addEventListener('click', function (e) {{
  {(guard ? "if (e.target.disabled) return; e.target.disabled = true;" : "")}
  var c = document.getElementById('created'); c.textContent = (+c.textContent) + 1; }});</script>";
await Open("/laws-tr/save-ok", Save(guard: true));
var safeRun = await CheckT("Save creates one entry");
Assert.Equal("NotApplicable", safeRun.Verdict.ToString(), "DoubleSubmit needs safetyMode active");
Assert.Contains("active", safeRun.Message ?? "", "N/A says how to allow it");
Assert.Equal("Pass", (await CheckT("Save creates one entry", "active")).Verdict.ToString(), "Guarded button creates one");

await Open("/laws-tr/save-bad", Save(guard: false));
Assert.Equal("Fail", (await CheckT("Save creates one entry", "active")).Verdict.ToString(), "Unguarded button creates two");

Assert.Section("Explore finds a planted bug");
// The third click on Add adds two. Noise buttons and an input give Explore other things to do.
var planted = @"<span id=""badge"">0</span> <button id=""add"">Add</button>
<button id=""noise1"">Toggle A</button> <button id=""noise2"">Toggle B</button> <input id=""q"" type=""text"">
<p id=""out""></p>
<script>var clicks = 0;
document.getElementById('add').addEventListener('click', function () {
  clicks++; var b = document.getElementById('badge'); b.textContent = (+b.textContent) + (clicks === 3 ? 2 : 1); });
['noise1', 'noise2'].forEach(function (id) { document.getElementById(id).addEventListener('click', function () {
  var o = document.getElementById('out'); o.textContent = o.textContent ? '' : id; }); });</script>";
await Open("/laws-tr/badge-explore", planted);
var reproDir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "trowser-laws-explore-" + Guid.NewGuid().ToString("N"));
var report = await Laws!.ExploreAsync(new LawExploreOptions
{
    Seed = 7, MaxSteps = 60, DurationSeconds = 120, NameFilter = "Add adds exactly one", ReproFolder = reproDir, Log = Log
});
Assert.False(report.Passed, "Explore found the violation");
Assert.Equal("Add adds exactly one", report.Violation!.Name, "The planted Law broke");
Assert.True(report.ShrunkTrail.Count <= report.Trail.Count, "Shrinking never grows the trail");
Assert.Equal(3, report.ShrunkTrail.Count(s => s.Kind == "click" && s.Selector == "#add"), "Shrunk trail keeps the three Add clicks");
Assert.True(report.ShrunkTrail.Count == 3, $"Shrunk to the three clicks (got: {string.Join(", ", report.ShrunkTrail)})");
Assert.True(System.IO.File.Exists(report.ReproPath), "Repro script written");
var repro = System.IO.File.ReadAllText(report.ReproPath!);
Assert.Contains("await AssertTransitionLaws(lawName", repro, "Repro ends with the Law assertion");
Assert.Contains("await Click(\"#add\");", repro, "Repro replays the clicks");

// Run the repro's steps: the same Law must break again.
await Navigate(report.StartUrl, reload: true);
await WaitForIdle();
foreach (var step in report.ShrunkTrail.Take(report.ShrunkTrail.Count - 1))
{
    if (step.Kind == "click") await Click(step.Selector!);
    else if (step.Kind == "reload") await Reload();
    await WaitForIdle();
}
var again = await CheckT("Add adds exactly one");
Assert.Equal("Fail", again.Verdict.ToString(), "Replaying the repro breaks the same Law");

await Open("/laws-tr/badge-explore-ok", Badge(1) + "<button id=\"noise1\">Toggle</button>");
var clean = await Laws.ExploreAsync(new LawExploreOptions
{
    Seed = 7, MaxSteps = 12, DurationSeconds = 60, NameFilter = "Add adds exactly one", ReproFolder = reproDir
});
Assert.True(clean.Passed, $"Clean twin explores without a violation ({clean.SummaryLine})");
System.IO.Directory.Delete(reproDir, recursive: true);

Log("Laws transitions regression OK");
