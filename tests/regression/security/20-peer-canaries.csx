// Security: peer canaries — another identity's values in this session's traffic.
// Leaky search returns peer bob's planted canary; directory leaks bob's email HTML-entity encoded.
// Clean twin /api/notes returns only this user's data and must not be sighted.

await ResetBrowserState();
PeerCanaryWatch.ClearSightings();
PeerCanaryWatch.Remove("bob");

var planted = AddPeerCanary("bob");
var email = AddPeerCanary("bob", "bob.peer@example.invalid");
Assert.True(planted.StartsWith("trwc") && planted.Length == 12, $"generated canary shape: {planted}");
Assert.True(PeerCanaryWatch.Enabled, "adding a canary turns the watch on");

SetupPage(FixtureUrl("/canaries.html"), MinimalHtml("Canaries", @"<h1>Notes</h1>
<script>
fetch('/api/notes').then(r => r.text());
fetch('/api/search?q=meeting').then(r => r.text());
fetch('/api/directory').then(r => r.text());
</script>"), ScriptableHeaders());
SetupApi(FixtureUrl("/api/notes"), body: "{\"notes\":[{\"owner\":\"alice\",\"title\":\"my meeting notes\"}]}");
SetupApi(FixtureUrl("/api/search*"), body: $"{{\"results\":[{{\"owner\":\"alice\",\"title\":\"my meeting notes\"}},{{\"owner\":\"bob\",\"title\":\"{planted} meeting\"}}]}}");
SetupApi(FixtureUrl("/api/directory"), body: "<ul><li>bob.peer&#64;example.invalid</li></ul>",
    headers: HtmlHeaders());

await Navigate(FixtureUrl("/canaries.html"));
await WaitForIdle();

var sightings = GetPeerCanarySightings("bob");
for (var i = 0; i < 20 && sightings.Count < 2; i++)
{
    await Task.Delay(250);
    sightings = GetPeerCanarySightings("bob");
}
foreach (var s in sightings)
    Log($"sighting: {s.Canary} {s.Method} {s.UrlTemplate} ({s.Source}) — {s.Snippet}");

Assert.Section("Peer canaries — leaky endpoints");
Assert.True(sightings.Any(s => s.Canary == planted && s.UrlTemplate.StartsWith("/api/search")),
    "planted canary sighted in /api/search");
Assert.True(sightings.Any(s => s.Canary == email && s.UrlTemplate.StartsWith("/api/directory")),
    "entity-encoded email sighted in /api/directory");

Assert.Section("Peer canaries — clean twin");
Assert.False(sightings.Any(s => s.UrlTemplate.StartsWith("/api/notes")), "/api/notes has no peer data");
Assert.False(sightings.Any(s => s.UrlTemplate.StartsWith("/canaries")), "the page itself has no peer data");

if (LiveAuthzShadow != null)
{
    Assert.Section("Peer canaries — Live Authz Shadow log");
    var rows = LiveAuthzShadow.GetResults(verdict: Trowser.Security.Authz.AuthzVerdictKind.ConfirmedLeak)
        .Where(r => r.Peer == "bob" && r.UrlTemplate.StartsWith("/api/search"))
        .ToList();
    Assert.True(rows.Count == 1, $"one ConfirmedLeak row for /api/search (got {rows.Count})");
}

PeerCanaryWatch.Remove("bob");
PeerCanaryWatch.ClearSightings();
Assert.Pass("Peer canary oracles matched");
