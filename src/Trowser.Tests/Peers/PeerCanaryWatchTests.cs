using System.IO;
using Trowser.Automation;
using Trowser.Peers;
using Trowser.Security.Authz;
using Trowser.Security.WebSocket;
using Xunit;

namespace Trowser.Tests.Peers;

public class PeerCanaryWatchTests : IDisposable
{
    private readonly string _settingsPath;

    public PeerCanaryWatchTests()
    {
        _settingsPath = Path.Combine(Path.GetTempPath(), "trowser-peer-canary-" + Guid.NewGuid().ToString("N") + ".json");
        PeerCanarySettings.TestSettingsPath = _settingsPath;
    }

    public void Dispose()
    {
        PeerCanarySettings.TestSettingsPath = null;
        try
        {
            if (File.Exists(_settingsPath))
                File.Delete(_settingsPath);
        }
        catch
        {
            // ignore
        }
    }

    private PeerCanaryWatch NewWatch() => new();
    private static NetworkEntry Response(string url, string body, int id = 1, string method = "GET", bool trowserGenerated = false) => new()
    {
        Id = id,
        Method = method,
        Url = url,
        StatusCode = 200,
        Timestamp = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(id),
        ResponseHeaders = new() { ["Content-Type"] = "application/json" },
        ResponseBody = body,
        IsTrowserGenerated = trowserGenerated
    };

    [Fact]
    public void CanaryInResponse_IsSightedOncePerEndpoint_AndCountsRepeats()
    {
        var watch = NewWatch();
        var canary = watch.Add("bob").Value;

        watch.OnNetworkEntry(Response("https://app.test/api/search?q=x", $"{{\"title\":\"{canary}\"}}", id: 1));
        watch.OnNetworkEntry(Response("https://app.test/api/search?q=y", $"[\"{canary}\"]", id: 2));

        var sighting = Assert.Single(watch.GetSightings());
        Assert.Equal("bob", sighting.Peer);
        Assert.Equal(canary, sighting.Canary);
        Assert.Equal("GET", sighting.Method);
        Assert.Equal("http", sighting.Source);
        Assert.StartsWith("/api/search", sighting.UrlTemplate);
        Assert.Equal(2, sighting.Occurrences);
        Assert.Contains(canary, sighting.Snippet);
    }

    [Fact]
    public void SameResponseScannedAgain_IsNotCountedTwice()
    {
        var watch = NewWatch();
        watch.Add("bob", "bob@example.invalid");
        var entry = Response("https://app.test/api/feed", "data: {\"by\":\"bob@example.invalid\"}\n\n");

        watch.OnNetworkEntry(entry);
        watch.OnNetworkEntry(entry with { ResponseBody = entry.ResponseBody + "data: more\n\n" });

        Assert.Equal(1, Assert.Single(watch.GetSightings()).Occurrences);
    }

    [Theory]
    [InlineData("{\"email\":\"bob\\u0040example.invalid\"}")]
    [InlineData("<td>bob&#64;example.invalid</td>")]
    [InlineData("next=%2Fu%2Fbob%40example.invalid")]
    [InlineData("{\"email\":\"BOB@Example.INVALID\"}")]
    public void EncodedOrDifferentlyCasedValue_IsFound(string body)
    {
        var watch = NewWatch();
        watch.Add("bob", "bob@example.invalid");

        watch.OnNetworkEntry(Response("https://app.test/api/users", body));

        Assert.Single(watch.GetSightings());
    }

    [Fact]
    public void NoSighting_WhenAbsent_Disabled_OrTrowserGenerated()
    {
        var watch = NewWatch();
        var canary = watch.Add("bob").Value;

        watch.OnNetworkEntry(Response("https://app.test/api/notes", "{\"title\":\"mine\"}", id: 1));
        watch.OnNetworkEntry(Response("https://app.test/api/scan", canary, id: 2, trowserGenerated: true));
        watch.Enabled = false;
        watch.OnNetworkEntry(Response("https://app.test/api/notes", canary, id: 3));

        Assert.Empty(watch.GetSightings());
    }

    [Fact]
    public void ReceivedWebSocketFrame_IsSearched_SentFrameIsNot()
    {
        var watch = NewWatch();
        var canary = watch.Add("bob").Value;

        watch.OnWebSocketFrame("wss://app.test/ws/rooms/42", new WebSocketFrame { FrameId = 1, Direction = "sent", Data = canary });
        Assert.Empty(watch.GetSightings());

        watch.OnWebSocketFrame("wss://app.test/ws/rooms/42", new WebSocketFrame { FrameId = 2, Direction = "received", Data = $"{{\"msg\":\"{canary}\"}}" });
        var sighting = Assert.Single(watch.GetSightings());
        Assert.Equal("WS", sighting.Method);
        Assert.Equal("websocket", sighting.Source);
    }

    [Fact]
    public void ManyCanaries_InOneBody_AllFound()
    {
        var watch = NewWatch();
        var values = new List<string>();
        for (var i = 0; i < 30; i++)
            values.Add(watch.Add("bob", $"canary-{i:D3}-value-x").Value);

        var body = string.Join('|', values);
        var matches = PeerCanaryWatch.Match(body, watch.GetCanaries());

        Assert.Equal(values.Count, matches.Count);
        foreach (var value in values)
            Assert.Contains(matches, m => m.Canary.Value.Equals(value, StringComparison.Ordinal));
    }

    [Fact]
    public void PersistedCanaries_SurviveNewWatchInstance()
    {
        var watch = NewWatch();
        var value = watch.Add("bob", "persisted-peer-value").Value;

        var again = NewWatch();
        var canary = Assert.Single(again.GetCanaries("bob"));
        Assert.Equal(value, canary.Value);
        Assert.True(again.Enabled);
    }

    [Fact]
    public void Add_RejectsShortValues_AndValuesOwnedByAnotherPeer()
    {
        var watch = NewWatch();
        Assert.False(watch.Enabled);

        watch.Add("bob", "shared-value");
        Assert.True(watch.Enabled);

        Assert.Throws<ArgumentException>(() => watch.Add("bob", "abc"));
        Assert.Throws<ArgumentException>(() => watch.Add("carol", "SHARED-VALUE"));
        Assert.Same(watch.GetCanaries("bob")[0], watch.Add("bob", "shared-value"));
    }

    [Fact]
    public void CanarySighting_IsStoredInLiveAuthzShadow_AsConfirmedLeakNeedingClassification()
    {
        var dir = Path.Combine(Path.GetTempPath(), "trowser-canary-" + Guid.NewGuid().ToString("N"));
        try
        {
            var shadow = new LiveAuthzShadow(new AccessModelStore(dir));
            shadow.RecordCanarySighting(new LiveAuthzShadowResult
            {
                Host = "app.test",
                Method = "GET",
                Url = "https://app.test/api/search",
                UrlTemplate = "/api/search",
                Peer = "bob",
                Verdict = AuthzVerdictKind.ConfirmedLeak,
                Confidence = "high",
                Reason = "canary"
            });

            var row = Assert.Single(shadow.GetResults());
            Assert.Equal(AuthzVerdictKind.ConfirmedLeak, row.Verdict);
            Assert.True(row.NeedsClassification);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }
}
