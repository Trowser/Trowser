using System.Text.Json;
using Trowser.Automation;
using Xunit;

namespace Trowser.Tests.Automation;

public class CdpRedirectHopMethodTests
{
    [Fact]
    public void Redirect_hop_uses_pending_GET_for_auth_login_not_login_url_heuristic()
    {
        var tracker = new CdpNetworkBackfillTracker();
        var first = """
            {
              "requestId": "abc",
              "request": { "method": "GET", "url": "https://app.example/.auth/login", "headers": {} }
            }
            """;
        using (var doc = JsonDocument.Parse(first))
            tracker.OnRequestWillBeSent(doc.RootElement);

        var follow = """{"method":"GET","url":"https://app.example/oidc/auth"}""";
        using var followDoc = JsonDocument.Parse(follow);
        var method = tracker.ResolveRedirectHopMethod(
            "https://app.example/.auth/login",
            302,
            followDoc.RootElement);

        Assert.Equal("GET", method);
    }

    [Fact]
    public void Redirect_hop_uses_pending_POST_before_response_received()
    {
        var tracker = new CdpNetworkBackfillTracker();
        var first = """
            {
              "requestId": "abc",
              "request": { "method": "POST", "url": "https://app.example/doLogin", "headers": {} }
            }
            """;
        using (var doc = JsonDocument.Parse(first))
            tracker.OnRequestWillBeSent(doc.RootElement);

        var follow = """{"method":"GET","url":"https://app.example/home"}""";
        using var followDoc = JsonDocument.Parse(follow);
        var method = tracker.ResolveRedirectHopMethod(
            "https://app.example/doLogin",
            302,
            followDoc.RootElement);

        Assert.Equal("POST", method);
    }

    [Fact]
    public void Pending_request_headers_copied_for_redirect_hop_url()
    {
        var tracker = new CdpNetworkBackfillTracker();
        var first = """
            {
              "requestId": "abc",
              "request": {
                "method": "GET",
                "url": "https://app.example/.auth/login",
                "headers": { "Accept": "text/html", "Cookie": "session=1" }
              }
            }
            """;
        using (var doc = JsonDocument.Parse(first))
            tracker.OnRequestWillBeSent(doc.RootElement);

        var dest = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        tracker.TryCopyPendingRequestHeaders("https://app.example/.auth/login", "GET", dest);

        Assert.Equal("text/html", dest["Accept"]);
        Assert.Equal("session=1", dest["Cookie"]);
    }

    [Fact]
    public void Redirect_hop_without_pending_defaults_to_follow_request_method()
    {
        var tracker = new CdpNetworkBackfillTracker();
        var follow = """{"method":"GET","url":"https://app.example/next"}""";
        using var followDoc = JsonDocument.Parse(follow);
        var method = tracker.ResolveRedirectHopMethod(
            "https://app.example/missing-from-pending",
            302,
            followDoc.RootElement);

        Assert.Equal("GET", method);
    }
}