using Trowser.Automation;
using Trowser.Laws;
using Trowser.Security;
using Xunit;

namespace Trowser.Tests.Laws;

public class LawShadowSyncTests
{
    [Fact]
    public void ClearLawFindings_removes_law_and_law_error_findings_by_name()
    {
        var shadow = new SecurityShadowManager();
        shadow.AddCustomFinding(Severity.Medium, "Law: Demo", "failed", audit: "laws", url: "https://example.com/a");
        shadow.AddCustomFinding(Severity.Medium, "Law error: Demo", "threw", audit: "laws", url: "https://example.com/a");
        shadow.AddCustomFinding(Severity.Medium, "Law: Other", "failed", audit: "laws", url: "https://example.com/a");

        shadow.ClearLawFindings(["Demo"]);

        var left = Assert.Single(shadow.GetFindings(category: "laws"));
        Assert.Equal("Law: Other", left.Title);
    }

    [Fact]
    public void OnNetworkEntry_keeps_failure_and_marks_it_intermittent_when_law_later_holds()
    {
        var svc = new LawService();
        var shadow = new SecurityShadowManager();
        shadow.Config.Enabled = true;
        shadow.Config.LawsEnabled = true;
        svc.Wire(null!, shadow);

        new LawBuilder(svc.Registry, "Cart total sane", null, "test.csx")
            .OnResponse("GET /api/cart*")
            .Expect(r => r.Json.Number("total") >= 0);

        svc.OnNetworkEntry(Cart("""{"total":-3}"""), "https://example.com/cart");
        var first = Assert.Single(shadow.GetFindings(category: "laws"));
        Assert.Null(first.Note);

        svc.OnNetworkEntry(Cart("""{"total":10}"""), "https://example.com/cart");

        var finding = Assert.Single(shadow.GetFindings(category: "laws"));
        Assert.Equal(1, finding.HeldCount);
        Assert.Contains("Intermittent", finding.Note);
        Assert.Equal(LawVerdict.Pass, svc.Registry.All[0].LastVerdict);
    }

    private static NetworkEntry Cart(string body) => new()
    {
        Method = "GET",
        Url = "https://example.com/api/cart",
        StatusCode = 200,
        ResponseBody = body,
        ResponseHeaders = new Dictionary<string, string> { ["content-type"] = "application/json" }
    };
    [Fact]
    public void OnNetworkEntry_skips_laws_from_inactive_source_file()
    {
        var svc = new LawService();
        var shadow = new SecurityShadowManager();
        shadow.Config.Enabled = true;
        shadow.Config.LawsEnabled = true;
        shadow.Config.ActiveLawSources = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        svc.Wire(null!, shadow);

        new LawBuilder(svc.Registry, "Cart total sane", null, "test.csx")
            .OnResponse("GET /api/cart*")
            .Expect(r => r.Json.Number("total") >= 0);

        svc.OnNetworkEntry(new NetworkEntry
        {
            Method = "GET",
            Url = "https://example.com/api/cart",
            StatusCode = 200,
            ResponseBody = """{"total":-3}""",
            ResponseHeaders = new Dictionary<string, string> { ["content-type"] = "application/json" }
        }, "https://example.com/cart");

        Assert.Empty(shadow.GetFindings(category: "laws"));
    }
}
