using Trowser.Laws;
using Trowser.Recording;
using Trowser.Security;
using Xunit;

namespace Trowser.Tests.Laws;

public class LawCodeGeneratorTests
{
    [Fact]
    public void FromElement_includes_selector_expect()
    {
        var el = new ContextMenuElementInfo
        {
            Selector = "#checkout",
            Tag = "button",
            Text = "Pay now"
        };
        var code = LawCodeGenerator.FromElement(el, new Uri("https://shop.example.com/cart"));
        Assert.Contains("Site(\"shop.example.com\")", code);
        Assert.Contains("#checkout", code);
        Assert.Contains("Pay now", code);
        Assert.Contains("await CheckLaws()", code);
    }

    [Fact]
    public void FromFinding_noopener_scaffold()
    {
        var finding = new ShadowFinding
        {
            Url = "https://shop.example.com/cart",
            Audit = "tabnabbing",
            Title = "Reverse tabnabbing: target=_blank without noopener",
            Description = "16 link(s) open in a new tab without rel=noopener/noreferrer."
        };
        var code = LawCodeGenerator.FromFinding(finding);
        Assert.Contains("noopener", code, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Site(\"shop.example.com\"", code);
        Assert.Contains("/cart*", code);
        Assert.False(LawCodeGenerator.IsStub(code));
    }

    [Theory]
    [InlineData("Missing X-Content-Type-Options", "X-Content-Type-Options")]
    [InlineData("Missing Content-Security-Policy header", "Content-Security-Policy")]
    [InlineData("HSTS not set", "Strict-Transport-Security")]
    [InlineData("Missing Referrer-Policy", "Referrer-Policy")]
    public async Task FromFinding_header_findings_get_a_real_check(string title, string header)
    {
        var finding = new ShadowFinding { Url = "https://shop.example.com/", Audit = "security-headers", Title = title, Description = "" };
        var code = LawCodeGenerator.FromFinding(finding);
        Assert.False(LawCodeGenerator.IsStub(code), code);
        Assert.Contains($"r.Header(\"{header}\")", code);
        var loader = new LawLoader(new LawRegistry());
        Assert.True(await loader.LoadSourceAsync("f.csx", code), code + string.Join("\n", loader.Diagnostics.Select(d => d.Message)));
    }

    [Fact]
    public void FromFinding_unknown_finding_is_reported_as_a_stub()
    {
        var finding = new ShadowFinding { Url = "https://shop.example.com/a", Audit = "misc", Title = "Something odd", Description = "?" };
        Assert.True(LawCodeGenerator.IsStub(LawCodeGenerator.FromFinding(finding)));
    }

    [Fact]
    public void StripConsoleRunnerLines_removes_check_and_assert_runners()
    {
        var raw = """
            Law("x").OnPage("*").Expect(p => true);
            await CheckLaws();
            await AssertLaws();
            """;
        var stripped = LawCodeGenerator.StripConsoleRunnerLines(raw);
        Assert.DoesNotContain("CheckLaws", stripped);
        Assert.DoesNotContain("AssertLaws", stripped);
        Assert.Contains("Law(\"x\")", stripped);
    }
}
