using Trowser.Automation;
using Xunit;

namespace Trowser.Tests.Automation;

public class FormatUrlForApiTests
{
    [Fact]
    public void FormatUrlForApi_PercentEncodesQueryConsistently()
    {
        var raw = "https://example.test/path?a=%3C%3E&b=%3D";
        var formatted = AutomationContext.FormatUrlForApi(raw);
        Assert.Contains("%3C", formatted, StringComparison.Ordinal);
        Assert.Contains("%3D", formatted, StringComparison.Ordinal);
        Assert.DoesNotContain("<", formatted, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://example.test/")]
    [InlineData("http://127.0.0.1:8080/app")]
    public void TryGetHttpPageUrl_accepts_http_pages(string raw)
    {
        Assert.True(AutomationContext.TryGetHttpPageUrl(raw, out var url));
        Assert.StartsWith("http", url, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("about:blank")]
    [InlineData("file:///C:/x")]
    public void TryGetHttpPageUrl_rejects_non_http_pages(string? raw)
    {
        Assert.False(AutomationContext.TryGetHttpPageUrl(raw, out _));
    }
}
