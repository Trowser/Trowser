using Trowser;
using Trowser.Robustness;
using Xunit;

namespace Trowser.Tests;

public class SmartMonkeyRunScopeTests
{
    [Fact]
    public void Create_returns_null_when_global_scope_is_restricted()
    {
        var global = new NavigationGuard("https://*.corp.example/*");

        var run = SmartMonkeyRunScope.Create(global, null, "https://app.corp.example/", out var log);

        Assert.Null(run);
        Assert.Equal("", log);
    }

    [Fact]
    public void Create_builds_domain_scope_when_global_unrestricted()
    {
        var global = new NavigationGuard("*.*");

        var run = SmartMonkeyRunScope.Create(
            global, null, "https://www.widgets.example/dashboard", out var log);

        Assert.NotNull(run);
        Assert.Contains("widgets.example", log, StringComparison.OrdinalIgnoreCase);
        Assert.True(run!.IsAllowed("https://api.widgets.example/v1"));
        Assert.False(run.IsAllowed("https://evil.example.org/"));
    }

    [Fact]
    public void Create_uses_option_scope_when_global_unrestricted()
    {
        var global = new NavigationGuard("*.*");
        const string opt = "http://127.0.0.1:8080";

        var run = SmartMonkeyRunScope.Create(
            global, opt, "http://127.0.0.1:8080/start", out var log);

        Assert.NotNull(run);
        Assert.Equal(opt, log);
        Assert.True(run!.IsAllowed("http://127.0.0.1:8080/other"));
        Assert.False(run.IsAllowed("http://127.0.0.1:9090/"));
    }

    [Fact]
    public void Create_ignores_option_scope_when_global_restricted()
    {
        var global = new NavigationGuard("https://*.bigcorp.test/*");

        var run = SmartMonkeyRunScope.Create(
            global, "https://evil.test/*", "https://app.bigcorp.test/", out _);

        Assert.Null(run);
    }

    [Fact]
    public void Create_throws_when_start_page_not_http()
    {
        var global = new NavigationGuard("*.*");

        Assert.Throws<InvalidOperationException>(() =>
            SmartMonkeyRunScope.Create(global, null, "about:blank", out _));
    }

    [Theory]
    [InlineData("https://www.example.com/page", "/other", "https://www.example.com/other")]
    [InlineData("https://www.example.com/page", "https://evil.test/x", "https://evil.test/x")]
    [InlineData("https://www.example.com/page", "#section", false)]
    public void TryResolveHttpUrl_resolves_links(string baseUrl, string href, object expected)
    {
        var ok = SmartMonkeyRunScope.TryResolveHttpUrl(baseUrl, href, out var abs);

        if (expected is bool b && !b)
        {
            Assert.False(ok);
            return;
        }

        Assert.True(ok);
        Assert.Equal((string)expected, abs);
    }
}