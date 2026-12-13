using Trowser;
using Xunit;

namespace Trowser.Tests;

public class NavigationGuardMonkeyScopeTests
{
    [Theory]
    [InlineData("https://www.example.com/app", "https://app.example.com/other")]
    [InlineData("https://shop.example.com/cart", "https://api.example.com/v1")]
    [InlineData("https://example.com/", "https://www.example.com/home")]
    public void temporary_scope_allows_same_registrable_domain(string start, string target)
    {
        Assert.True(NavigationGuard.TryBuildTemporaryScopeFromPageUrl(start, out var scope));
        var guard = new NavigationGuard(scope);
        Assert.True(guard.IsRestricted);
        Assert.True(guard.IsAllowed(target));
    }

    [Fact]
    public void temporary_scope_blocks_other_domains()
    {
        Assert.True(NavigationGuard.TryBuildTemporaryScopeFromPageUrl("https://www.example.com/", out var scope));
        var guard = new NavigationGuard(scope);
        Assert.False(guard.IsAllowed("https://evil.example.org/"));
    }

    [Fact]
    public void localhost_uses_exact_origin_including_port()
    {
        Assert.True(NavigationGuard.TryBuildTemporaryScopeFromPageUrl("http://localhost:8080/page", out var scope));
        Assert.Equal("http://localhost:8080", scope);
        var guard = new NavigationGuard(scope);
        Assert.True(guard.IsAllowed("http://localhost:8080/page"));
        Assert.True(guard.IsAllowed("http://localhost:8080/other/deeper?x=1"));
        Assert.False(guard.IsAllowed("http://localhost/other"));
        Assert.False(guard.IsAllowed("http://localhost:9090/other"));
        Assert.False(guard.IsAllowed("http://127.0.0.1:8080/other"));
    }

    [Fact]
    public void loopback_ip_with_port_stays_in_scope()
    {
        Assert.True(NavigationGuard.TryBuildTemporaryScopeFromPageUrl("http://127.0.0.1:18765/explore/", out var scope));
        Assert.True(new NavigationGuard(scope).IsAllowed("http://127.0.0.1:18765/explore/page2.html"));
    }

    [Fact]
    public void domain_with_port_keeps_port()
    {
        Assert.True(NavigationGuard.TryBuildTemporaryScopeFromPageUrl("https://dev.example.com:8443/app", out var scope));
        var guard = new NavigationGuard(scope);
        Assert.True(guard.IsAllowed("https://api.example.com:8443/v1"));
        Assert.False(guard.IsAllowed("https://api.example.com/v1"));
    }

    [Theory]
    [InlineData("http://127.0.0.1:18765/*", "http://127.0.0.1:18765/explore/", true)]
    [InlineData("http://127.0.0.1:18765/*", "http://127.0.0.1:18765/", true)]
    [InlineData("http://127.0.0.1:18765/*", "http://127.0.0.1:9999/explore/", false)]
    [InlineData("https://example.com/app/*", "https://example.com/app/a/b", true)]
    [InlineData("https://example.com/app/*", "https://example.com/other", false)]
    [InlineData("*", "http://127.0.0.1:18765/explore/", true)]
    public void explicit_scope_trailing_star_covers_whole_path(string scope, string url, bool allowed)
    {
        Assert.Equal(allowed, new NavigationGuard(scope).IsAllowed(url));
    }

    [Fact]
    public void non_http_url_fails()
    {
        Assert.False(NavigationGuard.TryBuildTemporaryScopeFromPageUrl("about:blank", out _));
    }
}
