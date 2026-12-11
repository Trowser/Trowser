using Trowser.Automation;
using Xunit;

namespace Trowser.Tests;

public sealed class CookieHostScopeTests
{
    private static Dictionary<string, object> Cookie(string name, string domain, string path = "/") =>
        new() { ["name"] = name, ["value"] = "v", ["domain"] = domain, ["path"] = path };

    [Theory]
    [InlineData("idp.example.test", "idp.example.test", true)]
    [InlineData(".example.test", "idp.example.test", true)]
    [InlineData("example.test", "idp.example.test", true)]
    [InlineData("IDP.Example.test", "idp.example.test", true)]
    [InlineData("idp.example.test", "example.test", false)]
    [InlineData("other.test", "idp.example.test", false)]
    [InlineData("ample.test", "example.test", false)]
    [InlineData("", "example.test", false)]
    public void CookieDomainMatchesHost_FollowsDomainMatch(string cookieDomain, string host, bool expected) =>
        Assert.Equal(expected, AutomationContext.CookieDomainMatchesHost(cookieDomain, host));

    [Fact]
    public void FilterCookiesForHost_KeepsPathScopedCookiesAndDropsOtherHosts()
    {
        var jar = new[]
        {
            Cookie("KEYCLOAK_IDENTITY", "sso.example.test", "/realms/demo/"),
            Cookie("AUTH_SESSION_ID", "sso.example.test", "/realms/demo/"),
            Cookie("shared", ".example.test"),
            Cookie("app", "app.example.test"),
        };

        var names = AutomationContext.FilterCookiesForHost(jar, "sso.example.test")
            .Select(c => c["name"]).ToList();

        Assert.Equal(new object[] { "KEYCLOAK_IDENTITY", "AUTH_SESSION_ID", "shared" }, names);
    }
}
