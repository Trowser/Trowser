using Trowser.Api;
using Trowser.LinkChecking;
using Xunit;

namespace Trowser.Tests.LinkChecking;

public sealed class LinkCheckParametersTests
{
    [Fact]
    public void TryParse_rejects_negative_timeout()
    {
        using var doc = System.Text.Json.JsonDocument.Parse("""{"timeoutMs":-5}""");
        var body = new JsonBody(doc);
        Assert.False(LinkCheckParameters.TryParse(body, out _, out var error));
        Assert.Contains("timeoutMs", error);
    }

    [Fact]
    public void TryParse_rejects_bogus_scope()
    {
        using var doc = System.Text.Json.JsonDocument.Parse("""{"scope":"bogus"}""");
        var body = new JsonBody(doc);
        Assert.False(LinkCheckParameters.TryParse(body, out _, out _));
    }

    [Fact]
    public void TryParse_accepts_scope_case_insensitive()
    {
        using var doc = System.Text.Json.JsonDocument.Parse("""{"scope":"ANCHORS"}""");
        var body = new JsonBody(doc);
        Assert.True(LinkCheckParameters.TryParse(body, out var p, out _));
        Assert.Equal("anchors", p.Scope);
    }
}