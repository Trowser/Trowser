using Trowser.Automation;
using Xunit;

namespace Trowser.Tests;

public class MockVariantTests
{
    private static MockRule Rule(params MockVariant[] variants) => new()
    {
        UrlPattern = "*/item*", StatusCode = 200, Body = "default", Variants = [.. variants]
    };

    [Fact]
    public void First_matching_variant_wins_and_falls_back_to_rule_body()
    {
        var rule = Rule(
            new MockVariant { Match = @"id=1\b", Body = "one" },
            new MockVariant { Match = @"id=\d+'", Status = 500, Body = "SQL syntax error near '{{match}}'" });

        Assert.Equal((200, "one"), Pick(rule.Resolve("https://a.test/item?id=1", null)));
        Assert.Equal((500, "SQL syntax error near 'id=2''"), Pick(rule.Resolve("https://a.test/item?id=2%27", null)));
        Assert.Equal((200, "default"), Pick(rule.Resolve("https://a.test/item?id=3", null)));
    }

    [Fact]
    public void Template_renders_groups_product_and_html_encoded_echo()
    {
        var rule = Rule(
            new MockVariant { Match = @"\{\{(\d+)\*(\d+)\}\}", Body = "Hello {{product}}" },
            new MockVariant { Match = @"q=([^&\n]*)", Body = "<p>{{match:html}}</p>" });

        Assert.Equal("Hello 1554", rule.Resolve("https://a.test/item?name={{37*42}}", null).Body);
        Assert.Equal("<p>&lt;b&gt;</p>", rule.Resolve("https://a.test/item?q=%3Cb%3E", null).Body);
    }

    [Fact]
    public void Variant_matches_request_body_and_merges_headers()
    {
        var rule = Rule(new MockVariant
        {
            Match = "\nuser=admin", Body = "welcome", Headers = new() { ["Set-Cookie"] = "s=1" }
        });
        rule.Headers["Content-Type"] = "text/plain";

        var r = rule.Resolve("https://a.test/item", "user=admin&pw=x");
        Assert.Equal("welcome", r.Body);
        Assert.Equal("s=1", r.Headers["Set-Cookie"]);
        Assert.Equal("text/plain", r.Headers["Content-Type"]);
    }

    [Fact]
    public void Header_values_are_templates_and_form_bodies_are_decoded()
    {
        var rule = Rule(new MockVariant
        {
            Match = @"X-Trowser-Crlf:\s*(\w+)", Headers = new() { ["X-Trowser-Crlf"] = "{{1}}", ["Location"] = "/x{{match}}" }
        });

        var get = rule.Resolve("https://a.test/item?q=a%0d%0aX-Trowser-Crlf:%20abc123", null);
        Assert.Equal("abc123", get.Headers["X-Trowser-Crlf"]);

        var post = rule.Resolve("https://a.test/item", "msg=a%0d%0aX-Trowser-Crlf:%20def456&x=1");
        Assert.Equal("def456", post.Headers["X-Trowser-Crlf"]);

        var json = rule.Resolve("https://a.test/item", "{\"m\":\"X-Trowser-Crlf: j%41\"}");
        Assert.Equal("j", json.Headers["X-Trowser-Crlf"]);

        var split = Rule(new MockVariant { Match = @"v=([^&]*)", Headers = new() { ["X-Echo"] = "{{1}}" } })
            .Resolve("https://a.test/item?v=a%0d%0aSet-Cookie:%20x", null);
        Assert.Equal("aSet-Cookie: x", split.Headers["X-Echo"]);
    }

    private static (int, string?) Pick((int Status, string? Body, Dictionary<string, string> Headers) r) => (r.Status, r.Body);
}
