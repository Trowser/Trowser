using Trowser.Automation;
using Trowser.Laws;
using Xunit;

namespace Trowser.Tests.Laws;

public class LawPathMatchTests
{
    [Fact]
    public void PagePathGlob_matches_query()
    {
        Assert.True(LawPathMatch.PagePathMatches("/cart*", "https://shop.example.com/cart?x=1"));
        Assert.False(LawPathMatch.PagePathMatches("/checkout*", "https://shop.example.com/cart"));
    }

    [Fact]
    public void PagePath_literal_does_not_substring_match_other_paths()
    {
        Assert.True(LawPathMatch.PagePathMatches("/sweets", "https://sweetshop.netlify.app/sweets"));
        Assert.True(LawPathMatch.PagePathMatches("/rows", "https://sweetshop.netlify.app/rows?v=good"));
        Assert.False(LawPathMatch.PagePathMatches("/sweets", "https://sweetshop.netlify.app/about"));
        Assert.False(LawPathMatch.PagePathMatches("/sweets", "https://sweetshop.netlify.app/basket"));
    }

    [Fact]
    public void HostMatch_is_exact_not_substring()
    {
        Assert.True(LawPathMatch.HostMatches("shop.netlify.app", "shop.netlify.app"));
        Assert.False(LawPathMatch.HostMatches("shop.netlify.app", "evilshop.netlify.app"));
    }

    [Fact]
    public void HostMatch_bare_domain_includes_subdomains()
    {
        Assert.True(LawPathMatch.HostMatches("spaceducking.com", "www.spaceducking.com"));
        Assert.True(LawPathMatch.HostMatches("spaceducking.com", "spaceducking.com"));
        Assert.False(LawPathMatch.HostMatches("spaceducking.com", "notspaceducking.com"));
    }

    [Fact]
    public void ResponsePattern_matches_method_and_path()
    {
        var entry = new NetworkEntry
        {
            Method = "GET",
            Url = "https://api.example.com/api/cart/items",
            StatusCode = 200
        };
        Assert.True(LawPathMatch.ResponseMatches("GET /api/cart*", entry));
        Assert.False(LawPathMatch.ResponseMatches("POST /api/cart*", entry));
    }

    [Theory]
    [InlineData("GET /api/products", true)]
    [InlineData("GET /api/products?page=*", true)]
    [InlineData("GET /api/products?page=3", false)]
    [InlineData("GET /api/product", false)]
    public void ResponsePattern_without_query_matches_requests_with_a_query_string(string pattern, bool expected)
    {
        var entry = new NetworkEntry { Method = "GET", Url = "https://shop.example.com/api/products?page=2", StatusCode = 200 };
        Assert.Equal(expected, LawPathMatch.ResponseMatches(pattern, entry));
    }

    [Theory]
    [InlineData("https://conduit.example/api/articles", true)]
    [InlineData("https://conduit.example/api/articles/", true)]
    [InlineData("https://conduit.example/api/articles?limit=10", true)]
    [InlineData("https://conduit.example/api/articles/how-to-train/comments", false)]
    [InlineData("https://conduit.example/api/articles/feed", false)]
    public void Literal_response_path_names_one_endpoint_not_its_sub_paths(string url, bool expected)
    {
        var entry = new NetworkEntry { Method = "GET", Url = url, StatusCode = 200 };
        Assert.Equal(expected, LawPathMatch.ResponseMatches("GET /api/articles", entry));
    }

    [Fact]
    public void Literal_page_path_does_not_cover_sub_pages_but_a_glob_does()
    {
        Assert.True(LawPathMatch.PagePathMatches("/shop", "https://s.example/shop/"));
        Assert.False(LawPathMatch.PagePathMatches("/shop", "https://s.example/shop/5.html"));
        Assert.True(LawPathMatch.PagePathMatches("/shop/*", "https://s.example/shop/5.html"));
        Assert.True(LawPathMatch.PagePathMatches("/", "https://s.example/"));
        Assert.False(LawPathMatch.PagePathMatches("/", "https://s.example/shop"));
    }
}
