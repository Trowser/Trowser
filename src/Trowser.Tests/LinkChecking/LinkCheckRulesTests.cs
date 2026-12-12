using System.Net;
using Trowser.LinkChecking;
using Xunit;

namespace Trowser.Tests.LinkChecking;

public sealed class LinkCheckRulesTests
{
    private static Uri Page() => new("https://example.test/app/page");

    [Theory]
    [InlineData("#section", FragmentKind.InPage)]
    [InlineData("#top", FragmentKind.Top)]
    [InlineData("#", FragmentKind.BareHash)]
    [InlineData("#/", FragmentKind.HashRoute)]
    [InlineData("#!/home", FragmentKind.HashRoute)]
    [InlineData("#:~:text=hello", FragmentKind.TextFragment)]
    [InlineData("/other", FragmentKind.None)]
    public void ClassifyFragment_recognizes_kinds(string original, FragmentKind expected)
    {
        var page = Page();
        var resolved = new Uri(page, original);
        var kind = LinkCheckRules.ClassifyFragment(original, page, resolved);
        Assert.Equal(expected, kind);
    }

    [Fact]
    public void ClassifyFragment_other_document_with_hash()
    {
        var page = Page();
        var resolved = new Uri("https://other.test/doc#id");
        Assert.Equal(FragmentKind.OtherDocument, LinkCheckRules.ClassifyFragment("https://other.test/doc#id", page, resolved));
    }

    [Theory]
    [InlineData(200, LinkStatus.Ok)]
    [InlineData(301, LinkStatus.Redirect)]
    [InlineData(404, LinkStatus.Broken)]
    [InlineData(410, LinkStatus.Broken)]
    [InlineData(401, LinkStatus.Inconclusive)]
    [InlineData(403, LinkStatus.Inconclusive)]
    [InlineData(429, LinkStatus.RateLimited)]
    [InlineData(500, LinkStatus.Broken)]
    public void ClassifyFinalHttpStatus_maps_codes(int code, LinkStatus expected) =>
        Assert.Equal(expected, LinkCheckRules.ClassifyFinalHttpStatus(code));

    [Fact]
    public void FragmentTargetExists_treats_top_as_valid_without_dom_node()
    {
        var targets = new HashSet<string>(StringComparer.Ordinal);
        Assert.True(LinkCheckRules.FragmentTargetExists("top", targets));
        Assert.False(LinkCheckRules.FragmentTargetExists("missing", targets));
    }

    [Fact]
    public void ClassifyInPageFragment_github_tab_fragments_are_uncertain_not_missing()
    {
        var targets = new HashSet<string>(StringComparer.Ordinal);
        Assert.Equal(LinkCheckRules.InPageFragmentVerdict.Uncertain,
            LinkCheckRules.ClassifyInPageFragment("readme-ov-file", targets));
        Assert.Equal(LinkCheckRules.InPageFragmentVerdict.Uncertain,
            LinkCheckRules.ClassifyInPageFragment("Apache-2.0-1-ov-file", targets));
    }

    [Fact]
    public void ClassifyInPageFragment_static_missing_id_is_hard_failure()
    {
        var targets = new HashSet<string>(StringComparer.Ordinal);
        Assert.Equal(LinkCheckRules.InPageFragmentVerdict.Missing,
            LinkCheckRules.ClassifyInPageFragment("definitely-missing-section", targets));
    }

    [Fact]
    public void FragmentTargetExists_matches_percent_encoded_and_user_content_ids()
    {
        var targets = new HashSet<string>(StringComparer.Ordinal) { "café", "user-content-install" };
        Assert.True(LinkCheckRules.FragmentTargetExists("caf%C3%A9", targets));
        Assert.True(LinkCheckRules.FragmentTargetExists("install", targets));
    }

    [Fact]
    public void ShouldSkipGetAfterHead_blocks_tracking_paths_on_405()
    {
        var uri = new Uri("https://developer.mozilla.org/pong/click?code=x");
        Assert.True(LinkCheckRules.ShouldSkipGetAfterHead(HttpStatusCode.MethodNotAllowed, uri));
        Assert.True(LinkCheckRules.ShouldSkipGetAfterHead(HttpStatusCode.NotFound, uri));
    }

    [Fact]
    public void IsHttpOnHttpsPage_detects_downgrade_links()
    {
        var page = new Uri("https://secure.test/");
        var link = new Uri("http://secure.test/path");
        Assert.True(LinkCheckRules.IsHttpOnHttpsPage(page, link));
        Assert.False(LinkCheckRules.IsHttpOnHttpsPage(page, new Uri("https://secure.test/path")));
    }

    [Fact]
    public void IsInformativeOnlyScheme_treats_ftp_as_informational() =>
        Assert.True(LinkCheckRules.IsInformativeOnlyScheme("ftp"));

    [Fact]
    public void IsOverlongUrl_uses_practical_limit()
    {
        Assert.False(LinkCheckRules.IsOverlongUrl(new string('a', 2000)));
        Assert.True(LinkCheckRules.IsOverlongUrl(new string('a', 2001)));
    }
}