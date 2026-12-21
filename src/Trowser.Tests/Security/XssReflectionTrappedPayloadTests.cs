using Trowser.Security;
using Xunit;

namespace Trowser.Tests.Security;

public class XssReflectionTrappedPayloadTests
{
    [Theory]
    [InlineData("<p>a</p><!-- search: {0} -->", "html-comment", "<img src=x onerror=alert(1)>", false)]
    [InlineData("<p>a</p><!-- search: {0} -->", "html-comment", "--><img src=x onerror=alert(1)>", true)]
    [InlineData("<html><textarea name=q>{0}</textarea>", "rcdata-textarea", "<svg onload=alert(1)>", false)]
    [InlineData("<html><textarea name=q>{0}</textarea>", "rcdata-textarea", "</textarea><svg onload=alert(1)>", true)]
    [InlineData("<html><head><title>Results for {0}</title>", "rcdata-title", "<img src=x onerror=alert(1)>", false)]
    [InlineData("<html><style>.x{{content:'{0}'}}</style>", "rawtext-style", "</style><img src=x onerror=alert(1)>", true)]
    [InlineData("<html><script>var q = `{0}`;</script>", "javascript-template", "${alert(1)}", true)]
    [InlineData("<html><script>var q = `{0}`;</script>", "javascript-template", "<img src=x onerror=alert(1)>", false)]
    [InlineData("<html><script>var q = 1; {0}</script>", "script-block", "alert(1)", true)]
    [InlineData("<html><script>var q = 1; {0}</script>", "script-block", "<img src=x onerror=alert(1)>", false)]
    [InlineData("<html><script type=\"application/json\">{{\"q\":{0}}}</script>", "script-data-block", "alert(1)", false)]
    [InlineData("<html><script type=\"application/json\">{{\"q\":{0}}}</script>", "script-data-block", "</script><svg onload=alert(1)>", true)]
    [InlineData("<html><textarea>x</textarea><p>{0}</p>", "html-text", "<img src=x onerror=alert(1)>", true)]
    public void Text_only_contexts_need_the_closing_sequence(string page, string context, string payload, bool dangerous)
    {
        var body = string.Format(page, payload);
        var found = XssReflectionAnalyzer.DetermineReflectionContext(body, payload, "text/html");
        Assert.Equal(context, found);
        Assert.Equal(dangerous, XssReflectionAnalyzer.IsReflectionDangerous(payload, found, encoded: false));
    }

    [Fact]
    public void Comment_context_gets_comment_breakout_payloads()
    {
        var payloads = XssPayloadStrategy.SelectPayloads(new XssPayloadStrategy.CharSurvival
        {
            SurvivedAngleOpen = true, SurvivedAngleClose = true, ReflectionContext = "html-comment"
        }, "standard");
        Assert.All(payloads, p => Assert.StartsWith("-->", p));
    }

    [Fact]
    public void IsPayloadTrapped_alert_inside_img_src_url()
    {
        var snippet = "<img src=\"/resources/images/tracker.gif?searchTerms=alert(1)\">";
        Assert.True(XssReflectionAnalyzer.IsPayloadTrappedInNonExecutableHtmlSink(
            "alert(1)", "document.write", snippet));
    }

    [Fact]
    public void IsPayloadTrapped_false_when_onload_breakout_present()
    {
        var snippet = "<img src=\"/x\" onload=\"alert(1)\">";
        Assert.False(XssReflectionAnalyzer.IsPayloadTrappedInNonExecutableHtmlSink(
            "alert(1)", "document.write", snippet));
    }

    [Fact]
    public void SinkHitsLackExecutableContext_for_tracker_only_document_write()
    {
        var sinks = new InputTraceResult.SinkTrace
        {
            PayloadReachedSink = true,
            Hits =
            [
                new InputTraceResult.SinkHit
                {
                    Sink = "document.write",
                    ContainsPayload = true,
                    Snippet = "<img src=\"/t?searchTerms=alert(1)\">"
                }
            ]
        };

        Assert.True(XssReflectionAnalyzer.SinkHitsLackExecutablePayloadContext("alert(1)", sinks));
        Assert.False(XssBypassProbes.IsConfirmedXss(new InputTraceResult
        {
            Payload = "alert(1)",
            Injection = new InputTraceResult.InjectionTrace { SourceType = "url-query" },
            Sinks = sinks,
            Csp = new InputTraceResult.CspTrace { WouldBlock = false }
        }));
    }

    [Fact]
    public void IsBenignAbsoluteUrlAttributeWrite_filters_angular_href_echo()
    {
        Assert.True(XssReflectionAnalyzer.IsBenignAbsoluteUrlAttributeWrite(
            "setAttribute",
            "https://ginandjuice.shop/blog/?search=test&back=https://example.com/",
            "https://example.com/"));
    }
}
