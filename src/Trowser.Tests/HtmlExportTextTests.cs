using Xunit;

namespace Trowser.Tests;

public class HtmlExportTextTests
{
    [Fact]
    public void encode_strips_nul_and_html_encodes()
    {
        var encoded = HtmlExportText.Encode("before\u0000after<tag>");
        Assert.Equal(-1, encoded.IndexOf('\0'));
        Assert.Contains('\uFFFD', encoded);
        Assert.Contains("&lt;tag&gt;", encoded);
    }

    [Fact]
    public void prepare_document_removes_embedded_nul()
    {
        const string html = "<div>ok</div>\0<truncated>";
        var prepared = HtmlExportText.PrepareDocument(html);
        Assert.Equal("<div>ok</div>\uFFFD<truncated>", prepared);
    }

    [Fact]
    public void encode_preserves_newlines_for_break_replacement()
    {
        Assert.Equal("a\nb", HtmlExportText.Encode("a\nb"));
    }

    [Fact]
    public void plain_text_to_paragraph_html_keeps_single_newlines_as_breaks()
    {
        Assert.Equal("<p>line one<br>line two</p>", HtmlExportText.PlainTextToParagraphHtml("line one\nline two"));
    }

    [Fact]
    public void plain_text_to_paragraph_html_splits_on_blank_lines()
    {
        Assert.Equal("<p>first block</p><p>second block</p>",
            HtmlExportText.PlainTextToParagraphHtml("first block\n\nsecond block"));
    }

    [Fact]
    public void plain_text_to_paragraph_html_normalizes_crlf()
    {
        Assert.Equal("<p>a<br>b</p>", HtmlExportText.PlainTextToParagraphHtml("a\r\nb"));
    }
}
