using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Trowser;

/// <summary>
/// Text and document cleanup for "Show as HTML" and other NavigateToString exports.
/// Embedded NUL (common in base64-decoded binary snippets) truncates at the WebView2 boundary.
/// </summary>
internal static class HtmlExportText
{
    private static readonly Regex C0ControlsExceptNewlineTab =
        new(@"[\u0000-\u0008\u000B\u000C\u000E-\u001F]", RegexOptions.Compiled);

    /// <summary>HTML-encode after removing C0 control characters (keeps tab/LF/CR).</summary>
    public static string Encode(string? text)
    {
        if (string.IsNullOrEmpty(text))
            return "";
        var cleaned = C0ControlsExceptNewlineTab.Replace(text, "\uFFFD");
        return WebUtility.HtmlEncode(cleaned);
    }

    /// <summary>
    /// Plain chat text for HTML export: blank lines start new <c>&lt;p&gt;</c> blocks;
    /// single line breaks stay as <c>&lt;br&gt;</c> inside the paragraph.
    /// </summary>
    public static string PlainTextToParagraphHtml(string? text)
    {
        if (string.IsNullOrEmpty(text))
            return "";

        var normalized = text.Replace("\r\n", "\n").Replace('\r', '\n');
        var sb = new StringBuilder();
        foreach (var chunk in Regex.Split(normalized, @"\n\s*\n"))
        {
            if (string.IsNullOrWhiteSpace(chunk))
                continue;

            var lines = chunk.Split('\n');
            sb.Append("<p>");
            for (var i = 0; i < lines.Length; i++)
            {
                if (i > 0)
                    sb.Append("<br>");
                sb.Append(Encode(lines[i]));
            }
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    /// <summary>Last-chance cleanup before NavigateToString (NUL must not reach native code).</summary>
    public static string PrepareDocument(string html)
    {
        if (string.IsNullOrEmpty(html))
            return html;
        return html.IndexOf('\0') >= 0 ? html.Replace("\0", "\uFFFD") : html;
    }
}
