using System.Windows;
using Microsoft.Web.WebView2.Wpf;
using Trowser.Help;

namespace Trowser;

public partial class MainWindow : IHelpTopicProvider
{
    /// <summary>Help topics for Trowser's own pages, keyed by the tab's display URL.</summary>
    private static readonly (string Prefix, string Topic)[] TrowserPageHelpTopics =
    {
        ("trowser://script-help", "script-console"),
        ("trowser://test-results", "script-console"),
        ("trowser://journal-report", "journal"),
        ("trowser://recording", "journal"),
        ("trowser://api-actions", "journal"),
        ("trowser://bookmark", "bookmark-moment"),
        ("trowser://ai-session", "ai-assistant"),
    };

    string? IHelpTopicProvider.ResolveHelpTopic(DependencyObject? focused)
    {
        // When the page has focus WPF often reports the window itself, not the WebView2 host.
        var inPage = focused == null || ReferenceEquals(focused, this)
                     || (focused is WebView2 web && web.IsDescendantOf(TabContentArea));
        if (!inPage)
            return null;

        // A page under test says nothing about which Trowser feature the user needs; Trowser's own pages do.
        var display = _automationContext?.ActiveTab?.DisplayUrlOverride;
        if (display != null)
        {
            foreach (var (prefix, topic) in TrowserPageHelpTopics)
            {
                if (display.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return topic;
            }
        }
        return HelpTopic.StartTopic;
    }

    /// <summary>Link clicked in the Help viewer that leaves Help: open it in a new Trowser tab (scope rules apply).</summary>
    internal void OpenHelpLink(string url)
    {
        Activate();
        _ = OpenWelcomeTargetInNewTabAsync(url);
    }

    /// <summary>Allow-listed Trowser page linked from Help (see <see cref="HelpViewer.TrowserPages"/>).</summary>
    internal void OpenTrowserPageFromHelp(string page)
    {
        Activate();
        if (page == "trowser://script-help")
            _ = OpenScriptHelpAsync();
    }
}
