using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using Trowser.Help;
using Xunit;

namespace Trowser.Tests;

public class HelpTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Trowser.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static HashSet<string> TopicIds() => HelpBook.Topics.Select(t => t.Id).ToHashSet(StringComparer.Ordinal);

    // Windows that are overlays or generic prompts: F1 falls back to their owner's topic or the start page.
    private static readonly HashSet<string> WindowsWithoutTopic = new(StringComparer.Ordinal)
    {
        "MainWindow", "AboutDialog", "PromptDialog", "MessageOverlay", "MessageBrowserOverlay",
        "PointerOverlayWindow", "SnipOverlayWindow", "HelpViewerWindow"
    };

    [Fact]
    public void embedded_topics_have_unique_ids_and_a_start_page()
    {
        var ids = HelpBook.Topics.Select(t => t.Id).ToList();
        Assert.Contains(HelpTopic.StartTopic, ids);
        Assert.Equal(ids.Count, ids.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void every_topic_says_how_to_use_it()
    {
        var missing = HelpBook.Topics
            .Where(t => t.Id != HelpTopic.StartTopic && !t.Markdown.Contains("### How to use it", StringComparison.Ordinal))
            .Select(t => t.Id)
            .ToList();
        Assert.True(missing.Count == 0, "Topics without '### How to use it': " + string.Join(", ", missing));
    }

    [Fact]
    public void related_and_internal_links_point_to_existing_topics()
    {
        var ids = TopicIds();
        var broken = new List<string>();
        foreach (var t in HelpBook.Topics)
        {
            broken.AddRange(t.Related.Where(r => !ids.Contains(r)).Select(r => $"{t.Id} related: {r}"));
            broken.AddRange(Regex.Matches(t.Markdown, @"\]\(#(?<id>[^)]+)\)")
                .Select(m => m.Groups["id"].Value)
                .Where(id => !ids.Contains(id))
                .Select(id => $"{t.Id} link: #{id}"));
            broken.AddRange(Regex.Matches(t.Markdown, @"\]\((?<url>trowser://[^)]+)\)")
                .Select(m => m.Groups["url"].Value)
                .Where(url => !HelpViewer.TrowserPages.Contains(url))
                .Select(url => $"{t.Id} link not allowed in Help: {url}"));
        }
        Assert.True(broken.Count == 0, string.Join("\n", broken));
    }

    [Fact]
    public void raw_html_in_a_topic_is_not_rendered()
    {
        var doc = HelpBook.Parse("---\nid: x\ntitle: X <b>\nchapter: Concepts\n---\n### How to use it\n<script>alert(1)</script>", "test");
        var html = HelpBook.RenderPage(new[] { doc });
        Assert.DoesNotContain("<script>alert", html, StringComparison.Ordinal);
        Assert.DoesNotContain("X <b>", html, StringComparison.Ordinal);
    }

    [Fact]
    public void every_window_has_a_help_topic()
    {
        var src = Path.Combine(RepoRoot(), "src", "Trowser");
        var missing = new List<string>();
        foreach (var file in Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}")) continue;
            var text = File.ReadAllText(file);
            foreach (Match m in Regex.Matches(text, @"class\s+(?<name>\w+)\s*:\s*Window\b"))
            {
                var name = m.Groups["name"].Value;
                if (WindowsWithoutTopic.Contains(name)) continue;
                // The constructor follows the class declaration; the tag must appear in this class's constructor.
                var ctor = Regex.Match(text[m.Index..], $@"\b{name}\s*\([^)]*\)\s*\{{(?<body>(?:[^{{}}]|\{{[^{{}}]*\}})*)");
                if (!ctor.Success || !ctor.Groups["body"].Value.Contains("HelpTopic.SetId(this,", StringComparison.Ordinal))
                    missing.Add($"{Path.GetFileName(file)}: {name}");
            }
        }
        Assert.True(missing.Count == 0, "Windows without HelpTopic.SetId(this, ...): " + string.Join(", ", missing));
    }

    [Fact]
    public void every_topic_id_used_in_the_ui_exists()
    {
        var ids = TopicIds();
        var src = Path.Combine(RepoRoot(), "src", "Trowser");
        var used = new List<(string File, string Id)>();
        foreach (var file in Directory.EnumerateFiles(src, "*.*", SearchOption.AllDirectories)
                     .Where(f => f.EndsWith(".cs", StringComparison.Ordinal) || f.EndsWith(".xaml", StringComparison.Ordinal))
                     .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}")))
        {
            var text = File.ReadAllText(file);
            var patterns = new[]
            {
                @"HelpTopic\.SetId\([^,]+,\s*""(?<id>[^""]+)""\)",
                @"help:HelpTopic\.Id=""(?<id>[^""]+)""",
                @"WithHelpTopic\(.*,\s*""(?<id>[^""]+)""\)",
                @"\(""trowser://[^""]+"",\s*""(?<id>[^""]+)""\)",
            };
            foreach (var p in patterns)
                used.AddRange(Regex.Matches(text, p).Select(m => (Path.GetFileName(file), m.Groups["id"].Value)));
        }

        Assert.NotEmpty(used);
        var unknown = used.Where(u => !ids.Contains(u.Id)).Select(u => $"{u.File}: {u.Id}").ToList();
        Assert.True(unknown.Count == 0, "Unknown help topics: " + string.Join(", ", unknown));
    }

    [Fact]
    public void resolver_picks_nearest_tag_then_tab_then_window_then_start()
    {
        RunSta(() =>
        {
            var inner = new TextBox();
            var tagged = new StackPanel();
            HelpTopic.SetId(tagged, "journal");
            tagged.Children.Add(new Border { Child = inner });
            Assert.Equal("journal", HelpTopicResolver.Resolve(inner, null));

            var inTab = new TextBox();
            var tab = new TabItem { Content = inTab };
            HelpTopic.SetId(tab, "request-editor-fuzz");
            var tabs = new TabControl();
            tabs.Items.Add(tab);
            Assert.Equal("request-editor-fuzz", HelpTopicResolver.Resolve(inTab, null));

            var dialog = new Window();
            HelpTopic.SetId(dialog, "settings");
            Assert.Equal("settings", HelpTopicResolver.Resolve(new TextBox(), dialog));

            Assert.Equal(HelpTopic.StartTopic, HelpTopicResolver.Resolve(new TextBox(), new Window()));
        });
    }

    private static void RunSta(Action action)
    {
        Exception? error = null;
        var thread = new Thread(() =>
        {
            try { action(); }
            catch (Exception ex) { error = ex; }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (error != null) throw new Xunit.Sdk.XunitException(error.ToString());
    }
}
