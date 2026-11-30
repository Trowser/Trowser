using System.IO;
using System.Net;
using System.Reflection;
using System.Text;
using Markdig;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Trowser.Help;

/// <summary>One Help topic parsed from <c>Help/topics/*.md</c> (YAML front matter + Markdown body).</summary>
internal sealed class HelpTopicDoc
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    public string Chapter { get; set; } = "";
    public int Order { get; set; }
    public string? Shortcut { get; set; }
    public List<string> Related { get; set; } = new();
    public string Markdown { get; set; } = "";
}

/// <summary>Builds the single Help page: table of contents plus every topic as an anchored section.</summary>
internal static class HelpBook
{
    public const string TopicResourcePrefix = "Trowser.Help.topics.";

    /// <summary>Chapter order in the table of contents. A topic's <c>chapter</c> must be one of these.</summary>
    public static readonly string[] Chapters = { "Start", "The Trowser window", "Panels", "Dialogs", "Concepts" };

    private static readonly MarkdownPipeline Pipeline = new MarkdownPipelineBuilder()
        .DisableHtml()
        .UsePipeTables()
        .UseEmphasisExtras()
        .Build();

    private static readonly IDeserializer FrontMatter = new DeserializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .Build();

    private static readonly Lazy<IReadOnlyList<HelpTopicDoc>> LazyTopics = new(LoadEmbeddedTopics);
    private static readonly Lazy<string> LazyPage = new(() => RenderPage(Topics));

    public static IReadOnlyList<HelpTopicDoc> Topics => LazyTopics.Value;
    public static string PageHtml => LazyPage.Value;

    public static bool Exists(string? id) =>
        id != null && Topics.Any(t => string.Equals(t.Id, id, StringComparison.Ordinal));

    public static HelpTopicDoc Parse(string text, string sourceName)
    {
        text = text.Replace("\r\n", "\n");
        if (!text.StartsWith("---\n", StringComparison.Ordinal))
            throw new FormatException($"{sourceName}: missing front matter");
        var end = text.IndexOf("\n---\n", 4, StringComparison.Ordinal);
        if (end < 0) throw new FormatException($"{sourceName}: unterminated front matter");

        var doc = FrontMatter.Deserialize<HelpTopicDoc>(text[4..end]) ?? new HelpTopicDoc();
        doc.Markdown = text[(end + 5)..].Trim();
        doc.Related ??= new();
        if (string.IsNullOrWhiteSpace(doc.Id) || string.IsNullOrWhiteSpace(doc.Title))
            throw new FormatException($"{sourceName}: id and title are required");
        if (!Chapters.Contains(doc.Chapter))
            throw new FormatException($"{sourceName}: unknown chapter '{doc.Chapter}'");
        return doc;
    }

    public static IReadOnlyList<HelpTopicDoc> Sort(IEnumerable<HelpTopicDoc> topics) =>
        topics.OrderBy(t => Array.IndexOf(Chapters, t.Chapter)).ThenBy(t => t.Order).ThenBy(t => t.Title).ToList();

    private static IReadOnlyList<HelpTopicDoc> LoadEmbeddedTopics()
    {
        var asm = Assembly.GetExecutingAssembly();
        var topics = new List<HelpTopicDoc>();
        foreach (var name in asm.GetManifestResourceNames())
        {
            if (!name.StartsWith(TopicResourcePrefix, StringComparison.Ordinal) || !name.EndsWith(".md", StringComparison.Ordinal))
                continue;
            using var stream = asm.GetManifestResourceStream(name)!;
            using var reader = new StreamReader(stream, Encoding.UTF8);
            topics.Add(Parse(reader.ReadToEnd(), name));
        }
        return Sort(topics);
    }

    public static string RenderPage(IReadOnlyList<HelpTopicDoc> topics)
    {
        var titles = topics.ToDictionary(t => t.Id, t => t.Title, StringComparer.Ordinal);
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
          .Append("<title>Trowser Help</title><link rel=\"stylesheet\" href=\"help.css\"></head><body>");

        sb.Append("<nav id=\"toc\"><div id=\"toolbar\">")
          .Append("<button id=\"back\" title=\"Back (Alt+Left)\">&#x2190;</button>")
          .Append("<button id=\"forward\" title=\"Forward (Alt+Right)\">&#x2192;</button>")
          .Append("<button id=\"home\" title=\"Start page\">&#x2302;</button>")
          .Append("<input id=\"filter\" type=\"search\" placeholder=\"Filter topics\" aria-label=\"Filter topics\">")
          .Append("</div><div id=\"toc-list\">");
        foreach (var chapter in Chapters)
        {
            var inChapter = topics.Where(t => t.Chapter == chapter).ToList();
            if (inChapter.Count == 0) continue;
            sb.Append("<div class=\"chapter\"><h3>").Append(Enc(chapter)).Append("</h3>");
            foreach (var t in inChapter)
                sb.Append("<a href=\"#").Append(Enc(t.Id)).Append("\" data-id=\"").Append(Enc(t.Id)).Append("\">")
                  .Append(Enc(t.Title)).Append("</a>");
            sb.Append("</div>");
        }
        sb.Append("</div></nav><main id=\"content\">");

        foreach (var t in topics)
        {
            sb.Append("<section class=\"topic\" id=\"").Append(Enc(t.Id)).Append("\">")
              .Append("<div class=\"crumb\">").Append(Enc(t.Chapter)).Append("</div><h2>").Append(Enc(t.Title));
            if (!string.IsNullOrWhiteSpace(t.Shortcut))
                sb.Append(" <kbd>").Append(Enc(t.Shortcut)).Append("</kbd>");
            sb.Append("</h2>").Append(Markdig.Markdown.ToHtml(t.Markdown, Pipeline));
            var related = t.Related.Where(titles.ContainsKey).ToList();
            if (related.Count > 0)
            {
                sb.Append("<p class=\"related\">Related: ");
                sb.Append(string.Join(" &middot; ", related.Select(r => $"<a href=\"#{Enc(r)}\">{Enc(titles[r])}</a>")));
                sb.Append("</p>");
            }
            sb.Append("</section>");
        }

        sb.Append("</main><script src=\"help.js\"></script></body></html>");
        return sb.ToString();
    }

    private static string Enc(string s) => WebUtility.HtmlEncode(s);
}
