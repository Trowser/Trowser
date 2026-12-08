using System.Text.Json;
using Trowser.Api;
using Trowser.Layout;
using Xunit;

namespace Trowser.Tests;

public class LayoutPassesTests
{
    [Fact]
    public void Default_is_current_only()
    {
        var plan = LayoutPasses.Parse(null);
        Assert.Equal(["current"], plan.Passes.Select(p => p.Name));
        Assert.True(plan.CurrentRequested);
        Assert.False(plan.Breakpoints);
    }

    [Fact]
    public void Current_runs_first_as_silent_baseline_when_not_requested()
    {
        var plan = LayoutPasses.Parse(["textOnly", "SmallPhone"]);
        Assert.Equal(["current", "SmallPhone", "textOnly"], plan.Passes.Select(p => p.Name));
        Assert.False(plan.CurrentRequested);
    }

    [Fact]
    public void Passes_run_in_canonical_order_and_duplicates_drop()
    {
        var plan = LayoutPasses.Parse(["rtl", "spacing", "zoom", "SmallPhone", "BigDesktop", "current", "reflow", "realZoom"]);
        Assert.Equal(["current", "BigDesktop", "SmallPhone", "zoom", "realZoom", "spacing", "rtl"], plan.Passes.Select(p => p.Name));
    }

    [Fact]
    public void Aliases_expand()
    {
        var plan = LayoutPasses.Parse(["quicktest"]);
        Assert.True(plan.Breakpoints);
        Assert.Contains(plan.Passes, p => p.Kind == LayoutPassKind.TextOnly);
        Assert.Contains(plan.Passes, p => p.Name == "SmallPhone");

        var wcag = LayoutPasses.Parse(["wcag"]);
        Assert.Equal(["current", "reflow", "zoom", "textOnly", "spacing"], wcag.Passes.Select(p => p.Name));
    }

    [Theory]
    [InlineData("1280x800", 1280, 800)]
    [InlineData("small-phone", 320, 568)]
    [InlineData("TEXTONLY", 0, 0)]
    public void Names_are_case_and_separator_insensitive(string name, int w, int h)
    {
        var pass = LayoutPasses.Parse([name]).Passes.Last();
        Assert.Equal(w, pass.Width);
        Assert.Equal(h, pass.Height);
    }

    [Fact]
    public void Unknown_passes_are_rejected_with_their_names()
    {
        var ex = Assert.Throws<ArgumentException>(() => LayoutPasses.Parse(["current", "textonlyy", "50x50"]));
        Assert.Contains("textonlyy", ex.Message);
        Assert.Contains("50x50", ex.Message);
        Assert.Contains("Valid:", ex.Message);
    }

    [Fact]
    public void Breakpoint_edges_sit_just_below_layout_switches()
    {
        var edges = LayoutPasses.SelectBreakpointEdges([768, 768, 1024], [599], []);
        Assert.Equal([1023, 767, 599], edges);
    }

    [Fact]
    public void Breakpoint_edges_rank_by_use_skip_tested_widths_and_cap()
    {
        var edges = LayoutPasses.SelectBreakpointEdges(
            [400, 500, 600, 700, 800, 800, 900, 1200, 4000, 100], [], [1068, 700]);
        Assert.Equal(4, edges.Count);
        Assert.Contains(799, edges);
        Assert.DoesNotContain(699, edges);
        Assert.DoesNotContain(3999, edges);
        Assert.DoesNotContain(99, edges);
    }
}

public class LayoutRulesTests
{
    private static readonly LayoutPass Current = new("current", LayoutPassKind.Current);
    private static readonly LayoutPass TextOnly = new("textOnly", LayoutPassKind.TextOnly);
    private static readonly LayoutPass Pseudo = new("pseudo", LayoutPassKind.Pseudo);
    private static readonly LayoutPass Phone = new("SmallPhone", LayoutPassKind.Viewport, 320, 568);

    private static LayoutRawIssue Issue(string json) =>
        LayoutRawJson.Parse<LayoutRawMeasure>($$"""{"issues":[{{json}}]}""").Issues[0];

    private static LayoutFinding Finding(string json, LayoutPass? pass = null) =>
        LayoutRules.FromIssue(Issue(json), pass ?? Current)!;

    [Fact]
    public void Measure_json_parses_nested_nodes_and_null_ref()
    {
        var m = LayoutRawJson.Parse<LayoutRawMeasure>("""
            {"url":"https://trowser-regression.test/","viewportW":1280,"viewportH":720,"controlsTested":3,"textNodes":40,
             "issues":[{"kind":"click-blocked","id":7,"sel":"#buy","tpl":"button","tag":"button","text":"Buy","control":true,"ref":null,
                        "blocker":{"id":8,"sel":"div.shield","tag":"div","text":"","position":"absolute","invisible":true,"pointerEvents":"auto"}}],
             "warnings":["w"]}
            """);
        Assert.Equal(1280, m.ViewportW);
        var i = Assert.Single(m.Issues);
        Assert.Null(i.Ref);
        Assert.Equal("div.shield", i.Blocker!.Sel);
        Assert.True(i.Blocker.Invisible);
        Assert.Equal(["w"], m.Warnings);
    }

    [Fact]
    public void Unknown_kinds_are_ignored()
    {
        Assert.Null(LayoutRules.FromIssue(Issue("""{"kind":"future-thing","id":1,"sel":"p"}"""), Current));
    }

    [Fact]
    public void Blocked_controls_are_high()
    {
        var covered = Finding("""{"kind":"covered","id":1,"sel":"#a","text":"Pay","control":true,"blocker":{"id":2,"sel":"header","position":"sticky"},"chrome":true}""");
        Assert.Equal(LayoutFindingKind.Covered, covered.Kind);
        Assert.Equal(LayoutSeverity.High, covered.Severity);
        Assert.Contains("sticky", covered.Description);
        Assert.Equal("header", covered.Related);

        var blocked = Finding("""{"kind":"click-blocked","id":1,"sel":"#a","text":"Pay","control":true,"blocker":{"id":2,"sel":"div.layer","invisible":true}}""");
        Assert.Equal(LayoutFindingKind.ClickBlocked, blocked.Kind);
        Assert.Equal(LayoutSeverity.High, blocked.Severity);
    }

    [Fact]
    public void Clipped_alert_text_is_high_and_ordinary_text_medium()
    {
        var plain = Finding("""{"kind":"clipped","id":1,"sel":"p","text":"Hello","mode":"sliced","axis":"x","cutPx":20,"sizePx":80,"self":true}""");
        Assert.Equal(LayoutSeverity.Medium, plain.Severity);
        Assert.Equal(LayoutConfidence.High, plain.Confidence);
        Assert.Equal(20, plain.Pixels);

        var alert = Finding("""{"kind":"clipped","id":1,"sel":"p","text":"Card declined","alert":true,"mode":"sliced","axis":"y","cutPx":6,"sizePx":20,"clipper":{"id":3,"sel":"div.msg"}}""");
        Assert.Equal(LayoutSeverity.High, alert.Severity);
        Assert.Equal("div.msg", alert.Related);
    }

    [Fact]
    public void Sideways_below_8px_is_low()
    {
        Assert.Equal(LayoutSeverity.Low, Finding("""{"kind":"sideways","id":4,"sel":"img","overflowPx":3,"pageOverflowPx":3}""").Severity);
        Assert.Equal(LayoutSeverity.Medium, Finding("""{"kind":"sideways","id":4,"sel":"img","overflowPx":30,"pageOverflowPx":30}""").Severity);
    }

    [Fact]
    public void Scroll_lock_severity_depends_on_what_it_hides()
    {
        Assert.Equal(LayoutSeverity.High, Finding("""{"kind":"scroll-locked","id":0,"sel":"html","reason":"root-overflow-hidden","contentPx":3000,"viewportPx":800,"count":2,"examples":["Buy"]}""").Severity);
        Assert.Equal(LayoutSeverity.Medium, Finding("""{"kind":"scroll-locked","id":0,"sel":"html","reason":"body-fixed","contentPx":3000,"viewportPx":800,"count":0}""").Severity);
        Assert.Equal(LayoutSeverity.Info, Finding("""{"kind":"scroll-locked","id":0,"sel":"html","reason":"root-overflow-hidden","contentPx":3000,"viewportPx":800,"count":2,"explained":true}""").Severity);
    }

    [Fact]
    public void Overlays_consent_is_info_invisible_is_high()
    {
        Assert.Equal(LayoutSeverity.Info, Finding("""{"kind":"overlay","id":5,"sel":"#cmp","overlayKind":"consent","coverage":0.6,"suppressed":12}""").Severity);
        Assert.Equal(LayoutSeverity.Info, Finding("""{"kind":"overlay","id":5,"sel":"dialog","overlayKind":"modal","coverage":0.4}""").Severity);
        Assert.Equal(LayoutSeverity.High, Finding("""{"kind":"overlay","id":5,"sel":"div.shield","overlayKind":"invisible","coverage":1,"suppressed":9}""").Severity);
    }

    [Fact]
    public void Wcag_follows_the_pass()
    {
        var json = """{"kind":"clipped","id":1,"sel":"p","text":"x","mode":"sliced","axis":"y","cutPx":9,"sizePx":30,"self":true}""";
        Assert.Empty(Finding(json, Current).Wcag);
        Assert.Equal(["1.4.4"], Finding(json, TextOnly).Wcag);
        Assert.Equal(["1.4.10"], Finding(json, Phone).Wcag);
        Assert.Equal(["2.4.7"], Finding("""{"kind":"hidden-focusable","id":2,"sel":"a.skip","count":1}""", Phone).Wcag);
    }

    [Fact]
    public void Same_problem_in_several_passes_merges()
    {
        var json = """{"kind":"clipped","id":1,"sel":"p","text":"x","mode":"sliced","axis":"x","cutPx":9,"sizePx":30,"self":true}""";
        var merged = LayoutRules.Merge([Finding(json, Phone), Finding(json, TextOnly)], ["current", "SmallPhone", "textOnly"]);
        var f = Assert.Single(merged);
        Assert.Equal(["SmallPhone", "textOnly"], f.Passes);
        Assert.Equal("SmallPhone", f.FirstPass);
        Assert.False(f.PresentAtCurrent);
        Assert.Equal(["1.4.10", "1.4.4"], f.Wcag);
    }

    [Fact]
    public void Clipped_and_lost_for_the_same_element_merge()
    {
        var clipped = Finding("""{"kind":"clipped","id":1,"sel":"p","text":"x","mode":"sliced","axis":"y","cutPx":9,"sizePx":30,"self":true}""", TextOnly);
        var lost = Finding("""{"kind":"lost","id":1,"sel":"p","text":"x"}""", new LayoutPass("spacing", LayoutPassKind.Spacing));
        var f = Assert.Single(LayoutRules.Merge([clipped, lost], ["current", "textOnly", "spacing"]));
        Assert.Equal(LayoutFindingKind.Clipped, f.Kind);
        Assert.Equal(["textOnly", "spacing"], f.Passes);
    }

    [Fact]
    public void Findings_only_in_speculative_passes_drop_to_low()
    {
        var json = """{"kind":"collision","id":1,"sel":"p","text":"x","other":{"id":2,"sel":"span"},"ratio":0.5}""";
        var f = Assert.Single(LayoutRules.Merge([Finding(json, Pseudo)], ["current", "pseudo"]));
        Assert.Equal(LayoutSeverity.Low, f.Severity);

        var both = Assert.Single(LayoutRules.Merge([Finding(json, TextOnly), Finding(json, Pseudo)], ["current", "textOnly", "pseudo"]));
        Assert.Equal(LayoutSeverity.Medium, both.Severity);
    }

    [Fact]
    public void Silent_baseline_is_hidden_but_marks_present_at_current()
    {
        var json = """{"kind":"sideways","id":4,"sel":"img","overflowPx":30,"pageOverflowPx":30}""";
        var silent = new HashSet<string> { "current" };
        var onlyBaseline = LayoutRules.Merge([Finding(json, Current)], ["current", "textOnly"], silent);
        Assert.Empty(onlyBaseline);

        var f = Assert.Single(LayoutRules.Merge([Finding(json, Current), Finding(json, TextOnly)], ["current", "textOnly"], silent));
        Assert.Equal(["textOnly"], f.Passes);
        Assert.True(f.PresentAtCurrent);
    }

    [Fact]
    public void Text_cut_by_the_same_container_groups()
    {
        var order = new List<string> { "current", "textOnly", "spacing" };
        var a = Finding("""{"kind":"lost","id":1,"sel":"li:nth-of-type(1) > a","tpl":"li > a","text":"Home","clipper":{"id":9,"sel":"nav"}}""", TextOnly);
        var b = Finding("""{"kind":"lost","id":2,"sel":"li:nth-of-type(2) > a","tpl":"li > a","text":"News","clipper":{"id":9,"sel":"nav"}}""", new LayoutPass("spacing", LayoutPassKind.Spacing));
        var grouped = LayoutRules.Group(LayoutRules.Merge([a, b], order), order);
        var f = Assert.Single(grouped);
        Assert.Equal(2, f.Count);
        Assert.Equal(["textOnly", "spacing"], f.Passes);
        Assert.Contains("1 other element", f.Description);
    }

    [Fact]
    public void Items_clipped_by_their_own_list_items_group()
    {
        var order = new List<string> { "current", "textOnly" };
        var a = Finding("""{"kind":"clipped","id":1,"sel":"ul > li:nth-of-type(1) > a","control":true,"text":"News","mode":"sliced","axis":"y","cutPx":10,"sizePx":50,"clipper":{"id":5,"sel":"ul > li:nth-of-type(1)"}}""", TextOnly);
        var b = Finding("""{"kind":"clipped","id":2,"sel":"ul > li:nth-of-type(2) > a","control":true,"text":"Sport","mode":"sliced","axis":"y","cutPx":8,"sizePx":50,"clipper":{"id":6,"sel":"ul > li:nth-of-type(2)"}}""", TextOnly);
        var f = Assert.Single(LayoutRules.Group(LayoutRules.Merge([a, b], order), order));
        Assert.Equal(2, f.Count);
    }

    [Fact]
    public void Controls_under_different_blockers_stay_separate()
    {
        var order = new List<string> { "current" };
        var a = Finding("""{"kind":"covered","id":1,"sel":"#a","control":true,"blocker":{"id":5,"sel":"div.w:nth-of-type(1) > div.c"}}""");
        var b = Finding("""{"kind":"covered","id":2,"sel":"#b","control":true,"blocker":{"id":6,"sel":"div.w:nth-of-type(2) > div.c"}}""");
        Assert.Equal(2, LayoutRules.Group(LayoutRules.Merge([a, b], order), order).Count);
    }

    [Fact]
    public void Sideways_culprits_in_the_same_passes_group()
    {
        var order = new List<string> { "current", "textOnly" };
        var a = Finding("""{"kind":"sideways","id":1,"sel":"a.signup","overflowPx":300,"pageOverflowPx":382}""", TextOnly);
        var b = Finding("""{"kind":"sideways","id":2,"sel":"nav","overflowPx":100,"pageOverflowPx":382}""", TextOnly);
        var c = Finding("""{"kind":"sideways","id":3,"sel":"table","overflowPx":40,"pageOverflowPx":40}""", Current);
        var grouped = LayoutRules.Group(LayoutRules.Merge([a, b, c], order), order);
        Assert.Equal(2, grouped.Count);
        Assert.Contains(grouped, f => f.Count == 2 && f.Description.Contains("also sticks out", StringComparison.Ordinal));
    }

    [Fact]
    public void Page_level_findings_never_group()
    {
        var order = new List<string> { "current" };
        var a = Finding("""{"kind":"zoom-blocked","id":0,"sel":"meta[name=viewport]","tpl":"meta","reason":"user-scalable=no"}""");
        var b = Finding("""{"kind":"scroll-locked","id":0,"sel":"html","tpl":"html","reason":"body-fixed","contentPx":2000,"viewportPx":800}""");
        Assert.Equal(2, LayoutRules.Group(LayoutRules.Merge([a, b], order), order).Count);
    }

    [Fact]
    public void Sort_puts_high_first()
    {
        var order = new List<string> { "current" };
        var low = Finding("""{"kind":"sideways","id":1,"sel":"img","overflowPx":3,"pageOverflowPx":3}""");
        var high = Finding("""{"kind":"click-blocked","id":2,"sel":"#a","control":true,"blocker":{"id":3,"sel":"div"}}""");
        var sorted = LayoutRules.Sort([low, high], order);
        Assert.Equal(LayoutSeverity.High, sorted[0].Severity);
    }

    [Fact]
    public void Summary_counts_by_severity_and_mentions_failures()
    {
        var findings = new List<LayoutFinding> { Finding("""{"kind":"click-blocked","id":2,"sel":"#a","blocker":{"id":3,"sel":"div"}}""") };
        var passes = new List<LayoutPassResult>
        {
            new() { Name = "current" },
            new() { Name = "SmallPhone", Status = "failed", Error = "x" }
        };
        var s = LayoutRules.Summary(findings, passes, warnings: 2);
        Assert.Equal("Layout: 1 High in the current pass. 1 pass failed. 2 warnings.", s);
        Assert.Equal("Layout: no problems found in the current pass.", LayoutRules.Summary([], [new() { Name = "current" }], 0));
    }

    [Fact]
    public void Clean_flags()
    {
        var low = Finding("""{"kind":"sideways","id":1,"sel":"img","overflowPx":3,"pageOverflowPx":3}""");
        var result = new LayoutResult { Findings = [low] };
        Assert.False(result.IsClean);
        Assert.True(result.IsCleanIgnoringLow);
    }

    [Fact]
    public void Html_report_encodes_page_text()
    {
        var f = Finding("""{"kind":"clipped","id":1,"sel":"p.<x>","text":"<img src=x onerror=alert(1)>","mode":"sliced","axis":"x","cutPx":9,"sizePx":30,"self":true}""");
        var html = new LayoutResult { Findings = [f], Summary = "s", Warnings = ["<b>w</b>"] }.FormatHtml();
        Assert.DoesNotContain("<img", html);
        Assert.DoesNotContain("<b>w", html);
        Assert.Contains("&lt;img", html);
    }

    [Fact]
    public void Page_library_is_embedded()
    {
        var names = typeof(LayoutResult).Assembly.GetManifestResourceNames();
        Assert.Contains("Trowser.Layout.layout-audit.js", names);
    }
}

public class LayoutOptionsParserTests
{
    private static LayoutOptions Parse(string json) =>
        LayoutOptionsParser.FromJsonBody(new JsonBody(JsonDocument.Parse(json)), "C:\\shots", null);

    [Fact]
    public void Defaults()
    {
        var o = Parse("{}");
        Assert.Equal(["current"], o.Passes);
        Assert.Equal(2, o.ScrollScreens);
        Assert.True(o.HitTest);
        Assert.True(o.FocusCheck);
        Assert.False(o.Evidence);
        Assert.Null(o.EvidenceDirectory);
    }

    [Fact]
    public void Passes_accept_array_string_and_single_pass()
    {
        Assert.Equal(["zoom", "textOnly"], Parse("""{"passes":["zoom","textOnly"]}""").Passes);
        Assert.Equal(["zoom", "textOnly"], Parse("""{"passes":"zoom, textOnly"}""").Passes);
        Assert.Equal(["rtl"], Parse("""{"pass":"rtl"}""").Passes);
    }

    [Fact]
    public void Evidence_uses_screenshot_directory()
    {
        var o = Parse("""{"evidence":true,"maxEvidence":3}""");
        Assert.Equal("C:\\shots", o.EvidenceDirectory);
        Assert.Equal(3, o.MaxEvidence);
    }

    [Theory]
    [InlineData("""{"passes":["nope"]}""", "nope")]
    [InlineData("""{"pases":["zoom"]}""", "pases")]
    [InlineData("""{"scrollScreens":99}""", "scrollScreens")]
    [InlineData("""{"maxEvidence":0}""", "maxEvidence")]
    [InlineData("""{"passes":[1]}""", "passes")]
    public void Bad_input_is_a_400(string json, string mentioned)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => Parse(json));
        Assert.Contains(mentioned, ex.Message);
    }

    [Fact]
    public void Routing_fields_are_allowed()
    {
        Assert.Equal(["current"], Parse("""{"tabIndex":0,"urlMatch":"x","verbose":true}""").Passes);
    }
}
