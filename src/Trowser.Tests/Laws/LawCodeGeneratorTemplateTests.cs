using Trowser.Laws;
using Trowser.Recording;
using Xunit;

namespace Trowser.Tests.Laws;

public class LawCodeGeneratorTemplateTests
{
    private static readonly Uri PageUrl = new("https://trowser-regression.test/cart/view");

    private static ContextMenuElementInfo Element(string selector = "#total", string text = "42.00") =>
        new() { Selector = selector, Tag = "span", Text = text };

    private static LawTemplateOptions Options(string? selector = null, string? click = null) => new()
    {
        Selector = selector,
        Min = 1,
        Max = 99.5,
        Format = LawTemplateFormat.Money,
        ClickSelector = click
    };

    public static IEnumerable<object[]> AllKinds() =>
        Enum.GetValues<LawTemplateKind>().Select(k => new object[] { k });

    [Theory]
    [MemberData(nameof(AllKinds))]
    public async Task Every_template_compiles_and_declares_one_law(LawTemplateKind kind)
    {
        var code = LawCodeGenerator.FromTemplate(kind, Element(), PageUrl, Options(click: "button.add"), forScriptConsoleRun: false);
        var loader = new LawLoader(new LawRegistry());

        var (ok, errors, laws) = await loader.DeclareDetachedAsync(code);

        Assert.True(ok, string.Join("\n", errors));
        var law = Assert.Single(laws);
        Assert.Equal(LawCodeGenerator.IsTransitionTemplate(kind), law.Trigger == LawTriggerKind.Transition);
    }

    [Theory]
    [MemberData(nameof(AllKinds))]
    public async Task Console_version_compiles_once_the_runner_line_is_stripped(LawTemplateKind kind)
    {
        var code = LawCodeGenerator.FromTemplate(kind, Element(), PageUrl, Options());
        Assert.Contains(LawCodeGenerator.IsTransitionTemplate(kind) ? "await CheckTransitionLaws();" : "await CheckLaws();", code);

        var stripped = LawCodeGenerator.StripConsoleRunnerLines(code);
        Assert.DoesNotContain("await Check", stripped);
        var (ok, errors) = await new LawLoader(new LawRegistry()).ValidateAsync(stripped);
        Assert.True(ok, string.Join("\n", errors));
    }

    [Theory]
    [InlineData("a[title=\"x\"]")]
    [InlineData("#a\\\"b")]
    [InlineData("#x\");System.IO.File.Delete(\"c:\\\\boot.ini\");//")]
    [InlineData("#line1\n#line2\r\n\"); }")]
    public async Task Hostile_selectors_and_labels_stay_inside_their_strings(string hostile)
    {
        var el = new ContextMenuElementInfo { Selector = hostile, Tag = "div", Text = hostile, Label = hostile };
        var hostileUrl = new Uri("https://trowser-regression.test/a%22b/");

        foreach (var kind in Enum.GetValues<LawTemplateKind>())
        {
            var code = LawCodeGenerator.FromTemplate(kind, el, hostileUrl, Options(click: hostile), forScriptConsoleRun: false);
            var (ok, errors, laws) = await new LawLoader(new LawRegistry()).DeclareDetachedAsync(code);

            Assert.True(ok, kind + ": " + string.Join("\n", errors) + "\n" + code);
            var law = Assert.Single(laws);
            Assert.DoesNotContain('\n', law.Name);
        }
    }

    [Fact]
    public async Task Custom_name_round_trips()
    {
        var name = "Total \"incl. VAT\" \\ never negative";
        var code = LawCodeGenerator.FromTemplate(
            LawTemplateKind.NonNegativeNumber, Element(), PageUrl,
            new LawTemplateOptions { Name = name }, forScriptConsoleRun: false);

        var (ok, errors, laws) = await new LawLoader(new LawRegistry()).DeclareDetachedAsync(code);

        Assert.True(ok, string.Join("\n", errors));
        Assert.Equal(name, Assert.Single(laws).Name);
    }

    [Fact]
    public void Range_and_click_values_are_used()
    {
        var range = LawCodeGenerator.FromTemplate(
            LawTemplateKind.NumberInRange, Element(), PageUrl,
            new LawTemplateOptions { Min = 10, Max = 2.5 }, forScriptConsoleRun: false);
        Assert.Contains("Must.Between(p.Number(\"#total\"), 2.5, 10)", range);

        var click = LawCodeGenerator.FromTemplate(
            LawTemplateKind.IncrementsOnClick, Element("#count"), PageUrl,
            new LawTemplateOptions { ClickSelector = "button.plus" }, forScriptConsoleRun: false);
        Assert.Contains("LawAction.Click(\"button.plus\")", click);
        Assert.Contains(".OnPage(\"/cart/view*\")", click);
    }

    [Theory]
    [InlineData(LawTemplateFormat.Email, "tester@example.com", "not an email")]
    [InlineData(LawTemplateFormat.Date, "2024-03-15", "yesterday-ish")]
    [InlineData(LawTemplateFormat.Money, "€ 1.234,56", "lots")]
    public void Format_patterns_match_typical_values(LawTemplateFormat format, string good, string bad)
    {
        var pattern = LawCodeGenerator.FormatPattern(format);
        Assert.Matches(new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase), good);
        Assert.DoesNotMatch(new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase), bad);
    }

    [Fact]
    public void StripConsoleRunnerLines_removes_transition_runners()
    {
        var code = "Law(\"x\").OnPage(\"*\").Across(Transition.Reload).Expect((b, a) => true);\nawait CheckTransitionLaws();\nawait AssertTransitionLaws();\n";
        var stripped = LawCodeGenerator.StripConsoleRunnerLines(code);
        Assert.DoesNotContain("TransitionLaws", stripped);
        Assert.Contains("Law(\"x\")", stripped);
    }

    [Fact]
    public async Task Coverage_is_recorded_by_path_and_capped()
    {
        var code = LawCodeGenerator.FromTemplate(LawTemplateKind.AlwaysVisible, Element(), PageUrl, forScriptConsoleRun: false);
        var (_, _, laws) = await new LawLoader(new LawRegistry()).DeclareDetachedAsync(code);
        var law = Assert.Single(laws);

        law.NoteCheckedOn("https://trowser-regression.test/a?q=1");
        law.NoteCheckedOn("https://trowser-regression.test/a?q=2");
        for (var i = 0; i < 50; i++)
            law.NoteCheckedOn($"https://trowser-regression.test/p{i}");

        Assert.Contains("/a", law.CheckedOn);
        Assert.Equal(LawDefinition.MaxCheckedOn, law.CheckedOn.Count);
    }
}
