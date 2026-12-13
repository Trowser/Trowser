using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Trowser.Automation;
using Trowser.Laws;
using Trowser.Recording;
using Xunit;

namespace Trowser.Tests.Laws;

public class LawsV2Tests
{
    private const string Url = "https://shop.example.com/cart";

    [Theory]
    [InlineData("$1,234.50", 1234.50)]
    [InlineData("1.234,50 €", 1234.50)]
    [InlineData("1 234,50 kr", 1234.50)]
    [InlineData("CHF 1'234.50", 1234.50)]
    [InlineData("Total: (12.00)", -12.00)]
    [InlineData("\u221212", -12)]
    [InlineData("Items 3 - 5", 5)]
    public void Number_parser_reads_common_formats(string text, double expected)
    {
        Assert.True(LawNumberParser.TryParseNumber(text, out var v));
        Assert.Equal(expected, v, 3);
    }

    [Fact]
    public void Number_parser_uses_site_culture_for_ambiguous_separator()
    {
        Assert.True(LawNumberParser.TryParseNumber("1,234", out var invariant));
        Assert.Equal(1234, invariant, 3);
        Assert.True(LawNumberParser.TryParseNumber("1,234", out var swedish, "sv-SE"));
        Assert.Equal(1.234, swedish, 3);
    }

    [Fact]
    public void Money_prefers_amount_next_to_currency_and_ignores_identifiers()
    {
        Assert.True(LawNumberParser.TryParseMoney("3 items SKU123 — $19.99 (2 left)", out var v));
        Assert.Equal(19.99, v, 3);
        Assert.Equal([3.0, 19.99, 2.0], LawNumberParser.ParseAll("3 items SKU123 — $19.99 (2 left)"));
    }

    [Fact]
    public async Task Must_failures_become_evidence()
    {
        var registry = new LawRegistry();
        new LawBuilder(registry, "cart adds up", null, "test")
            .OnPage("/cart")
            .Expect(p => Must.ApproxEqual(p.Money("#total"), p.Amounts(".line .price")));

        var result = await Evaluate(registry, new()
        {
            [PageFacts.Key("#total", "text")] = "Total $30.00",
            [PageFacts.Key(".line .price", "texts")] = "$10.00\u001f$15.00",
        });

        Assert.Equal(LawVerdict.Fail, result.Verdict);
        Assert.Contains("30", result.Evidence);
        Assert.Contains("25", result.Evidence);
    }

    [Fact]
    public async Task Named_checks_report_each_failure()
    {
        var registry = new LawRegistry();
        new LawBuilder(registry, "header", null, "test")
            .OnPage("*")
            .Expect("has title", p => p.Exists("h1"))
            .Expect("has logo", p => p.Exists("#logo"))
            .Forbid("no error banner", p => p.Exists(".error"));

        var result = await Evaluate(registry, new()
        {
            [PageFacts.Key("h1", "exists")] = false,
            [PageFacts.Key("#logo", "exists")] = true,
            [PageFacts.Key(".error", "exists")] = true,
        });

        Assert.Equal(LawVerdict.Fail, result.Verdict);
        Assert.StartsWith("2 checks failed", result.Message);
        Assert.Contains("'has title'", result.Message);
        Assert.Contains("'no error banner'", result.Message);
        Assert.DoesNotContain("'has logo'", result.Message);
    }

    [Fact]
    public void Duplicate_check_names_are_rejected()
    {
        var registry = new LawRegistry();
        var law = new LawBuilder(registry, "dup", null, "test").OnPage("*").Expect("a", _ => true);
        Assert.Throws<InvalidOperationException>(() => law.Expect("a", _ => true));
    }

    [Fact]
    public async Task Every_reports_the_failing_row()
    {
        var registry = new LawRegistry();
        new LawBuilder(registry, "prices positive", null, "test")
            .OnPage("*")
            .Expect(p => p.Every(".row", row => row.Money(".price") > 0));

        var result = await Evaluate(registry, new()
        {
            [PageFacts.Key(".row", "count")] = 2,
            [PageFacts.Key(PageFacts.RowSelector(".row", 0, ".price"), "in:text")] = "$5.00",
            [PageFacts.Key(PageFacts.RowSelector(".row", 1, ".price"), "in:text")] = "$0.00",
            [PageFacts.Key(PageFacts.RowSelector(".row", 1, ""), "in:text")] = "Free gift $0.00",
        });

        Assert.Equal(LawVerdict.Fail, result.Verdict);
        Assert.Contains("element 2 of 2", result.Evidence);
        Assert.Contains("Free gift", result.Evidence);
    }

    [Theory]
    [InlineData(0, true, false, true)]
    [InlineData(2, false, true, false)]
    public async Task Quantifiers_on_rows(int count, bool every, bool any, bool none)
    {
        foreach (var (kind, expected) in new[] { ("Every", every), ("Any", any), ("None", none) })
        {
            var registry = new LawRegistry();
            new LawBuilder(registry, kind, null, "test")
                .OnPage("*")
                .Expect(p => kind switch
                {
                    "Every" => p.Every(".row", r => r.Text().Contains("out of stock")),
                    "Any" => p.Any(".row", r => r.Text().Contains("out of stock")),
                    _ => p.None(".row", r => r.Text().Contains("out of stock")),
                });

            var facts = new Dictionary<string, object?> { [PageFacts.Key(".row", "count")] = count };
            for (var i = 0; i < count; i++)
                facts[PageFacts.Key(PageFacts.RowSelector(".row", i, ""), "in:text")] = i == 1 ? "Mug — out of stock" : "Cup";

            var result = await Evaluate(registry, facts);
            Assert.True(expected == (result.Verdict == LawVerdict.Pass), $"{kind} with {count} rows: {result.Verdict} {result.Evidence}");
        }
    }

    [Fact]
    public async Task Session_same_fails_when_value_changes_between_pages()
    {
        var registry = new LawRegistry();
        new LawBuilder(registry, "user stays", null, "test")
            .OnPage("*")
            .Expect(p => p.Session.Same("user", p.Text("#user")));
        var eval = new LawEvaluator { ConfirmDelayMs = 0 };

        Assert.Equal(LawVerdict.Pass, (await Evaluate(registry, User("alice"), eval, "https://shop.example.com/a")).Verdict);
        Assert.Equal(LawVerdict.Pass, (await Evaluate(registry, User("alice"), eval, "https://shop.example.com/b")).Verdict);
        var fail = await Evaluate(registry, User("bob"), eval, "https://shop.example.com/c");

        Assert.Equal(LawVerdict.Fail, fail.Verdict);
        Assert.Contains("alice", fail.Evidence);

        eval.Memory.Reset();
        Assert.Equal(LawVerdict.Pass, (await Evaluate(registry, User("bob"), eval, "https://shop.example.com/d")).Verdict);

        static Dictionary<string, object?> User(string name) => new() { [PageFacts.Key("#user", "text")] = name };
    }

    [Fact]
    public async Task Session_rechecking_the_same_page_is_not_a_new_observation()
    {
        var registry = new LawRegistry();
        new LawBuilder(registry, "order numbers grow", null, "test")
            .OnPage("*")
            .Expect(p => p.Session.Increasing("order", p.Number("#order")));
        var eval = new LawEvaluator { ConfirmDelayMs = 0 };
        var facts = new Dictionary<string, object?> { [PageFacts.Key("#order", "text")] = "Order 41" };

        Assert.Equal(LawVerdict.Pass, (await Evaluate(registry, facts, eval, "https://shop.example.com/o/41")).Verdict);
        Assert.Equal(LawVerdict.Pass, (await Evaluate(registry, facts, eval, "https://shop.example.com/o/41")).Verdict);
        Assert.Equal(LawVerdict.Fail, (await Evaluate(registry, facts, eval, "https://shop.example.com/o/again")).Verdict);
    }

    [Fact]
    public async Task Page_law_can_compare_with_api_response()
    {
        var registry = new LawRegistry();
        new LawBuilder(registry, "page matches API", null, "test")
            .OnPage("/cart")
            .When(p => p.HasResponse("GET /api/cart"))
            .Expect(p => Must.ApproxEqual(p.Money("#total"), p.Response("GET /api/cart").Json.Number("total")));
        var eval = new LawEvaluator
        {
            ConfirmDelayMs = 0,
            NetworkSnapshot = () =>
            [
                new NetworkEntry { Id = 1, Method = "GET", Url = Url, ResourceType = "Document", StatusCode = 200 },
                new NetworkEntry { Id = 2, Method = "GET", Url = "https://shop.example.com/api/cart", StatusCode = 200, ResponseBody = """{"total":42.5}""" },
            ]
        };

        var result = await Evaluate(registry, new() { [PageFacts.Key("#total", "text")] = "$40.00" }, eval);

        Assert.Equal(LawVerdict.Fail, result.Verdict);
        Assert.Contains("42.5", result.Evidence);
    }

    [Theory]
    [InlineData(null, false, "shop.example.com", "https://api.example.com/x", true)]
    [InlineData(null, false, "shop.example.com", "https://tracker.ads.net/x", false)]
    [InlineData(null, true, "shop.example.com", "https://tracker.ads.net/x", true)]
    [InlineData("shop.example.com", false, "shop.example.com", "https://api.example.com/x", true)]
    [InlineData("shop.example.com", false, "other.test", "https://api.example.com/x", false)]
    [InlineData(null, false, "127.0.0.1", "https://10.0.0.1/x", false)]
    public void Response_scope_is_first_party_by_default(string? site, bool anyHost, string pageHost, string url, bool expected) =>
        Assert.Equal(expected, LawPathMatch.ResponseInScope(site, anyHost, pageHost, new NetworkEntry { Url = url }));

    [Fact]
    public void Proposal_store_persists_proposals_and_rejections()
    {
        var path = Path.Combine(Path.GetTempPath(), $"trowser-law-proposals-{Guid.NewGuid():N}.json");
        try
        {
            var store = new LawProposalStore();
            store.EnablePersistence(path);
            store.Add(new LawProposal { Id = "keep", Title = "k", Code = "// k" });
            store.Add(new LawProposal { Id = "nope", Title = "n", Code = "// n" });
            store.Add(new LawProposal { Id = "gone", Title = "g", Code = "// g" });
            Assert.True(store.Reject("nope"));
            Assert.True(store.Withdraw("gone"));

            var reloaded = new LawProposalStore();
            reloaded.EnablePersistence(path);
            Assert.Equal(["keep"], reloaded.Proposals.Select(p => p.Id));

            reloaded.Add(new LawProposal { Id = "nope", Title = "n", Code = "// n" });
            reloaded.Add(new LawProposal { Id = "gone", Title = "g", Code = "// g" });
            Assert.DoesNotContain(reloaded.Proposals, p => p.Id == "nope");
            Assert.Contains(reloaded.Proposals, p => p.Id == "gone");
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Untyped_lambdas_compile_for_every_trigger()
    {
        var loader = new LawLoader(new LawRegistry());
        var (ok, errors) = await loader.ValidateAsync("""
            Site("shop.example.com", culture: "sv-SE");
            Law("total").OnPage("/cart").Expect("adds up", p => Must.ApproxEqual(p.Money("#total"), p.Amounts(".price")));
            Law("rows").Expect(p => p.Every(".row", r => r.Number(".qty") >= 0));
            Law("api").OnResponse("GET /api/*").FromAnyHost().Forbid(r => r.Status >= 500);
            Law("console").OnConsole("error").Forbid(c => c.Message.Contains("TypeError"));
            Law("same user").OnDemand().Expect(p => p.Session.Same("user", p.Text("#user")));
            """);
        Assert.True(ok, string.Join("\n", errors));
    }

    [Fact]
    public async Task Example_law_commented_samples_compile()
    {
        var assembly = typeof(LawService).Assembly;
        using var reader = new StreamReader(assembly.GetManifestResourceStream("Trowser.Resources.UserQuicktests.Laws.ExampleLaw.csx")!);
        var text = await reader.ReadToEndAsync();
        var start = text.IndexOf("// Site(", StringComparison.Ordinal);
        var end = text.IndexOf("await CheckLaws", StringComparison.Ordinal);
        var samples = string.Join("\n", text[start..end].Split('\n')
            .Select(l => l.TrimEnd('\r'))
            .Select(l => l.StartsWith("// ", StringComparison.Ordinal) ? l[3..] : l == "//" ? "" : l));

        var (ok, errors) = await new LawLoader(new LawRegistry()).ValidateAsync(samples);
        Assert.True(ok, string.Join("\n", errors));
    }

    [Fact]
    public async Task Wrong_facts_member_gets_a_hint()
    {
        var loader = new LawLoader(new LawRegistry());
        var (ok, errors) = await loader.ValidateAsync("""Law("x").OnPage("*").Expect(p => p.Status == 200);""");
        Assert.False(ok);
        Assert.Contains(errors, e => e.Contains("Hint:", StringComparison.Ordinal) && e.Contains("OnResponse", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("reload", "reload")]
    [InlineData("back-forward", "back-forward")]
    [InlineData("viewport:390x844", "viewport")]
    [InlineData("offline:1500", "offline")]
    [InlineData("double-submit:#save", "double-submit")]
    public void Transition_names_parse(string text, string kind)
    {
        Assert.True(Transition.TryParse(text, out var t));
        Assert.Equal(kind, t!.Kind);
    }

    [Theory]
    [InlineData("")]
    [InlineData("teleport")]
    [InlineData("viewport:tiny")]
    [InlineData("viewport:10x10")]
    [InlineData("offline:soon")]
    [InlineData("double-submit:")]
    public void Bad_transition_names_are_rejected(string text) =>
        Assert.False(Transition.TryParse(text, out _));

    [Fact]
    public void Only_double_submit_mutates() =>
        Assert.Equal(["double-submit"], new[] { Transition.Reload, Transition.BackForward, Transition.Viewport(390, 844), Transition.Offline(), Transition.DoubleSubmit("#s") }
            .Where(t => t.Mutates).Select(t => t.Kind));

    [Fact]
    public void Transition_filter_matches_kind_or_label()
    {
        var registry = new LawRegistry();
        new LawBuilder(registry, "reload", null, "test").OnPage("*").Across(Transition.Reload).Expect((b, a) => true);
        new LawBuilder(registry, "add", null, "test").OnPage("*").After(LawAction.Click("#add")).Expect((b, a) => true);
        var reload = registry.All.Single(l => l.Name == "reload");
        var add = registry.All.Single(l => l.Name == "add");

        Assert.True(LawService.TransitionMatchesFilter(reload, null));
        Assert.True(LawService.TransitionMatchesFilter(reload, "Reload"));
        Assert.False(LawService.TransitionMatchesFilter(reload, "click"));
        Assert.True(LawService.TransitionMatchesFilter(add, "click"));
        Assert.True(LawService.TransitionMatchesFilter(add, "click #add"));
        Assert.Equal(LawTriggerKind.Transition, add.Trigger);
        Assert.NotEqual(LawService.TransitionGroupKey(reload), LawService.TransitionGroupKey(add));
    }

    [Fact]
    public void Multiline_action_selector_is_rejected() =>
        Assert.Throws<ArgumentException>(() => LawAction.Click("#a\n#b"));

    [Fact]
    public async Task Transition_law_compares_before_and_after()
    {
        var registry = new LawRegistry();
        new LawBuilder(registry, "add one", null, "test")
            .OnPage("*")
            .After(LawAction.Click("#add"))
            .Expect((b, a) => Must.Equal(a.Number("#badge"), b.Number("#badge") + 1));
        var law = registry.All.Single();
        var eval = new LawEvaluator { ConfirmDelayMs = 0 };
        var key = PageFacts.Key("#badge", "text");

        async Task<LawCheckResult> Run(string before, string after)
        {
            var capture = await eval.CaptureBeforeAsync(law, Url, "T", new DictFetcher(new() { [key] = before }), CancellationToken.None);
            return await eval.EvaluateTransitionAfterAsync(capture, Url, "T", new DictFetcher(new() { [key] = after }), CancellationToken.None);
        }

        Assert.Equal(LawVerdict.Pass, (await Run("Cart 2", "Cart 3")).Verdict);
        var fail = await Run("Cart 2", "Cart 4");
        Assert.Equal(LawVerdict.Fail, fail.Verdict);
        Assert.Contains("click #add", fail.Detail);
    }

    [Fact]
    public async Task Law_files_may_name_actions_but_not_perform_them()
    {
        var loader = new LawLoader(new LawRegistry());
        var (ok, errors) = await loader.ValidateAsync("""
            Law("add").OnPage("*").After(LawAction.Click("#add")).Expect((b, a) => a.Count("li") == b.Count("li") + 1);
            Law("reload").Across(Transition.Reload).Expect((b, a) => b.Text("h1") == a.Text("h1"));
            """);
        Assert.True(ok, string.Join("\n", errors));

        var (acting, _) = await loader.ValidateAsync("""await Click("#add");""");
        Assert.False(acting);
    }

    [Fact]
    public void Repro_script_escapes_page_text_and_asserts_the_law()
    {
        var svc = new LawService();
        new LawBuilder(svc.Registry, "add one", null, @"C:\Laws\shop.csx")
            .OnPage("*").After(LawAction.Click("#add")).Expect((b, a) => true);
        var law = svc.Registry.All.Single();
        var hostile = "\"); File.Delete(\"x\"); //\n*/";
        var steps = new[]
        {
            new LawExploreStep { Kind = "fill", Selector = "#q", Value = hostile, Label = "fill" },
            new LawExploreStep { Kind = "click", Selector = "#add", Label = "click" }
        };

        var csx = svc.BuildReproScript("https://shop.example.com/?a=\"b\"", 42, steps,
            new LawCheckResult { LawId = law.Id, Name = "add one\"); Evil(\"", Verdict = LawVerdict.Fail });

        Assert.DoesNotContain("File.Delete(\"x\")", csx);
        Assert.Contains($"var lawName = {ScriptRecorder.Escape("add one\"); Evil(\"")};", csx);
        Assert.DoesNotContain(hostile, csx);
        Assert.Contains("AssertTransitionLaws(lawName, allLoaded: true)", csx);
        Assert.DoesNotContain("await Click(\"#add\")", csx); // the last step is the Law's own action
    }
    private static Task<LawCheckResult> Evaluate(
        LawRegistry registry,
        Dictionary<string, object?> facts,
        LawEvaluator? eval = null,
        string url = Url) =>
        (eval ?? new LawEvaluator { ConfirmDelayMs = 0 }).EvaluatePageLawAsync(
            registry.All.Single(), url, new Uri(url).Host, "T", new DictFetcher(facts), CancellationToken.None);

    private sealed class DictFetcher(Dictionary<string, object?> data) : IPageFactsFetcher
    {
        public Task<Dictionary<string, object?>> FetchAsync(IReadOnlyList<string> keys, CancellationToken ct)
        {
            var result = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var k in keys)
                if (data.TryGetValue(k, out var v))
                    result[k] = v;
            return Task.FromResult(result);
        }
    }
}
