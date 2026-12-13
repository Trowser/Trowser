using System.Xml.Linq;
using Trowser.Automation;
using Trowser.Decisions;
using Trowser.Laws;
using Trowser.Security;
using Xunit;

namespace Trowser.Tests.Laws;

/// <summary>Laws v2 Phase 6 (mining 2.0, proposal cards) and Phase 7 (outcome ledger, reports, JUnit, CLI exception).</summary>
public class LawMiningReportingTests
{
    private const string Host = "shop.example.com";

    private static NetworkEntry JsonGet(string url, string body, int status = 200) => new()
    {
        Method = "GET",
        Url = url,
        StatusCode = status,
        ResponseBody = body,
        ResponseHeaders = new Dictionary<string, string> { ["content-type"] = "application/json" }
    };

    private static string OrderBody(int i) =>
        $$"""{"id":"{{new Guid(i, 0, 0, new byte[8])}}","total":{{(10.5 + i).ToString(System.Globalization.CultureInfo.InvariantCulture)}},"status":"{{(i % 2 == 0 ? "open" : "paid")}}","email":"u{{i}}@example.com","items":[{"id":"a{{i}}","qty":1},{"id":"b{{i}}","qty":2}]}""";

    private static (LawProposalStore Store, LawMiner Miner) MineOrders(int responses = 12)
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < responses; i++)
            miner.ObserveResponse(JsonGet($"https://{Host}/api/orders", OrderBody(i)), Host, $"https://{Host}/orders/p{i % 3}");
        miner.RankAndPropose(minObservations: 5);
        return (store, miner);
    }

    private static async Task<LawRegistry> Compile(LawProposal p)
    {
        var registry = new LawRegistry();
        var loader = new LawLoader(registry);
        var ok = await loader.LoadSourceAsync("mined-test.csx", p.Code);
        Assert.True(ok, p.Id + ":\n" + p.Code + "\n" + string.Join("\n", loader.Diagnostics.Select(d => d.Message)));
        return registry;
    }

    [Fact]
    public async Task Json_kinds_are_mined_compile_and_hold_on_their_samples()
    {
        var (store, _) = MineOrders();
        var kinds = store.Proposals.Select(p => p.Kind).ToHashSet();
        foreach (var kind in new[] { "json-shape", "json-number", "json-enum", "json-format", "json-unique-ids" })
            Assert.Contains(kind, kinds);
        Assert.DoesNotContain("json-array-nonempty", kinds);

        var sample = JsonGet($"https://{Host}/api/orders", OrderBody(3));
        foreach (var p in store.Proposals.Where(p => p.Kind!.StartsWith("json-", StringComparison.Ordinal)))
        {
            var law = (await Compile(p)).All.Single();
            var result = new LawEvaluator().EvaluateResponseLaw(law, $"https://{Host}/orders/p0", Host, sample);
            Assert.True(result.Verdict == LawVerdict.Pass, $"{p.Id}: {result.Verdict} {result.Message}\n{p.Code}");
        }
    }

    [Theory]
    [InlineData("json-number", """{"id":"00000009-0000-0000-0000-000000000000","total":-3.25,"status":"open","email":"a@b.example","items":[{"id":"a","qty":1}]}""")]
    [InlineData("json-enum", """{"id":"00000009-0000-0000-0000-000000000000","total":3.25,"status":"refunded","email":"a@b.example","items":[{"id":"a","qty":1}]}""")]
    [InlineData("json-format", """{"id":"00000009-0000-0000-0000-000000000000","total":3.25,"status":"open","email":"not an email","items":[{"id":"a","qty":1}]}""")]
    [InlineData("json-unique-ids", """{"id":"00000009-0000-0000-0000-000000000000","total":3.25,"status":"open","email":"a@b.example","items":[{"id":"a","qty":1},{"id":"a","qty":2}]}""")]
    public async Task Mined_json_law_catches_a_counterexample(string kind, string body)
    {
        var (store, _) = MineOrders();
        var bad = JsonGet($"https://{Host}/api/orders", body);
        var verdicts = new List<LawVerdict>();
        foreach (var p in store.Proposals.Where(p => p.Kind == kind))
        {
            var law = (await Compile(p)).All.Single();
            verdicts.Add(new LawEvaluator().EvaluateResponseLaw(law, $"https://{Host}/orders/p0", Host, bad).Verdict);
        }
        Assert.Contains(LawVerdict.Fail, verdicts);
    }

    [Fact]
    public void Json_counterexample_withdraws_pending_proposal()
    {
        var (store, miner) = MineOrders();
        Assert.Contains(store.Proposals, p => p.Kind == "json-format" && p.Title.StartsWith("email", StringComparison.Ordinal));

        miner.ObserveResponse(JsonGet($"https://{Host}/api/orders",
            """{"id":"00000009-0000-0000-0000-000000000000","total":3.25,"status":"open","email":"not an email","items":[{"id":"a","qty":1}]}"""), Host, $"https://{Host}/orders/p0");
        miner.RankAndPropose(minObservations: 5);

        Assert.DoesNotContain(store.Proposals, p => p.Kind == "json-format" && p.Title.StartsWith("email", StringComparison.Ordinal));
    }

    private static LawPageSample CartPage(int i, string? total = null, string? taxText = null)
    {
        var sub = 10.5 + 10 * i;
        var tax = 2.1 + i;
        return new LawPageSample
        {
            Url = $"https://{Host}/cart/{i + 100}",
            Items =
            [
                new() { Selector = "#user", Text = "Ann" },
                new() { Selector = "#sub", Text = $"${sub:0.00}" },
                new() { Selector = "#tax", Text = taxText ?? $"${tax:0.00}" },
                new() { Selector = "#total", Text = total ?? $"${sub + tax:0.00}" }
            ]
        };
    }

    private static LawMiner MineCarts(LawProposalStore store)
    {
        var miner = new LawMiner(store);
        for (var i = 0; i < 4; i++)
            miner.ObservePage(CartPage(i));
        miner.RankAndPropose(minObservations: 5);
        return miner;
    }

    private static Dictionary<string, object?> Facts(LawPageSample page)
    {
        var facts = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var item in page.Items)
        {
            facts[PageFacts.Key(item.Selector, "exists")] = true;
            facts[PageFacts.Key(item.Selector, "text")] = item.Text;
        }
        return facts;
    }

    private static Task<LawCheckResult> EvaluatePage(LawDefinition law, LawPageSample page) =>
        new LawEvaluator { ConfirmDelayMs = 0 }.EvaluatePageLawAsync(
            law, page.Url, Host, "T", new DictFetcher(Facts(page)), CancellationToken.None);

    [Fact]
    public async Task Dom_kinds_are_mined_compile_hold_and_catch_counterexamples()
    {
        var store = new LawProposalStore();
        MineCarts(store);

        var sum = Assert.Single(store.Proposals, p => p.Kind == "dom-sum");
        Assert.Contains("#total", sum.Title);
        // The sum already pins #total; a format Law for it would be a second proposal about the same value.
        Assert.DoesNotContain(store.Proposals, p => p.Kind == "dom-format" && p.Title.StartsWith("#total", StringComparison.Ordinal));
        var format = store.Proposals.Single(p => p.Kind == "dom-format" && p.Title.StartsWith("#tax", StringComparison.Ordinal));
        Assert.DoesNotContain(store.Proposals, p => p.Kind == "dom-present");

        foreach (var p in store.Proposals.Where(p => p.Kind!.StartsWith("dom-", StringComparison.Ordinal)))
        {
            var law = (await Compile(p)).All.Single();
            var result = await EvaluatePage(law, CartPage(2));
            Assert.True(result.Verdict == LawVerdict.Pass, $"{p.Id}: {result.Verdict} {result.Message}\n{p.Code}");
        }

        var sumLaw = (await Compile(sum)).All.Single();
        Assert.Equal(LawVerdict.Fail, (await EvaluatePage(sumLaw, CartPage(2, total: "$99.00"))).Verdict);
        var formatLaw = (await Compile(format)).All.Single();
        Assert.Equal(LawVerdict.Fail, (await EvaluatePage(formatLaw, CartPage(2, taxText: "4.10 kr"))).Verdict);
    }

    [Fact]
    public void Dom_sum_is_withdrawn_when_a_page_breaks_it()
    {
        var store = new LawProposalStore();
        var miner = MineCarts(store);
        Assert.Contains(store.Proposals, p => p.Kind == "dom-sum");

        miner.ObservePage(CartPage(5, total: "$1.00"));
        miner.RankAndPropose(minObservations: 5);

        Assert.DoesNotContain(store.Proposals, p => p.Kind == "dom-sum");
    }

    [Fact]
    public async Task Page_value_equal_to_response_field_becomes_a_relation_proposal()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 3; i++)
        {
            var pageUrl = $"https://{Host}/basket/{i + 7}";
            var total = 40.25 + i;
            miner.ObserveResponse(JsonGet($"https://{Host}/api/basket/{i + 7}", $$$"""{"summary":{"grandTotal":{{{total.ToString(System.Globalization.CultureInfo.InvariantCulture)}}}}}"""), Host, pageUrl);
            miner.ObservePage(new LawPageSample
            {
                Url = pageUrl,
                Items = [new() { Selector = "#grand", Text = $"${total:0.00}" }]
            });
        }
        miner.RankAndPropose(minObservations: 5);

        var p = Assert.Single(store.Proposals, x => x.Kind == "dom-json-equal");
        Assert.Contains("summary.grandTotal", p.Code);
        Assert.Contains("GET /api/basket/*", p.Code);
        await Compile(p);
    }

    [Fact]
    public async Task Hostile_selector_and_values_stay_inside_string_literals()
    {
        const string evil = "#x\"); File.Delete(\"c:/boot.ini\"); //\u2028";
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 4; i++)
            miner.ObservePage(new LawPageSample
            {
                Url = $"https://{Host}/s{i}/page",
                Items = [new() { Selector = evil, Text = $"{i + 1}.50 \"q\"" }]
            });
        miner.RankAndPropose(minObservations: 5);

        Assert.NotEmpty(store.Proposals);
        foreach (var p in store.Proposals)
            await Compile(p);
    }

    [Theory]
    [InlineData("$12.50", "$1,234.00", true)]
    [InlineData("$12.50", "12.50 kr", false)]
    [InlineData("12,50 €", "1.234,50 €", true)]
    [InlineData("2024-01-05", "2023-12-31", true)]
    public void ValueShape_groups_values_by_display_format(string a, string b, bool same)
    {
        var (ra, _) = LawMiner.ValueShape(a);
        var (rb, _) = LawMiner.ValueShape(b);
        Assert.NotNull(ra);
        Assert.Equal(same, ra == rb);
        Assert.Matches(ra!, a);
    }

    [Fact]
    public void WithSeverity_replaces_or_appends_severity()
    {
        const string withLow = "Law(\"a\")\n    .Expect(p => true)\n    .Severity(Severity.Low);";
        Assert.Contains(".Severity(Severity.High)", LawMinerCode.WithSeverity(withLow, Severity.High));
        Assert.DoesNotContain("Severity.Low", LawMinerCode.WithSeverity(withLow, Severity.High));

        var appended = LawMinerCode.WithSeverity("Law(\"a\")\n    .Expect(p => true);", Severity.Low);
        Assert.Contains(".Severity(Severity.Low);", appended);
    }

    private static LawProposal Proposal(string id, string similarity, int score) => new()
    {
        Id = id,
        Title = id,
        Code = "// x",
        Source = "mining",
        Kind = "json-number",
        Host = Host,
        Score = score,
        SimilarityKey = similarity
    };

    [Fact]
    public void Store_orders_by_score_and_reject_similar_blocks_the_family()
    {
        var store = new LawProposalStore();
        store.Add(Proposal("low", "k1", 30));
        store.Add(Proposal("high", "k2", 80));
        store.Add(Proposal("sibling", "k1", 50));
        Assert.Equal(["high", "sibling", "low"], store.Proposals.Select(p => p.Id));

        Assert.True(store.Reject("low", similar: true));
        Assert.Equal(["high"], store.Proposals.Select(p => p.Id));

        store.Add(Proposal("later", "k1", 90));
        Assert.DoesNotContain(store.Proposals, p => p.Id == "later");
    }

    [Fact]
    public void Proposal_cards_are_throttled_and_respect_the_setting()
    {
        var laws = new LawService();
        var decisions = new DecisionStore();
        var enabled = false;
        var cards = new LawProposalDecisions(laws, decisions, () => enabled);
        for (var i = 0; i < 8; i++)
            laws.Proposals.Add(Proposal($"p{i}", $"k{i}", 10 * i));

        Assert.Null(cards.PickAndAsk());

        enabled = true;
        var first = cards.PickAndAsk();
        Assert.NotNull(first);
        Assert.Equal(LawProposalDecisions.CheckpointPrefix + "p7", first.CheckpointId); // best score first
        Assert.Null(cards.PickAndAsk()); // one open card at a time

        var asked = 1;
        var current = first;
        while (true)
        {
            decisions.Cancel(current.Id, "test");
            var next = cards.PickAndAsk();
            if (next == null)
                break;
            asked++;
            current = next;
        }
        Assert.Equal(LawProposalDecisions.MaxCardsPerSession, asked);
    }

    [Fact]
    public void Proposal_card_is_cancelled_when_the_proposal_goes_away()
    {
        var laws = new LawService();
        var decisions = new DecisionStore();
        var cards = new LawProposalDecisions(laws, decisions, () => true);
        laws.Proposals.Add(Proposal("only", "k", 50));

        var card = cards.PickAndAsk()!;
        laws.Proposals.Reject("only");

        Assert.NotEqual(DecisionStatuses.Pending, decisions.Get(card.Id)!.Status);
    }

    // ---- Phase 7: ledger, report, JUnit ----

    private static LawDefinition ResponseLaw(LawRegistry registry, string name)
    {
        new LawBuilder(registry, name, null, "test.csx")
            .OnResponse("GET /api/*")
            .Expect(r => r.Status < 500);
        return registry.All.Single(l => l.Name == name);
    }

    [Fact]
    public void Ledger_folds_verdicts_per_law_and_location()
    {
        var registry = new LawRegistry();
        var law = ResponseLaw(registry, "no 5xx");
        var eval = new LawEvaluator();
        eval.EvaluateResponseLaw(law, $"https://{Host}/", Host, JsonGet($"https://{Host}/api/items/1", "{}"));
        eval.EvaluateResponseLaw(law, $"https://{Host}/", Host, JsonGet($"https://{Host}/api/items/2", "{}"));
        eval.EvaluateResponseLaw(law, $"https://{Host}/", Host, JsonGet($"https://{Host}/api/cart?x=1", "{}", 503));

        var cells = eval.Ledger.Snapshot().OrderBy(c => c.Location).ToList();
        Assert.Equal(2, cells.Count);
        Assert.Equal($"GET {Host}/api/cart", cells[0].Location);
        Assert.Equal(1, cells[0].Failed);
        Assert.Equal($"GET {Host}/api/items/*", cells[1].Location);
        Assert.Equal(2, cells[1].Passed);
    }

    [Fact]
    public void Report_lists_violated_held_and_never_exercised_laws_and_escapes_everything()
    {
        var registry = new LawRegistry();
        var hostileName = "<script>alert(1)</script>\u0001 & \"q\"";
        var law = ResponseLaw(registry, hostileName);
        ResponseLaw(registry, "never ran");
        var eval = new LawEvaluator();
        eval.EvaluateResponseLaw(law, $"https://{Host}/", Host, JsonGet($"https://{Host}/api/a", "{}"));
        eval.EvaluateResponseLaw(law, $"https://{Host}/", Host, JsonGet($"https://{Host}/api/b<img src=x>", "{}", 500));

        var report = LawReport.Build(registry.All, eval.Ledger.Snapshot());
        Assert.Equal(1, report.FailedCount);
        Assert.Equal(1, report.NotExercisedCount);
        Assert.Equal("fail", report.Laws[0].Status);

        var html = report.ToHtml();
        Assert.DoesNotContain("<script>", html);
        Assert.DoesNotContain("<img", html);

        var md = report.ToMarkdown();
        Assert.Contains("### Violated", md);
        Assert.Contains("### Never exercised", md);

        var xml = XDocument.Parse(report.ToJUnit());
        var suites = xml.Root!.Elements("testsuite").ToList();
        Assert.Equal(2, suites.Count);
        var failing = suites.Single(s => s.Attribute("failures")!.Value == "1");
        Assert.StartsWith("<script>alert(1)</script> & \"q\"", failing.Attribute("name")!.Value);
        Assert.Equal(2, failing.Elements("testcase").Count());
        Assert.Single(failing.Descendants("failure"));
        var skipped = suites.Single(s => s.Attribute("skipped")!.Value == "1");
        Assert.Single(skipped.Descendants("skipped"));
        Assert.Equal("1", xml.Root.Attribute("failures")!.Value);
    }

    [Fact]
    public void Law_assertion_failure_is_a_distinct_exception_with_the_law_names()
    {
        var summary = new LawCheckSummary
        {
            Results =
            [
                new LawCheckResult { LawId = "1", Name = "cart adds up", Verdict = LawVerdict.Fail },
                new LawCheckResult { LawId = "2", Name = "header", Verdict = LawVerdict.Pass },
                new LawCheckResult { LawId = "3", Name = "flaky", Verdict = LawVerdict.Error }
            ]
        };

        var ex = Assert.Throws<LawAssertionException>(() => LawAssertionException.ThrowIfFailed(summary));
        Assert.Equal(["cart adds up"], ex.LawNames);
        Assert.IsAssignableFrom<InvalidOperationException>(ex);

        var withErrors = Assert.Throws<LawAssertionException>(() => LawAssertionException.ThrowIfFailed(summary, "monkey", includeErrors: true));
        Assert.Equal(["cart adds up", "flaky"], withErrors.LawNames);
    }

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
