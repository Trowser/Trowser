using Trowser.Automation;
using Trowser.Laws;
using Xunit;

namespace Trowser.Tests.Laws;

public class LawMinerTests
{
    private static NetworkEntry JsonGet(string url, string body, int status = 200, string method = "GET") => new()
    {
        Method = method,
        Url = url,
        StatusCode = status,
        ResponseBody = body,
        ResponseHeaders = new Dictionary<string, string> { ["content-type"] = "application/json" }
    };

    [Fact]
    public void RankAndPropose_emits_http_2xx_when_endpoint_is_used_from_several_pages()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 6; i++)
            miner.ObserveResponse(JsonGet("https://shop.example.com/api/items", """{"id":1}"""), "shop.example.com",
                $"https://shop.example.com/page{i % 3}");

        miner.RankAndPropose(minObservations: 5);
        var p = store.Proposals.SingleOrDefault(x => x.Kind == "http-2xx");
        Assert.NotNull(p);
        Assert.Contains("2xx", p.Rationale, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("304", p.Code, StringComparison.Ordinal);
        Assert.NotEmpty(p.Evidence);
        Assert.DoesNotContain(store.Proposals, x => x.Kind == "http-no-5xx");
    }

    [Fact]
    public void Http_success_is_not_proposed_from_one_page_and_never_5xx_is_not_proposed()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 6; i++)
            miner.ObserveResponse(JsonGet("https://shop.example.com/api/items", """{"id":1}"""), "shop.example.com",
                "https://shop.example.com/list");

        miner.RankAndPropose(minObservations: 5);
        Assert.DoesNotContain(store.Proposals, x => x.Kind is "http-2xx" or "http-no-5xx");
    }

    [Fact]
    public void Counterexample_withdraws_pending_http_proposal()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 6; i++)
            miner.ObserveResponse(JsonGet("https://shop.example.com/api/items", """{"id":1}"""), "shop.example.com",
                $"https://shop.example.com/page{i % 3}");
        miner.RankAndPropose(minObservations: 5);
        Assert.Contains(store.Proposals, x => x.Kind == "http-2xx");

        miner.ObserveResponse(JsonGet("https://shop.example.com/api/items", "{}", status: 503), "shop.example.com",
            "https://shop.example.com/page0");
        miner.RankAndPropose(minObservations: 5);

        Assert.DoesNotContain(store.Proposals, x => x.Kind == "http-2xx");
    }

    [Theory]
    [InlineData("GET", "https://shop.example.com/assets/chunk-AB12CD34.js")]
    [InlineData("GET", "https://shop.example.com/assets/i18n/en.json")]
    [InlineData("OPTIONS", "https://shop.example.com/api/items")]
    public void Static_assets_and_preflights_are_not_mined(string method, string url)
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 10; i++)
        {
            var entry = JsonGet(url, """{"title":"x","count":3}""", method: method);
            miner.ObserveResponse(entry, "shop.example.com", $"https://shop.example.com/page{i % 4}");
        }

        miner.RankAndPropose(minObservations: 5);
        Assert.Empty(store.Proposals);
    }

    [Fact]
    public void Always_present_fields_become_one_shape_proposal_per_endpoint()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 5; i++)
            miner.ObserveResponse(JsonGet("https://app.example.com/api/user",
                $$$"""{"email":"a{{{i}}}@b.c","plan":"pro","age":{{{20 + i}}},"tags":["x"],"profile":{"city":"Oslo"}}"""), "app.example.com");

        miner.RankAndPropose(minObservations: 5);
        var p = Assert.Single(store.Proposals, x => x.Kind == "json-shape");
        foreach (var field in new[] { "email", "age", "tags", "profile" })
            Assert.Contains($"\"{field}\"", p.Code, StringComparison.Ordinal);
        // One value in every sample ("pro", "Oslo") describes the test account, not the API.
        foreach (var field in new[] { "plan", "profile.city" })
            Assert.DoesNotContain($"\"{field}\"", p.Code, StringComparison.Ordinal);
        Assert.Contains("HasValue", p.Code, StringComparison.Ordinal);
        Assert.DoesNotContain(store.Proposals, x => x.Kind == "json-non-null");
    }

    [Fact]
    public void Whole_numbers_get_sign_laws_only_for_amounts_and_quantities()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 6; i++)
            miner.ObserveResponse(JsonGet("https://app.example.com/api/films",
                $$$"""{"year":{{{1990 + i}}},"stock":{{{i + 1}}},"rating":{{{i % 5}}}}"""), "app.example.com");

        miner.RankAndPropose(minObservations: 5);
        var numbers = store.Proposals.Where(x => x.Kind == "json-number").ToList();
        Assert.Contains(numbers, x => x.Title.StartsWith("stock", StringComparison.Ordinal));
        Assert.DoesNotContain(numbers, x => x.Title.StartsWith("year", StringComparison.Ordinal));
        Assert.DoesNotContain(numbers, x => x.Title.StartsWith("rating", StringComparison.Ordinal));
    }

    [Fact]
    public void Mined_endpoint_with_id_segment_does_not_apply_to_sub_resources()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 6; i++)
            miner.ObserveResponse(JsonGet($"https://app.example.com/api/orders/{i + 1}",
                $$$"""{"id":{{{i + 1}}},"email":"u{{{i}}}@example.com"}"""), "app.example.com");
        miner.RankAndPropose(minObservations: 5);

        var shape = Assert.Single(store.Proposals, x => x.Kind == "json-shape");
        var registry = new LawRegistry();
        Assert.True(new LawLoader(registry).LoadSourceAsync("mined.csx", shape.Code).GetAwaiter().GetResult(), shape.Code);
        var law = registry.All.Single();
        var eval = new LawEvaluator();
        Assert.Equal(LawVerdict.Fail, eval.EvaluateResponseLaw(law, "https://app.example.com/", "app.example.com",
            JsonGet("https://app.example.com/api/orders/9", """{"id":9}""")).Verdict);
        Assert.Equal(LawVerdict.NotApplicable, eval.EvaluateResponseLaw(law, "https://app.example.com/", "app.example.com",
            JsonGet("https://app.example.com/api/orders/9/lines", """[{"sku":"a"}]""")).Verdict);
    }

    [Fact]
    public void ObserveResponse_skips_error_json_for_shape_mining()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 6; i++)
            miner.ObserveResponse(JsonGet("https://app.example.com/api/x", """{"correlationId":"c","message":"err","path":"/"}""", status: 500), "app.example.com");

        miner.RankAndPropose(minObservations: 5);
        Assert.Null(store.Proposals.SingleOrDefault(x => x.Kind == "json-shape"));
    }

    [Fact]
    public void Free_text_fields_are_not_proposed_as_enums()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 12; i++)
            miner.ObserveResponse(JsonGet("https://app.example.com/api/items",
                $$"""{"productName":"{{(i % 2 == 0 ? "Tea" : "Coffee")}}","status":"{{(i % 2 == 0 ? "open" : "paid")}}"}"""), "app.example.com");

        miner.RankAndPropose(minObservations: 5);
        var enums = store.Proposals.Where(x => x.Kind == "json-enum").ToList();
        Assert.Contains(enums, x => x.Title.StartsWith("status", StringComparison.Ordinal));
        Assert.DoesNotContain(enums, x => x.Title.StartsWith("productName", StringComparison.Ordinal));
    }

    [Fact]
    public void Pending_mined_proposals_are_capped_per_host_and_counts_stay_current()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        // 20 endpoints, each producing several proposals.
        for (var round = 0; round < 6; round++)
            for (var e = 0; e < 20; e++)
                miner.ObserveResponse(JsonGet($"https://app.example.com/api/r{(char)('a' + e)}",
                    $$"""{"price":{{round + 1}}.5,"when":"2024-01-0{{round + 1}}"}"""), "app.example.com");

        miner.RankAndPropose(minObservations: 5);
        var pending = store.Proposals.Where(p => p.Host == "app.example.com").ToList();
        Assert.True(pending.Count <= LawMiner.MaxPendingPerHost);
        Assert.All(pending.GroupBy(p => p.Kind), g => Assert.Equal(LawMiner.MaxPendingPerHostKind, g.Count()));
        var before = store.Proposals.First();

        for (var e = 0; e < 20; e++)
            miner.ObserveResponse(JsonGet($"https://app.example.com/api/r{(char)('a' + e)}", """{"price":9.5,"when":"2024-01-09"}"""), "app.example.com");
        miner.RankAndPropose(minObservations: 5);

        var after = store.Get(before.Id);
        Assert.NotNull(after);
        Assert.True(after.Observations > before.Observations);
    }

    [Fact]
    public void One_kind_cannot_take_every_slot_of_a_host()
    {
        var store = new LawProposalStore();
        var offers = Enumerable.Range(0, 20).Select(i => new LawProposal
        {
            Id = $"p{i}", Title = "t", Code = "// x", Source = "mining", Host = "a.test",
            Kind = i < 10 ? "dom-format" : $"k{i % 5}", Score = i < 10 ? 90 - i : 50 - i
        }).ToList();
        store.ApplyMining(offers, [], LawMiner.MaxPendingPerHost, LawMiner.MaxPendingPerHostKind);

        Assert.Equal(LawMiner.MaxPendingPerHostKind, store.Proposals.Count(p => p.Kind == "dom-format"));
        Assert.Equal(LawMiner.MaxPendingPerHost, store.Proposals.Count);
    }

    [Fact]
    public void Clear_empties_the_list_without_recording_a_decision()
    {
        var store = new LawProposalStore();
        var removed = new List<string>();
        store.Removed += removed.Add;
        store.Add(new LawProposal { Id = "p1", Title = "t", Code = "// x" });
        store.Add(new LawProposal { Id = "p2", Title = "t", Code = "// x" });

        Assert.Equal(2, store.Clear());
        Assert.Empty(store.Proposals);
        Assert.Equal(["p1", "p2"], removed);

        store.Add(new LawProposal { Id = "p1", Title = "t", Code = "// x" });
        Assert.NotNull(store.Get("p1"));
    }

    [Fact]
    public void Loading_an_old_list_keeps_only_the_best_mined_proposals_per_host()
    {
        var path = Path.Combine(Path.GetTempPath(), $"law-proposals-{Guid.NewGuid():N}.json");
        try
        {
            var old = new LawProposalStore();
            old.EnablePersistence(path);
            for (var i = 0; i < 20; i++)
                old.Add(new LawProposal { Id = $"m{i}", Title = "t", Code = "// x", Source = "mining", Host = "a.test", Score = i, Kind = $"k{i % 5}" });
            old.Add(new LawProposal { Id = "other", Title = "t", Code = "// x", Source = "mining", Host = "b.test" });

            var store = new LawProposalStore();
            store.EnablePersistence(path);
            Assert.Equal(LawMiner.MaxPendingPerHost, store.Proposals.Count(p => p.Host == "a.test"));
            Assert.NotNull(store.Get("m19"));
            Assert.Null(store.Get("m0"));
            Assert.NotNull(store.Get("other"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ClearProposals_resets_the_miner_so_cleared_proposals_do_not_come_straight_back()
    {
        var laws = new LawService();
        for (var i = 0; i < 6; i++)
            laws.Miner.ObserveResponse(JsonGet("https://shop.example.com/api/items", """{"id":1,"price":2.5}"""), "shop.example.com",
                $"https://shop.example.com/page{i % 3}");
        Assert.NotEmpty(laws.MineNow());

        Assert.True(laws.ClearProposals() > 0);
        Assert.Empty(laws.MineNow());
    }

    [Fact]
    public void Reject_unknown_id_returns_false_without_side_effects()
    {
        var store = new LawProposalStore();
        store.Add(new LawProposal
        {
            Id = "p1",
            Title = "t",
            Code = "// x"
        });

        Assert.True(store.Reject("p1"));
        Assert.False(store.Reject("p1"));
        Assert.False(store.Reject("unknown"));
    }

    [Fact]
    public void Console_errors_are_left_to_Shadow_and_not_proposed()
    {
        var store = new LawProposalStore();
        var miner = new LawMiner(store);
        for (var i = 0; i < 6; i++)
            miner.ObserveResponse(JsonGet("https://shop.example.com/api/items", """{"id":1}"""), "shop.example.com");

        miner.RankAndPropose(minObservations: 5);
        Assert.DoesNotContain(store.Proposals, x => x.Kind == "console-clean");
    }
}
