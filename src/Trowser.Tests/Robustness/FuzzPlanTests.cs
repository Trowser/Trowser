using Trowser.Robustness;
using Xunit;

namespace Trowser.Tests.Robustness;

public class FuzzPlanTests
{
    private static FuzzerOptions Options(string url, string? body = null,
        Dictionary<string, List<string>>? sets = null, Dictionary<string, FuzzerInjectionPoint>? points = null,
        FuzzerAttackType attack = FuzzerAttackType.Sniper, bool autoMark = false, string? defaultSet = null, bool allowDestructive = false) => new()
    {
        Request = new FuzzerRequestTemplate { Url = url, Method = body == null ? "GET" : "POST", Body = body },
        PayloadSets = sets ?? new(),
        InjectionPoints = points ?? new(),
        AttackType = attack,
        AutoMark = autoMark,
        DefaultPayloadSet = defaultSet,
        AllowDestructive = allowDestructive,
    };

    [Fact]
    public void Bare_FUZZ_without_any_set_uses_starter_quick_check_and_says_so()
    {
        var p = RequestFuzzer.Preview(Options("https://a.test/search?q=FUZZ"));
        Assert.Equal(RequestFuzzer.DefaultPayloadSetId, p.Positions.Single().PayloadSet);
        Assert.Contains(p.Notes, n => n.Contains("FUZZ: no payloadSet given, using starter/quick-check"));
    }

    [Fact]
    public void Marker_named_like_an_inline_set_uses_that_set()
    {
        var options = Options("https://a.test/?§P1§=§P2§",
            sets: new() { ["P1"] = ["a", "b"], ["P2"] = ["1", "2"] }, attack: FuzzerAttackType.Pitchfork);
        var p = RequestFuzzer.Preview(options);

        Assert.Equal(["P1", "P2"], p.Positions.Select(x => x.PayloadSet));
        Assert.Equal("https://a.test/?a=1", p.FirstUrl);
        Assert.Equal(2, p.Requests);
        Assert.DoesNotContain(p.Notes, n => n.Contains("not used"));
    }

    [Fact]
    public void Unused_inline_set_is_reported()
    {
        var p = RequestFuzzer.Preview(Options("https://a.test/?q=§Q§",
            sets: new() { ["alpha"] = ["a"], ["beta"] = ["b"] }));
        Assert.Equal("alpha", p.Positions.Single().PayloadSet);
        Assert.Contains(p.Notes, n => n.Contains("payloadSets 'beta' is not used"));
    }

    [Fact]
    public void Explicit_point_without_set_uses_top_level_default()
    {
        var p = RequestFuzzer.Preview(Options("https://a.test/?q=§Q§",
            points: new() { ["Q"] = new FuzzerInjectionPoint { BaseValue = "shoes" } }, defaultSet: "starter/types"));
        Assert.Equal("starter/types", p.Positions.Single().PayloadSet);
        Assert.Equal("https://a.test/?q=shoes", p.BaselineUrl);
    }

    [Fact]
    public void Preview_does_not_change_the_callers_options()
    {
        var options = Options("https://a.test/?q=FUZZ");
        RequestFuzzer.Preview(options);
        Assert.Empty(options.InjectionPoints);
    }

    [Fact]
    public void AutoMark_marks_query_and_json_with_base_values_and_auto_encoding()
    {
        var options = Options("https://a.test/users/§P1§?id=7&sort=asc", "{\"name\":\"bob\",\"age\":30}", autoMark: true,
            points: new() { ["P1"] = new FuzzerInjectionPoint { PayloadSet = "starter/types", BaseValue = "42" } });
        var p = RequestFuzzer.Preview(options);

        var byName = p.Positions.ToDictionary(x => x.Name);
        Assert.Equal(["P1", "P2", "P3", "P4", "P5"], p.Positions.Select(x => x.Name).OrderBy(x => x));
        Assert.Equal(("query", "7", "auto"), (byName["P2"].Location, byName["P2"].BaseValue, byName["P2"].Encoding));
        Assert.Equal(("query", "asc"), (byName["P3"].Location, byName["P3"].BaseValue));
        Assert.Equal(("json-string", "bob"), (byName["P4"].Location, byName["P4"].BaseValue));
        Assert.Equal(("json-value", "30"), (byName["P5"].Location, byName["P5"].BaseValue));
        Assert.Equal("starter/types", byName["P1"].PayloadSet);
        Assert.Equal("https://a.test/users/42?id=7&sort=asc", p.BaselineUrl);
        Assert.Equal("{\"name\":\"bob\",\"age\":30}", p.BaselineBody);
    }

    [Fact]
    public void AutoMark_leaves_parts_with_markers_alone_and_explains_plain_bodies()
    {
        var p = RequestFuzzer.Preview(Options("https://a.test/?q=FUZZ", "just text", autoMark: true));
        Assert.Equal(["FUZZ"], p.Positions.Select(x => x.Name));
        Assert.Contains(p.Notes, n => n.Contains("query already has markers"));
        Assert.Contains(p.Notes, n => n.Contains("body is not JSON or form data"));
    }

    [Fact]
    public void Destructive_builtin_payloads_need_aggressive()
    {
        var safe = RequestFuzzer.Preview(Options("https://a.test/?q=FUZZ", defaultSet: "sqli-basic"));
        var all = RequestFuzzer.Preview(Options("https://a.test/?q=FUZZ", defaultSet: "sqli-basic", allowDestructive: true));

        var destructive = FuzzerPayloads.CountDestructive("sqli-basic");
        Assert.True(destructive >= 3);
        Assert.Equal(all.Requests - destructive, safe.Requests);
        Assert.Contains(safe.Notes, n => n.Contains("destructive payload(s) skipped"));
        Assert.True(FuzzerPayloads.IsDestructive("'; DROP TABLE users--"));
        Assert.False(FuzzerPayloads.IsDestructive("' OR '1'='1"));
        Assert.Contains("partly-destructive", PayloadLibrary.Default.Find("sqli-basic", out _)!.Tags);
    }
}
