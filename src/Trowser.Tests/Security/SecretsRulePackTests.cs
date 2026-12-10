using Trowser.Security;
using Xunit;

namespace Trowser.Tests.Security;

public class SecretsRulePackTests
{
    private static SecretsRulePack Pack => SecretsRulePack.Builtin;

    public static IEnumerable<object[]> RuleIds() =>
        SecretsRulePack.Builtin.Rules.Select(r => new object[] { r.Id });

    [Fact]
    public void Pack_LoadsWithoutErrors()
    {
        Assert.Empty(Pack.Errors);
        Assert.InRange(Pack.Rules.Count, 80, 400);
        Assert.Equal(Pack.Rules.Count, Pack.Rules.Select(r => r.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Theory]
    [MemberData(nameof(RuleIds))]
    public void Rule_HasProvenanceAndValidRole(string id)
    {
        var rule = Pack.Rules.Single(r => r.Id == id);
        Assert.False(string.IsNullOrWhiteSpace(rule.Name));
        Assert.Contains(rule.Role, new[] { "leak", "public", "context" });
        Assert.Contains(rule.Source, new[] { "trowser", "secretsifter", "betterleaks", "gitleaks" });
        Assert.False(string.IsNullOrWhiteSpace(rule.License));
        Assert.NotEmpty(rule.Examples);
        if (rule.Role == "public")
            Assert.Equal("info", rule.Severity);
    }

    [Theory]
    [MemberData(nameof(RuleIds))]
    public void Rule_ExamplesMatchAndNegativeExamplesDoNot(string id)
    {
        var rule = Pack.Rules.Single(r => r.Id == id);
        foreach (var ex in rule.Examples)
            Assert.True(rule.Matches(ex).Any(), $"{id}: example should match: {ex}");
        foreach (var ex in rule.NegativeExamples)
            Assert.False(rule.Matches(ex).Any(), $"{id}: negative example should not match: {ex}");
    }

    [Theory]
    [MemberData(nameof(RuleIds))]
    public void Rule_KeywordPrefilterAdmitsEveryExample(string id)
    {
        var rule = Pack.Rules.Single(r => r.Id == id);
        foreach (var ex in rule.Examples)
            Assert.Contains(rule, Pack.CandidateRules(ex, SecretsRuleKinds.All));
    }

    [Fact]
    public void UserRules_OverrideBuiltinAndAreValidated()
    {
        var builtin = """
                      rules:
                      - id: acme-token
                        role: leak
                        severity: high
                        keywords: [acme_live_]
                        pattern: '\bacme_live_[a-z0-9]{12}\b'
                        examples: ['acme_live_q8w2e4r6t8y0']
                        source: trowser
                        license: MIT
                      """;
        var user = """
                   - id: acme-token
                     role: public
                     keywords: [acme_live_]
                     pattern: '\bacme_live_[a-z0-9]{12}\b'
                     examples: ['acme_live_q8w2e4r6t8y0']
                   - id: broken
                     pattern: '\bfoo_[a-z'
                   - id: lying
                     pattern: '\bbar_[0-9]{4}\b'
                     examples: ['bar_x']
                   """;
        var pack = SecretsRulePack.FromYaml(builtin, user);

        var rule = Assert.Single(pack.Rules);
        Assert.True(rule.IsUserRule);
        Assert.Equal("context", rule.EffectiveRole);
        Assert.Equal(1, pack.UserCount);
        Assert.Equal(2, pack.Errors.Count);
        Assert.Contains(pack.Errors, e => e.Contains("broken", StringComparison.Ordinal));
        Assert.Contains(pack.Errors, e => e.Contains("lying", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("const k = \"sk_live_EXAMPLEKEY00000000000000\";")]
    [InlineData("key=\"AKIAIOSFODNN7EXAMPLE\"")]
    [InlineData("token: \"ghp_${GITHUB_TOKEN_FROM_ENVIRONMENT_x}\"")]
    public void Scan_DropsPlaceholderValues(string text)
    {
        Assert.DoesNotContain(Pack.Scan(text), h => h.Rule.Role == "leak");
    }

    [Fact]
    public void Scan_DemotesConnectionUrlWithoutCredentials()
    {
        var hit = Assert.Single(Pack.Scan("REDIS_URL=\"redis://cache.internal.test:6379/0\""));
        Assert.True(hit.Demoted);
    }
}
