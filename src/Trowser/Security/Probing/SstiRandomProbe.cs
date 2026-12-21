using System.Text.RegularExpressions;

namespace Trowser.Security.Probing;

/// <summary>
/// Random-operand template probes. The expected product is random and wrapped in random delimiters, so a page that
/// already contains "49" (or echoes the payload) can never match.
/// </summary>
public static class SstiRandomProbe
{
    /// <summary>Expression wrappers; <c>EXPR</c> is replaced with <c>a*b</c>. Covers the common engine families.</summary>
    public static readonly string[] Formats =
    [
        "{{EXPR}}",
        "${EXPR}",
        "#{EXPR}",
        "<%= EXPR %>",
        "{{=EXPR}}",
        "@(EXPR)",
        "${{EXPR}}",
        "{% print(EXPR) %}",
        "[[${EXPR}]]",
        "{{ EXPR }}",
        "#set($x=EXPR)$x",
        "{% widthratio {A} 1 {B} %}",
        "{@math key=\"{A}\" method=\"multiply\" operand=\"{B}\"/}",
        "*{EXPR}",
        "<%- EXPR %>",
        "<#assign x=EXPR>${x}",
        "{math equation=\"{A}*{B}\"}"
    ];

    public sealed record Probe(string Payload, string Format, int A, int B, string Open, string Close)
    {
        public int Product => A * B;

        /// <summary>The evaluated form: delimiters around the product only. Unevaluated echo contains the operands instead.</summary>
        public Regex EvaluatedRx => new(
            Regex.Escape(Open) + @"\s*" + Product + @"\s*" + Regex.Escape(Close), RegexOptions.Compiled);
    }

    public static Probe Create(string format, Random? rng = null)
    {
        rng ??= Random.Shared;
        var a = rng.Next(101, 990);
        var b = rng.Next(101, 990);
        var open = "zj" + RandomLetters(rng, 4);
        var close = RandomLetters(rng, 4) + "zj";
        var expr = format.Replace("EXPR", $"{a}*{b}", StringComparison.Ordinal)
            .Replace("{A}", a.ToString(), StringComparison.Ordinal)
            .Replace("{B}", b.ToString(), StringComparison.Ordinal);
        return new Probe(open + expr + close, format, a, b, open, close);
    }

    /// <summary>True when the delimited product appears in <paramref name="probeBody"/> and the payload itself was not just echoed.</summary>
    public static bool Evaluated(Probe probe, string? baselineBody, string? probeBody)
    {
        if (string.IsNullOrEmpty(probeBody)) return false;
        if (!probe.EvaluatedRx.IsMatch(probeBody)) return false;
        return string.IsNullOrEmpty(baselineBody) || !probe.EvaluatedRx.IsMatch(baselineBody);
    }

    /// <summary>Engine families that evaluate <paramref name="format"/>; the hit format narrows the engine for follow-up.</summary>
    public static string EngineFamily(string format) => format switch
    {
        "{{EXPR}}" or "{{ EXPR }}" => "jinja2/twig/nunjucks/handlebars-helpers",
        "{% print(EXPR) %}" => "jinja2/nunjucks",
        "${EXPR}" => "freemarker/velocity/mako/el/js-template-literal",
        "#{EXPR}" => "pug/ruby-erb-interp/spring-el",
        "<%= EXPR %>" or "<%- EXPR %>" => "erb/ejs/asp",
        "{{=EXPR}}" => "dot",
        "@(EXPR)" => "razor",
        "${{EXPR}}" => "jinja-in-js/github-expr",
        "[[${EXPR}]]" or "*{EXPR}" => "thymeleaf",
        "#set($x=EXPR)$x" => "velocity",
        "{% widthratio {A} 1 {B} %}" => "django",
        "{@math key=\"{A}\" method=\"multiply\" operand=\"{B}\"/}" => "dust",
        "<#assign x=EXPR>${x}" => "freemarker",
        "{math equation=\"{A}*{B}\"}" => "smarty",
        _ => "unknown"
    };

    private static string RandomLetters(Random rng, int n)
    {
        var chars = new char[n];
        for (var i = 0; i < n; i++) chars[i] = (char)('a' + rng.Next(26));
        return new string(chars);
    }
}
