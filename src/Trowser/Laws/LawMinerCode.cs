using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Trowser.Security;

namespace Trowser.Laws;

/// <summary>
/// Builds the C# of mined Laws. Every value that came from a site (hosts, paths, field names, selectors,
/// enum values) goes through <see cref="Escape"/> so it stays inside a string literal.
/// </summary>
internal static class LawMinerCode
{
    /// <summary>Escapes text for a C# string literal (URLs are attacker-controlled; never let them break out).</summary>
    public static string Escape(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
        {
            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                default:
                    if (char.IsControl(c) || c is '\u2028' or '\u2029' or '\u0085')
                        sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else sb.Append(c);
                    break;
            }
        }
        return sb.ToString();
    }

    /// <summary>A quoted C# string literal.</summary>
    public static string Lit(string s) => "\"" + Escape(s) + "\"";

    public static string Num(double v) => v.ToString("R", CultureInfo.InvariantCulture);

    /// <summary>
    /// For a mined endpoint with an id segment (<c>/api/orders/*</c>): a guard that keeps the Law on that endpoint.
    /// In a Law pattern <c>*</c> spans slashes, so without it <c>/api/orders/42/lines</c> would match as well.
    /// Empty for paths without <c>*</c>.
    /// </summary>
    public static string SegmentGuard(string path) =>
        path.Contains('*') ? $" && r.Path.TrimEnd('/').Count(c => c == '/') == {path.TrimEnd('/').Count(c => c == '/')}" : "";

    /// <summary>
    /// Field names the generated path syntax can address: no dots, brackets or spaces (JsonFacts paths are
    /// <c>a.b[0].c</c>), and short enough to read.
    /// </summary>
    public static bool IsAddressableField(string name) =>
        name.Length is > 0 and <= 64
        && (char.IsLetter(name[0]) || name[0] is '_' or '$')
        && name.All(c => char.IsLetterOrDigit(c) || c is '_' or '$' or '-');

    /// <summary>
    /// The expression that checks <paramref name="leaf"/> at a mined JSON path. <c>[*]</c> segments become
    /// <c>Each</c> over the array; a missing array is not a violation (the non-null Law covers presence).
    /// <paramref name="leaf"/> gets the facts variable and the item-relative path.
    /// </summary>
    public static string JsonExpr(IReadOnlyList<string> segments, Func<string, string, string> leaf, string root = "r.Json")
    {
        var depth = 0;
        return Build(root, segments, 0);

        string Build(string facts, IReadOnlyList<string> segs, int start)
        {
            var star = -1;
            for (var i = start; i < segs.Count; i++)
            {
                if (segs[i] == "[*]")
                {
                    star = i;
                    break;
                }
            }

            if (star < 0)
                return leaf(facts, string.Join('.', segs.Skip(start)));

            var arrayPath = string.Join('.', segs.Skip(start).Take(star - start));
            var v = ((char)('a' + depth++)).ToString();
            var inner = Build(v, segs, star + 1);
            return $"({facts}.Kind({Lit(arrayPath)}) != \"array\" || {facts}.Each({Lit(arrayPath)}, {v} => {inner}))";
        }
    }

    /// <summary>Human path: <c>items[*].price</c>.</summary>
    public static string DisplayPath(IReadOnlyList<string> segments)
    {
        var sb = new StringBuilder();
        foreach (var s in segments)
        {
            if (s == "[*]")
                sb.Append("[*]");
            else
            {
                if (sb.Length > 0)
                    sb.Append('.');
                sb.Append(s);
            }
        }
        return sb.Length == 0 ? "(root)" : sb.ToString();
    }

    /// <summary>
    /// Replaces every <c>.Severity(...)</c> in the proposal code; when there is none, adds one to the last
    /// statement (mined proposals end with their one Law).
    /// </summary>
    public static string WithSeverity(string code, Severity severity)
    {
        var target = $".Severity(Severity.{severity})";
        var rx = new Regex(@"\.Severity\(\s*(?:Severity\.)?\w+\s*\)", RegexOptions.CultureInvariant);
        if (rx.IsMatch(code))
            return rx.Replace(code, target);
        var trimmed = code.TrimEnd();
        if (!trimmed.EndsWith(';'))
            return code;
        return trimmed[..^1] + Environment.NewLine + "    " + target + ";" + Environment.NewLine;
    }

    // ---- value formats (JSON strings and page text) ----

    public static readonly (string Name, string Pattern)[] Formats =
    [
        ("email", @"^[^@\s]+@[^@\s]+\.[^@\s]+$"),
        ("uuid", @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"),
        ("ISO date", @"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"),
        ("URL", @"^(?:https?://|/)\S*$"),
        ("currency amount", @"^(?:[$€£¥]\s?-?\d[\d.,\s]*\d|-?\d[\d.,\s]*\d?\s?(?:[$€£¥]|kr|[A-Z]{3}))$")
    ];

    private static readonly Regex[] FormatRegexes = Formats
        .Select(f => new Regex(f.Pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50)))
        .ToArray();

    /// <summary>Bit set of the <see cref="Formats"/> the value matches.</summary>
    public static int MatchFormats(string value)
    {
        if (value.Length is 0 or > 200)
            return 0;
        var bits = 0;
        for (var i = 0; i < FormatRegexes.Length; i++)
        {
            try
            {
                if (FormatRegexes[i].IsMatch(value))
                    bits |= 1 << i;
            }
            catch (RegexMatchTimeoutException)
            {
                /* treat as no match */
            }
        }
        return bits;
    }
}
