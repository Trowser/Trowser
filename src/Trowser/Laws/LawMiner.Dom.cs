using System.Globalization;
using System.Text.RegularExpressions;

namespace Trowser.Laws;

/// <summary>A small, bounded read of a rendered page taken after a Light Shadow run, for mining.</summary>
public sealed class LawPageSample
{
    public string Url { get; set; } = "";

    /// <summary>Elements with a stable selector (<c>[data-testid]</c>, <c>#id</c>, landmarks, unique classes) and their trimmed text; one selector per element.</summary>
    public List<LawPageSampleItem> Items { get; set; } = [];

    /// <summary>Table columns: header, row selector, cell texts.</summary>
    public List<LawPageSampleColumn> Columns { get; set; } = [];
}

public sealed class LawPageSampleItem
{
    public string Selector { get; set; } = "";
    public string Text { get; set; } = "";
}

public sealed class LawPageSampleColumn
{
    /// <summary>Row selector, e.g. <c>#orders tbody tr</c>.</summary>
    public string Rows { get; set; } = "";

    /// <summary>1-based column index (<c>td:nth-child(k)</c>).</summary>
    public int Index { get; set; }

    public string Header { get; set; } = "";

    /// <summary>Cell texts of the first rows (bounded by the sampler).</summary>
    public List<string> Cells { get; set; } = [];
}

/// <summary>Page mining: value formats, table columns that are always filled, page↔response relations, sums.</summary>
public sealed partial class LawMiner
{
    private const int MaxDomSelectorsTracked = 3000;
    private const int MaxRelationsTracked = 2000;
    private const int MaxMoneyValuesForSums = 30;
    private const int MinDomSamples = 3;
    private const int MaxDomProposalsPerHostKind = 10;

    private sealed class FormatStats
    {
        public string? Regex;
        public string? Shape;
        public bool Mismatch;
        public int Samples;
        public readonly HashSet<string> Values = new(StringComparer.Ordinal);
        public readonly HashSet<string> Paths = new(StringComparer.OrdinalIgnoreCase);
    }

    private sealed class ColumnStats
    {
        public string Header = "";
        public int Samples, Rows, Empty;
        public readonly HashSet<string> Paths = new(StringComparer.OrdinalIgnoreCase);
    }

    private sealed class RelationStats
    {
        public int Holds, Counter;
        public readonly HashSet<string> Values = new(StringComparer.Ordinal);
        public readonly HashSet<string> Paths = new(StringComparer.OrdinalIgnoreCase);
    }

    // host|selector → value format
    private readonly Dictionary<string, FormatStats> _domFormats = new(StringComparer.Ordinal);
    // host|rows|k → empty cells
    private readonly Dictionary<string, ColumnStats> _domColumns = new(StringComparer.Ordinal);
    // host|selector|endpointKey|jsonPath → DOM value equals a response field
    private readonly Dictionary<string, RelationStats> _domJsonEqual = new(StringComparer.Ordinal);
    // host|total|term1+term2(+term3) or host|total|col:rows|k → total is a sum
    private readonly Dictionary<string, RelationStats> _domSums = new(StringComparer.Ordinal);

    private void ResetDom()
    {
        _domFormats.Clear();
        _domColumns.Clear();
        _domJsonEqual.Clear();
        _domSums.Clear();
    }

    /// <summary>Feeds one page sample (taken after a Light Shadow run) to the miner.</summary>
    public void ObservePage(LawPageSample sample)
    {
        if (!Uri.TryCreate(sample.Url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
            return;
        var host = uri.Host;
        var pagePath = NormalizeEndpointPath(uri.AbsolutePath);
        var pageKey = PageKey(sample.Url);
        var items = sample.Items
            .Where(i => !string.IsNullOrWhiteSpace(i.Selector) && i.Selector.Length <= 200)
            .GroupBy(i => i.Selector, StringComparer.Ordinal)
            .Select(g => g.First())
            .Take(300)
            .ToList();

        lock (_lock)
        {
            ObserveFormats(host, pagePath, items);
            ObserveColumns(host, pagePath, sample.Columns);

            var money = new List<(string Selector, double Value)>();
            foreach (var item in items)
            {
                if (item.Text.Length is > 0 and <= 40 && item.Text.Any(char.IsDigit)
                    && LawNumberParser.TryParseMoney(item.Text, out var v) && !double.IsNaN(v))
                    money.Add((item.Selector, v));
            }

            ObserveJsonRelations(host, pagePath, pageKey, money);
            ObserveSums(host, pagePath, money, sample.Columns);
        }
    }

    private void ObserveFormats(string host, string pagePath, List<LawPageSampleItem> items)
    {
        foreach (var item in items)
        {
            var text = item.Text;
            if (text.Length is 0 or > 40 || !text.Any(char.IsDigit))
                continue;
            var key = $"{host}|{item.Selector}";
            if (!_domFormats.TryGetValue(key, out var st))
            {
                if (_domFormats.Count >= MaxDomSelectorsTracked)
                    continue;
                _domFormats[key] = st = new FormatStats();
            }
            if (st.Mismatch)
                continue;
            var (regex, shape) = ValueShape(text);
            st.Samples++;
            st.Paths.Add(pagePath);
            if (st.Values.Count < 4)
                st.Values.Add(text);
            if (regex == null || (st.Regex != null && st.Regex != regex))
            {
                st.Mismatch = true;
                continue;
            }
            st.Regex = regex;
            st.Shape = shape;
        }
    }

    private static readonly Regex DateLike = new(@"^\d{1,4}([-./])\d{1,2}\1\d{1,4}$", RegexOptions.CultureInvariant);
    private static readonly Regex NumberToken = new(@"-?\d(?:[\d\s\u00a0.,'’]*\d)?", RegexOptions.CultureInvariant);

    /// <summary>
    /// A regex that matches <paramref name="text"/> and others of the same shape (same currency sign/unit,
    /// same decimal separator and number of decimals), plus a readable name; null when the text has no clear shape.
    /// </summary>
    internal static (string? Regex, string? Shape) ValueShape(string text)
    {
        text = text.Trim();
        if (DateLike.IsMatch(text))
        {
            var rx = "^" + Regex.Replace(Regex.Escape(text), @"\d+", m => $"\\d{{{m.Length}}}") + "$";
            var shape = Regex.Replace(text, @"\d", "9");
            return (rx, "date " + shape);
        }

        var tokens = NumberToken.Matches(text);
        if (tokens.Count != 1)
            return (null, null);
        var token = tokens[0];
        var prefix = text[..token.Index].Trim();
        var suffix = text[(token.Index + token.Length)..].Trim();
        if (prefix.Length > 12 || suffix.Length > 12 || prefix.Any(char.IsDigit) || suffix.Any(char.IsDigit))
            return (null, null);

        var number = token.Value;
        var fraction = Regex.Match(number, @"[.,](\d{1,2})$");
        var hasGrouping = Regex.IsMatch(fraction.Success ? number[..fraction.Index] : number, @"[\s\u00a0.,'’]");
        if (!fraction.Success && hasGrouping && !Regex.IsMatch(number, @"^-?\d{1,3}(?:[\s\u00a0.,'’]\d{3})+$"))
            return (null, null);

        var body = fraction.Success
            ? $@"-?\d(?:[\d\s\u00a0.,'’]*\d)?{Regex.Escape(fraction.Value[..1])}\d{{{fraction.Groups[1].Length}}}"
            : @"-?\d(?:[\d\s\u00a0.,'’]*\d)?";
        var pre = prefix.Length == 0 ? "" : Regex.Escape(prefix) + @"\s?";
        var post = suffix.Length == 0 ? "" : @"\s?" + Regex.Escape(suffix);
        var regex = "^" + pre + body + post + "$";

        var name = (prefix, suffix) switch
        {
            ({ Length: > 0 }, _) => $"{prefix} amount",
            (_, { Length: > 0 }) => $"amount in {suffix}",
            _ => "number"
        };
        if (fraction.Success)
            name += $" with {fraction.Groups[1].Length} decimal(s) after '{fraction.Value[0]}'";
        return (regex, name);
    }

    private void ObserveColumns(string host, string pagePath, List<LawPageSampleColumn> columns)
    {
        foreach (var col in columns.Take(60))
        {
            if (string.IsNullOrWhiteSpace(col.Rows) || col.Index < 1 || col.Cells.Count == 0)
                continue;
            var key = $"{host}|{col.Rows}|{col.Index}";
            if (!_domColumns.TryGetValue(key, out var st))
            {
                if (_domColumns.Count >= MaxDomSelectorsTracked)
                    continue;
                _domColumns[key] = st = new ColumnStats { Header = col.Header };
            }
            st.Samples++;
            st.Rows += col.Cells.Count;
            st.Empty += col.Cells.Count(c => string.IsNullOrWhiteSpace(c));
            st.Paths.Add(pagePath);
        }
    }

    private void ObserveJsonRelations(string host, string pagePath, string pageKey, List<(string Selector, double Value)> money)
    {
        if (!_pageLeaves.TryGetValue(pageKey, out var byEndpoint) || money.Count == 0)
            return;

        var values = money.ToDictionary(m => m.Selector, m => m.Value, StringComparer.Ordinal);

        // Existing relations: check them against this page first (counterexamples).
        foreach (var (key, st) in _domJsonEqual)
        {
            var parts = key.Split('\u001f');
            if (parts.Length != 4 || !string.Equals(parts[0], host, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!values.TryGetValue(parts[1], out var domValue) || !byEndpoint.TryGetValue(parts[2], out var leaves))
                continue;
            var leaf = leaves.FirstOrDefault(l => l.Path == parts[3]);
            if (leaf.Path == null)
                continue;
            if (Math.Abs(leaf.Value - domValue) < 0.005)
            {
                st.Holds++;
                st.Paths.Add(pagePath);
                if (st.Values.Count < 4)
                    st.Values.Add(domValue.ToString("R", CultureInfo.InvariantCulture));
            }
            else
                st.Counter++;
        }

        // New candidates.
        foreach (var (sel, v) in money)
        {
            if (Math.Abs(v) < 10 && v % 1 == 0)
                continue;
            foreach (var (endpointKey, leaves) in byEndpoint)
            {
                foreach (var (path, leafValue) in leaves)
                {
                    if (Math.Abs(leafValue - v) >= 0.005)
                        continue;
                    var key = string.Join('\u001f', host, sel, endpointKey, path);
                    if (_domJsonEqual.ContainsKey(key) || _domJsonEqual.Count >= MaxRelationsTracked)
                        continue;
                    var st = new RelationStats { Holds = 1 };
                    st.Paths.Add(pagePath);
                    st.Values.Add(v.ToString("R", CultureInfo.InvariantCulture));
                    _domJsonEqual[key] = st;
                }
            }
        }
    }

    private void ObserveSums(string host, string pagePath, List<(string Selector, double Value)> money, List<LawPageSampleColumn> columns)
    {
        var values = money.ToDictionary(m => m.Selector, m => m.Value, StringComparer.Ordinal);
        var columnSums = new Dictionary<string, double>(StringComparer.Ordinal);
        foreach (var col in columns.Take(60))
        {
            if (col.Cells.Count < 2)
                continue;
            double sum = 0;
            var ok = true;
            foreach (var cell in col.Cells)
            {
                if (!LawNumberParser.TryParseMoney(cell, out var c) || double.IsNaN(c))
                {
                    ok = false;
                    break;
                }
                sum += c;
            }
            if (ok)
                columnSums[$"col:{col.Rows}|{col.Index}"] = sum;
        }

        bool TermValue(string term, out double v)
        {
            if (term.StartsWith("col:", StringComparison.Ordinal))
                return columnSums.TryGetValue(term, out v);
            return values.TryGetValue(term, out v);
        }

        foreach (var (key, st) in _domSums)
        {
            var parts = key.Split('\u001f');
            if (parts.Length < 3 || !string.Equals(parts[0], host, StringComparison.OrdinalIgnoreCase) || !values.TryGetValue(parts[1], out var total))
                continue;
            double sum = 0;
            var all = true;
            foreach (var term in parts.Skip(2))
            {
                if (!TermValue(term, out var t))
                {
                    all = false;
                    break;
                }
                sum += t;
            }
            if (!all)
                continue;
            if (Math.Abs(sum - total) < 0.005)
            {
                st.Holds++;
                st.Paths.Add(pagePath);
                if (st.Values.Count < 4)
                    st.Values.Add(total.ToString("R", CultureInfo.InvariantCulture));
            }
            else
                st.Counter++;
        }

        var terms = money.Take(MaxMoneyValuesForSums).ToList();
        foreach (var (totalSel, total) in terms)
        {
            if (total <= 0)
                continue;
            foreach (var (colKey, colSum) in columnSums)
            {
                if (Math.Abs(colSum - total) < 0.005)
                    AddSum(host, pagePath, total, totalSel, [colKey]);
            }

            var others = terms.Where(t => t.Selector != totalSel && t.Value != 0 && Math.Abs(t.Value) < total).ToList();
            for (var i = 0; i < others.Count; i++)
            {
                for (var j = i + 1; j < others.Count; j++)
                {
                    var two = others[i].Value + others[j].Value;
                    if (Math.Abs(two - total) < 0.005)
                        AddSum(host, pagePath, total, totalSel, [others[i].Selector, others[j].Selector]);
                    for (var k = j + 1; k < others.Count; k++)
                    {
                        if (Math.Abs(two + others[k].Value - total) < 0.005)
                            AddSum(host, pagePath, total, totalSel, [others[i].Selector, others[j].Selector, others[k].Selector]);
                    }
                }
            }
        }
    }

    private void AddSum(string host, string pagePath, double total, string totalSel, string[] terms)
    {
        var key = string.Join('\u001f', new[] { host, totalSel }.Concat(terms.OrderBy(t => t, StringComparer.Ordinal)));
        if (_domSums.ContainsKey(key) || _domSums.Count >= MaxRelationsTracked)
            return;
        var st = new RelationStats { Holds = 1 };
        st.Paths.Add(pagePath);
        st.Values.Add(total.ToString("R", CultureInfo.InvariantCulture));
        _domSums[key] = st;
    }

    // ---- proposals ----

    private void ProposeDom(int minObservations)
    {
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        bool Room(string kind, string host)
        {
            var k = kind + "|" + host;
            var n = counts.GetValueOrDefault(k);
            if (n >= MaxDomProposalsPerHostKind)
                return false;
            counts[k] = n + 1;
            return true;
        }

        // A value the page shows from the API (or as a sum) already pins its format; a format Law next to it is a duplicate.
        var related = ProposeDomJsonEqual(Room);
        related.UnionWith(ProposeDomSums(Room));
        ProposeDomFormats(Room, related);
        ProposeDomColumns(Room, minObservations);
    }

    private LawProposal DomProposal(string kind, string id, string host, string title, string code, int observations,
        IReadOnlyCollection<string> paths, string subject, string rationale, string[] evidence) => new()
    {
        Id = id,
        Title = title,
        Code = code,
        Source = "mining",
        Kind = kind,
        Observations = observations,
        Counterexamples = 0,
        Host = host,
        Pages = paths.Count,
        Score = Score(kind, observations, paths.Count, host, paths),
        SimilarityKey = SimilarityKey(kind, host, subject),
        Rationale = rationale,
        Evidence = evidence
    };

    /// <summary>The page trigger for a Law seen on <paramref name="paths"/>: one path → that path, otherwise every page.</summary>
    private static string PageTrigger(IReadOnlyCollection<string> paths) =>
        paths.Count == 1 ? $"\n    .OnPage({LawMinerCode.Lit(paths.First())})" : "";

    /// <param name="related">host|selector pairs already covered by a page↔response or sum proposal.</param>
    private void ProposeDomFormats(Func<string, string, bool> room, HashSet<string> related)
    {
        foreach (var (key, st) in _domFormats)
        {
            var subject = "dom-format|" + key;
            if (st.Mismatch || related.Contains(key))
            {
                RetractVariant(subject);
                continue;
            }
            if (st.Samples < MinDomSamples || st.Values.Count < 2 || st.Regex == null)
                continue;
            var parts = key.Split('|', 2);
            var (host, sel) = (parts[0], parts[1]);
            if (!room("dom-format", host))
                continue;
            var title = $"{sel} is always formatted as {st.Shape}";
            var code = $"""
                Site({LawMinerCode.Lit(host)});

                Law({LawMinerCode.Lit(title)}){PageTrigger(st.Paths)}
                    .When(p => p.Exists({LawMinerCode.Lit(sel)}))
                    .Expect(p => Regex.IsMatch(p.Text({LawMinerCode.Lit(sel)}), {LawMinerCode.Lit(st.Regex)}))
                    .Severity(Severity.Low);
                """;
            OfferVariant(subject, DomProposal("dom-format", $"mining:dom-format:{key}|{StableHash(st.Regex)}", host, title, code, st.Samples, st.Paths,
                sel, $"'{sel}' had the same shape ({st.Shape}) on {st.Samples} samples, e.g. {string.Join(", ", st.Values.Take(3).Select(v => "\"" + v + "\""))}.",
                [$"Samples: {st.Samples}; distinct values: {st.Values.Count}+.", "Differently formatted values: 0."]));
        }
    }

    /// <summary>One proposal per table: the columns that never had an empty cell, checked together.</summary>
    private void ProposeDomColumns(Func<string, string, bool> room, int minObservations)
    {
        foreach (var table in _domColumns.GroupBy(kv => kv.Key[..kv.Key.LastIndexOf('|')], StringComparer.Ordinal))
        {
            var firstBar = table.Key.IndexOf('|');
            var host = table.Key[..firstBar];
            var rows = table.Key[(firstBar + 1)..];
            var subject = "dom-table-filled|" + table.Key;
            var filled = table
                .Where(kv => kv.Value.Empty == 0 && kv.Value.Samples >= MinDomSamples && kv.Value.Rows >= Math.Max(10, 2 * minObservations))
                .Select(kv => (Index: int.Parse(kv.Key[(kv.Key.LastIndexOf('|') + 1)..], CultureInfo.InvariantCulture), St: kv.Value))
                .OrderBy(c => c.Index)
                .ToList();
            if (filled.Count == 0)
            {
                RetractVariant(subject);
                continue;
            }
            if (!room("dom-table-filled", host))
                continue;

            string Label((int Index, ColumnStats St) c) =>
                string.IsNullOrWhiteSpace(c.St.Header) ? $"column {c.Index}" : $"'{Shorten(c.St.Header)}'";
            var labels = filled.Select(Label).ToList();
            var shown = string.Join(", ", labels.Take(4)) + (labels.Count > 4 ? $" (+{labels.Count - 4} more)" : "");
            var title = filled.Count == 1 ? $"{shown} of {rows} is never empty" : $"{shown} of {rows} are never empty";
            var checks = string.Join(" && ", filled.Select(c => $"row.Text({LawMinerCode.Lit($"td:nth-child({c.Index})")}) != \"\""));
            var paths = filled.SelectMany(c => c.St.Paths).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var rowCount = filled.Min(c => c.St.Rows);
            var samples = filled.Min(c => c.St.Samples);
            var code = $"""
                Site({LawMinerCode.Lit(host)});

                Law({LawMinerCode.Lit(title)}){PageTrigger(paths)}
                    .When(p => p.Exists({LawMinerCode.Lit(rows)}))
                    .Expect(p => p.Every({LawMinerCode.Lit(rows)}, row => {checks}))
                    .Severity(Severity.Low);
                """;
            var columnsKey = string.Join(",", filled.Select(c => c.Index));
            OfferVariant(subject, DomProposal("dom-table-filled", $"mining:dom-table-filled:{table.Key}|{columnsKey}", host, title, code, rowCount, paths,
                rows, $"In {rows}, {string.Join(", ", labels)} had a value in all {rowCount}+ rows over {samples}+ samples.",
                [$"Rows checked: {rowCount}+; samples: {samples}+.", "Empty cells in these columns: 0."]));
        }
    }

    /// <returns>host|selector of every page value covered by a proposal.</returns>
    private HashSet<string> ProposeDomJsonEqual(Func<string, string, bool> room)
    {
        var covered = new HashSet<string>(StringComparer.Ordinal);
        var qualifying = new List<(string Key, RelationStats St, string[] Parts)>();
        foreach (var (key, st) in _domJsonEqual)
        {
            var subject = "dom-json-equal|" + key;
            if (st.Counter > 0)
            {
                RetractVariant(subject);
                continue;
            }
            if (st.Holds < MinDomSamples || st.Values.Count < 2)
                continue;
            qualifying.Add((key, st, key.Split('\u001f')));
        }

        // One relation per page value: when '#price' matched both price and priceInclTax, keep the best-supported one.
        foreach (var group in qualifying.GroupBy(q => q.Parts[0] + "|" + q.Parts[1], StringComparer.Ordinal))
        {
            var best = group.OrderByDescending(q => q.St.Holds).ThenBy(q => q.Parts[3].Length).ThenBy(q => q.Key, StringComparer.Ordinal).First();
            foreach (var other in group.Where(q => q.Key != best.Key))
                RetractVariant("dom-json-equal|" + other.Key);

            var (key, st, parts) = best;
            var (host, sel, endpointKey, path) = (parts[0], parts[1], parts[2], parts[3]);
            var ep = endpointKey.Split('|', 3);
            if (ep.Length < 3 || !room("dom-json-equal", host))
                continue;
            covered.Add(host + "|" + sel);
            var pattern = ep[1] + " " + ep[2];
            var title = $"{sel} shows {path} from {pattern}";
            var code = $"""
                Site({LawMinerCode.Lit(host)});

                Law({LawMinerCode.Lit(title)}){PageTrigger(st.Paths)}
                    .When(p => p.Exists({LawMinerCode.Lit(sel)}) && p.HasResponse({LawMinerCode.Lit(pattern)}) && p.Response({LawMinerCode.Lit(pattern)}).Json.Kind({LawMinerCode.Lit(path)}) == "number")
                    .Expect(p => Math.Abs(p.Money({LawMinerCode.Lit(sel)}) - p.Response({LawMinerCode.Lit(pattern)}).Json.Number({LawMinerCode.Lit(path)})) < 0.005)
                    .Severity(Severity.Medium);
                """;
            OfferVariant("dom-json-equal|" + key, DomProposal("dom-json-equal", $"mining:dom-json-equal:{StableHash(key)}", host, title, code, st.Holds, st.Paths,
                sel + "|" + path, $"On {st.Holds} page loads the number in '{sel}' equalled '{path}' in the {pattern} response (values {string.Join(", ", st.Values.Take(3))}).",
                [$"Page loads where both were present: {st.Holds}; distinct values: {st.Values.Count}.", "Mismatches: 0."]));
        }
        return covered;
    }

    /// <returns>host|selector of every total covered by a proposal.</returns>
    private HashSet<string> ProposeDomSums(Func<string, string, bool> room)
    {
        var covered = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (key, st) in _domSums)
        {
            var subject = "dom-sum|" + key;
            if (st.Counter > 0)
            {
                RetractVariant(subject);
                continue;
            }
            if (st.Holds < MinDomSamples || st.Values.Count < 2)
                continue;
            var parts = key.Split('\u001f');
            var host = parts[0];
            var total = parts[1];
            var terms = parts.Skip(2).ToList();
            if (!room("dom-sum", host))
                continue;
            covered.Add(host + "|" + total);

            string TermExpr(string t)
            {
                if (!t.StartsWith("col:", StringComparison.Ordinal))
                    return $"p.Money({LawMinerCode.Lit(t)})";
                var bar = t.LastIndexOf('|');
                var cells = $"{t[4..bar]} td:nth-child({t[(bar + 1)..]})";
                return $"p.Amounts({LawMinerCode.Lit(cells)}).Sum()";
            }

            string TermLabel(string t)
            {
                if (!t.StartsWith("col:", StringComparison.Ordinal))
                    return t;
                var bar = t.LastIndexOf('|');
                return $"column {t[(bar + 1)..]} of {t[4..bar]}";
            }

            var guards = new[] { total }.Concat(terms.Where(t => !t.StartsWith("col:", StringComparison.Ordinal)))
                .Select(s => $"p.Exists({LawMinerCode.Lit(s)})");
            var title = $"{total} is the sum of {string.Join(" + ", terms.Select(TermLabel))}";
            var code = $"""
                Site({LawMinerCode.Lit(host)});

                Law({LawMinerCode.Lit(title)}){PageTrigger(st.Paths)}
                    .When(p => {string.Join(" && ", guards)})
                    .Expect(p => Math.Abs({string.Join(" + ", terms.Select(TermExpr))} - p.Money({LawMinerCode.Lit(total)})) < 0.005)
                    .Severity(Severity.Medium);
                """;
            OfferVariant(subject, DomProposal("dom-sum", $"mining:dom-sum:{StableHash(key)}", host, title, code, st.Holds, st.Paths,
                total, $"On {st.Holds} page loads '{total}' equalled {string.Join(" + ", terms.Select(TermLabel))} (totals {string.Join(", ", st.Values.Take(3))}).",
                [$"Page loads checked: {st.Holds}; distinct totals: {st.Values.Count}.", "Mismatches: 0."]));
        }
        return covered;
    }

    private static string Shorten(string s) => s.Length <= 30 ? s : s[..27] + "...";
}
