using System.Text.Json;
using Trowser.Automation;

namespace Trowser.Laws;

/// <summary>Response-body mining: per-endpoint statistics for every JSON path (<c>items[*].price</c>).</summary>
public sealed partial class LawMiner
{
    private const int MaxJsonDepth = 6;
    private const int MaxArrayItemsSampled = 20;
    private const int MaxPathsPerEndpoint = 200;
    private const int MaxJsonEndpoints = 500;
    private const int MaxDistinctStrings = 8;
    private const int MaxIdsPerArray = 1000;

    /// <summary>Per kind, how many proposals one endpoint may produce (keeps a wide response from flooding the list).</summary>
    private const int MaxJsonProposalsPerEndpointKind = 6;

    private readonly Dictionary<string, JsonEndpointStats> _json = new(StringComparer.Ordinal);

    /// <summary>Proposal currently offered for a (kind, subject); a changed fact retracts the old variant.</summary>
    private readonly Dictionary<string, string> _offered = new(StringComparer.Ordinal);

    private sealed class JsonEndpointStats
    {
        public int Responses;
        public readonly Dictionary<string, JsonPathStats> Paths = new(StringComparer.Ordinal);
    }

    private sealed class JsonPathStats(string[] segments)
    {
        public readonly string[] Segments = segments;
        public int Seen, Null, Objects, Arrays, Strings, Numbers, Bools;
        public int ResponsesWithPath, LastResponse;
        public int EmptyArrays;
        public double Min = double.PositiveInfinity, Max = double.NegativeInfinity;
        public bool NonInteger;
        public readonly HashSet<string> Distinct = new(StringComparer.Ordinal);
        public bool DistinctOverflow;
        public int FormatMask = -1;
        public int MaxStringLength;
        public string? IdField;
        public int IdArrays, IdMaxItems;
        public bool IdMissing, IdDuplicate;

        public bool HasWildcard => Segments.Contains("[*]");
        public bool IsField => Segments.Length > 0 && Segments[^1] != "[*]";
        public string Field => Segments.Length == 0 ? "" : Segments[^1];
    }

    private int _jsonResponseSeq;

    // Per page URL: the latest numeric leaves of each JSON response it made (for page↔response relations).
    private readonly Dictionary<string, Dictionary<string, List<(string Path, double Value)>>> _pageLeaves =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<string> _pageLeavesOrder = new();
    private const int MaxPagesWithLeaves = 30;
    private const int MaxLeavesPerResponse = 100;

    private void ObserveJsonBody(NetworkEntry entry, string endpointKey, string? pageUrl)
    {
        if (entry.StatusCode < 200 || entry.StatusCode >= 300)
            return;
        if (string.IsNullOrWhiteSpace(entry.ResponseBody))
            return;
        if (!entry.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase))
            return;

        try
        {
            using var doc = JsonDocument.Parse(entry.ResponseBody);
            var root = doc.RootElement;
            if (root.ValueKind is not (JsonValueKind.Object or JsonValueKind.Array))
                return;

            if (!_json.TryGetValue(endpointKey, out var ep))
            {
                if (_json.Count >= MaxJsonEndpoints)
                    return;
                _json[endpointKey] = ep = new JsonEndpointStats();
            }

            ep.Responses++;
            _jsonResponseSeq++;
            Walk(ep, root, [], 0);

            if (!string.IsNullOrWhiteSpace(pageUrl))
                NotePageLeaves(pageUrl, endpointKey, root);
        }
        catch (JsonException)
        {
            /* not JSON after all */
        }
    }

    private void Walk(JsonEndpointStats ep, JsonElement el, List<string> segs, int depth)
    {
        var key = string.Join('\u001f', segs);
        if (!ep.Paths.TryGetValue(key, out var st))
        {
            if (ep.Paths.Count >= MaxPathsPerEndpoint)
                return;
            ep.Paths[key] = st = new JsonPathStats([.. segs]);
        }

        st.Seen++;
        if (st.LastResponse != _jsonResponseSeq)
        {
            st.LastResponse = _jsonResponseSeq;
            st.ResponsesWithPath++;
        }

        switch (el.ValueKind)
        {
            case JsonValueKind.Null:
                st.Null++;
                break;
            case JsonValueKind.Object:
                st.Objects++;
                if (depth >= MaxJsonDepth)
                    break;
                foreach (var prop in el.EnumerateObject())
                {
                    if (!LawMinerCode.IsAddressableField(prop.Name))
                        continue;
                    segs.Add(prop.Name);
                    Walk(ep, prop.Value, segs, depth + 1);
                    segs.RemoveAt(segs.Count - 1);
                }
                break;
            case JsonValueKind.Array:
                st.Arrays++;
                var len = el.GetArrayLength();
                if (len == 0)
                    st.EmptyArrays++;
                else
                    ObserveIds(st, el, len);
                if (depth >= MaxJsonDepth)
                    break;
                segs.Add("[*]");
                foreach (var item in el.EnumerateArray().Take(MaxArrayItemsSampled))
                    Walk(ep, item, segs, depth + 1);
                segs.RemoveAt(segs.Count - 1);
                break;
            case JsonValueKind.String:
                st.Strings++;
                var s = el.GetString() ?? "";
                st.MaxStringLength = Math.Max(st.MaxStringLength, s.Length);
                st.FormatMask &= LawMinerCode.MatchFormats(s);
                if (!st.DistinctOverflow && st.Distinct.Add(s.Length <= 80 ? s : s[..80]) && st.Distinct.Count > MaxDistinctStrings)
                {
                    st.DistinctOverflow = true;
                    st.Distinct.Clear();
                    st.Distinct.Add("\u0000a");
                    st.Distinct.Add("\u0000b");
                }
                break;
            case JsonValueKind.Number:
                st.Numbers++;
                if (el.TryGetDouble(out var d))
                {
                    st.Min = Math.Min(st.Min, d);
                    st.Max = Math.Max(st.Max, d);
                    if (d % 1 != 0)
                        st.NonInteger = true;
                }
                break;
            case JsonValueKind.True:
            case JsonValueKind.False:
                st.Bools++;
                break;
        }
    }

    private static bool IsIdField(string name) =>
        name is "id" or "uuid" or "key" or "sku" or "Id" or "ID" or "_id"
        || (name.Length > 2 && (name.EndsWith("Id", StringComparison.Ordinal) || name.EndsWith("_id", StringComparison.Ordinal)));

    private static void ObserveIds(JsonPathStats st, JsonElement array, int len)
    {
        if (st.IdMissing || st.IdDuplicate)
            return;
        var first = array[0];
        if (first.ValueKind != JsonValueKind.Object)
        {
            st.IdMissing = true;
            return;
        }

        if (st.IdField == null)
        {
            var names = first.EnumerateObject().Select(p => p.Name).Where(LawMinerCode.IsAddressableField).ToList();
            st.IdField = names.FirstOrDefault(n => n is "id" or "uuid" or "_id") ?? names.FirstOrDefault(IsIdField);
            if (st.IdField == null)
            {
                st.IdMissing = true;
                return;
            }
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in array.EnumerateArray().Take(MaxIdsPerArray))
        {
            if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty(st.IdField, out var idEl))
            {
                st.IdMissing = true;
                return;
            }
            var id = idEl.ValueKind switch
            {
                JsonValueKind.String => idEl.GetString(),
                JsonValueKind.Number => idEl.GetRawText(),
                _ => null
            };
            if (id == null)
            {
                st.IdMissing = true;
                return;
            }
            if (!seen.Add(id))
            {
                st.IdDuplicate = true;
                return;
            }
        }

        st.IdArrays++;
        st.IdMaxItems = Math.Max(st.IdMaxItems, len);
    }

    private void NotePageLeaves(string pageUrl, string endpointKey, JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
            return;
        var page = PageKey(pageUrl);
        if (!_pageLeaves.TryGetValue(page, out var byEndpoint))
        {
            if (_pageLeaves.Count >= MaxPagesWithLeaves && _pageLeavesOrder.TryDequeue(out var oldest))
                _pageLeaves.Remove(oldest);
            _pageLeaves[page] = byEndpoint = new Dictionary<string, List<(string, double)>>(StringComparer.Ordinal);
            _pageLeavesOrder.Enqueue(page);
        }

        var leaves = new List<(string, double)>();
        CollectLeaves(root, "", 0, leaves);
        byEndpoint[endpointKey] = leaves;
    }

    /// <summary>Numeric leaves reachable without array indexes (<c>totals.grand</c>), so the Law path is stable.</summary>
    private static void CollectLeaves(JsonElement el, string prefix, int depth, List<(string, double)> into)
    {
        if (into.Count >= MaxLeavesPerResponse || depth > 4)
            return;
        foreach (var prop in el.EnumerateObject())
        {
            if (!LawMinerCode.IsAddressableField(prop.Name))
                continue;
            var path = prefix.Length == 0 ? prop.Name : prefix + "." + prop.Name;
            if (prop.Value.ValueKind == JsonValueKind.Number && prop.Value.TryGetDouble(out var d))
                into.Add((path, d));
            else if (prop.Value.ValueKind == JsonValueKind.Object)
                CollectLeaves(prop.Value, path, depth + 1, into);
            if (into.Count >= MaxLeavesPerResponse)
                return;
        }
    }

    internal static string PageKey(string url)
    {
        var hash = url.IndexOf('#');
        return hash >= 0 ? url[..hash] : url;
    }

    // ---- proposals ----

    private void OfferVariant(string subject, LawProposal proposal)
    {
        if (_offered.TryGetValue(subject, out var previous) && previous != proposal.Id)
            Retract(previous);
        _offered[subject] = proposal.Id;
        Offer(proposal);
    }

    private void RetractVariant(string subject)
    {
        if (_offered.Remove(subject, out var previous))
            Retract(previous);
    }

    private static string KindOf(JsonPathStats st)
    {
        var nonNull = st.Seen - st.Null;
        if (nonNull <= 0) return "";
        if (st.Strings == nonNull) return "string";
        if (st.Numbers == nonNull) return "number";
        if (st.Bools == nonNull) return "boolean";
        if (st.Objects == nonNull) return "object";
        if (st.Arrays == nonNull) return "array";
        return "";
    }

    private void ProposeJson(int minObservations)
    {
        foreach (var (endpointKey, ep) in _json)
        {
            var parts = endpointKey.Split('|', 3);
            if (parts.Length < 3)
                continue;
            var (host, method, path) = (parts[0], parts[1], parts[2]);
            var pages = PagePathsOf(endpointKey);
            var scorePaths = pages.Append(path).ToList();
            var counts = new Dictionary<string, int>(StringComparer.Ordinal);
            var shapeFields = new List<(JsonPathStats St, string Display, string Kind)>();

            // Shallow paths first so the per-endpoint cap keeps the most readable ones.
            foreach (var st in ep.Paths.Values.OrderBy(s => s.Segments.Length).ThenBy(s => string.Join('.', s.Segments), StringComparer.Ordinal))
            {
                var display = LawMinerCode.DisplayPath(st.Segments);
                var subjectBase = $"{endpointKey}|{display}";
                ep.Paths.TryGetValue(string.Join('\u001f', st.Segments.Take(st.Segments.Length - 1)), out var parent);

                bool Room(string kind)
                {
                    var n = counts.GetValueOrDefault(kind);
                    if (n >= MaxJsonProposalsPerEndpointKind)
                        return false;
                    counts[kind] = n + 1;
                    return true;
                }

                LawProposal Make(string kind, string idSuffix, string title, string expr, string rationale, int observations, string[] evidence) => new()
                {
                    Id = $"mining:{kind}:{endpointKey}|{display}{idSuffix}",
                    Title = title,
                    Code = JsonLawCode(host, method, path, $"{title}", expr),
                    Source = "mining",
                    Kind = kind,
                    Observations = observations,
                    Counterexamples = 0,
                    Host = host,
                    Pages = pages.Count,
                    Score = Score(kind, observations, pages.Count, host, scorePaths),
                    SimilarityKey = SimilarityKey(kind, host, st.Field.Length > 0 && st.Field != "[*]" ? st.Field : display),
                    Rationale = rationale,
                    Evidence = evidence
                };

                var kindName = KindOf(st);
                var nonNull = st.Seen - st.Null;

                // Shape: fields present and non-null in every response (or every array item). Collected here and
                // offered as one proposal per endpoint below; a Law per field flooded the list.
                // A string field that only ever held one or two values (the same author's bio on every article) says
                // more about the test data than about the API: it may well be null for the next record.
                var variedEnough = kindName != "string" || IsIdField(st.Field) || st.DistinctOverflow || st.Distinct.Count >= 3;
                if (st.IsField && st.Seen >= minObservations && st.Null == 0 && variedEnough
                    && st.Segments.Length <= 4 && st.Segments.Count(s => s == "[*]") <= 1)
                {
                    var present = st.HasWildcard
                        ? parent != null && st.Seen == parent.Objects
                        : st.ResponsesWithPath == ep.Responses;
                    if (present && shapeFields.Count < MaxShapeFields)
                        shapeFields.Add((st, display, kindName));
                }

                // json-number: amounts and quantities that must not go negative. Other whole numbers (years, ratings,
                // counters) are not negative by nature, so "never negative" about them is true but tells nobody anything.
                if (st.Numbers >= minObservations && st.Numbers == nonNull && !IsIdField(st.Field))
                {
                    var subject = "json-number|" + subjectBase;
                    var conds = new List<(string Code, string Text)>();
                    if (st.NonInteger || IsAmountOrQuantityField(st.Field))
                    {
                        // Whole numbers are mostly counts and quantities, where 0 is a normal value even if not seen yet.
                        if (st.Min > 0 && st.NonInteger) conds.Add(("{0} > 0", "positive"));
                        else if (st.Min >= 0) conds.Add(("{0} >= 0", "never negative"));
                        if (!st.NonInteger && conds.Count > 0) conds.Add(("{0} % 1 == 0", "a whole number"));
                    }
                    if (conds.Count == 0 || st.Min == st.Max)
                        RetractVariant(subject);
                    else if (Room("json-number"))
                    {
                        var sig = string.Join("-", conds.Select(c => c.Text.Replace(' ', '_')));
                        var expr = LawMinerCode.JsonExpr(st.Segments, (f, p) =>
                        {
                            var n = $"{f}.Number({LawMinerCode.Lit(p)})";
                            return $"({f}.Kind({LawMinerCode.Lit(p)}) != \"number\" || ({string.Join(" && ", conds.Select(c => string.Format(c.Code, n)))}))";
                        });
                        var text = string.Join(" and ", conds.Select(c => c.Text));
                        OfferVariant(subject, Make("json-number", "|" + sig, $"{display} is {text} on {method} {path}", expr,
                            $"{st.Numbers} values of '{display}' on {method} {path} ranged {LawMinerCode.Num(st.Min)}…{LawMinerCode.Num(st.Max)} and were always {text}.",
                            st.Numbers,
                            [$"Numeric samples: {st.Numbers}; min {LawMinerCode.Num(st.Min)}, max {LawMinerCode.Num(st.Max)}.", "Counterexamples: 0."]));
                    }
                }

                // json-enum: a short string field that only ever takes a few values.
                if (st.Strings > 0 && !IsIdField(st.Field) && !IsFreeTextField(st.Field))
                {
                    var subject = "json-enum|" + subjectBase;
                    var distinct = st.Distinct.Count;
                    var enough = st.Strings >= Math.Max(2 * minObservations, 4 * distinct);
                    var holds = !st.DistinctOverflow && distinct is >= 2 and <= MaxDistinctStrings
                                && st.Strings == nonNull && st.FormatMask is 0 && st.MaxStringLength <= 40;
                    if (!holds && _offered.ContainsKey(subject))
                        RetractVariant(subject);
                    else if (holds && enough && Room("json-enum"))
                    {
                        var values = st.Distinct.OrderBy(v => v, StringComparer.Ordinal).ToList();
                        var expr = LawMinerCode.JsonExpr(st.Segments, (f, p) =>
                            $"({f}.Kind({LawMinerCode.Lit(p)}) != \"string\" || {f}.String({LawMinerCode.Lit(p)}) is {string.Join(" or ", values.Select(LawMinerCode.Lit))})");
                        OfferVariant(subject, Make("json-enum", "|" + StableHash(string.Join("\u001f", values)), $"{display} is one of {values.Count} known values on {method} {path}", expr,
                            $"'{display}' on {method} {path} took only these values in {st.Strings} samples: {string.Join(", ", values.Select(v => "\"" + v + "\""))}.",
                            st.Strings,
                            [$"String samples: {st.Strings}; distinct values: {values.Count}.", "A new value would show up as a violation (a new state the UI may not handle)."]));
                    }
                }

                // json-format: every string value has the same recognisable format.
                if (st.Strings >= minObservations)
                {
                    var subject = "json-format|" + subjectBase;
                    var mask = st.FormatMask;
                    var distinctEnough = st.DistinctOverflow || st.Distinct.Count >= 2;
                    if (mask is 0 or -1 || st.Strings != nonNull)
                        RetractVariant(subject);
                    else if (distinctEnough && Room("json-format"))
                    {
                        var idx = PickFormat(mask);
                        var (name, pattern) = LawMinerCode.Formats[idx];
                        var expr = LawMinerCode.JsonExpr(st.Segments, (f, p) =>
                            $"({f}.Kind({LawMinerCode.Lit(p)}) != \"string\" || Regex.IsMatch({f}.String({LawMinerCode.Lit(p)}) ?? \"\", {LawMinerCode.Lit(pattern)}))");
                        OfferVariant(subject, Make("json-format", "|" + name.Replace(' ', '-'), $"{display} is always a valid {name} on {method} {path}", expr,
                            $"All {st.Strings} values of '{display}' on {method} {path} looked like a {name}.",
                            st.Strings,
                            [$"String samples: {st.Strings}, all matching the {name} format.", "Counterexamples: 0."]));
                    }
                }

                // json-unique-ids: no duplicate ids within one list.
                if (st.IdField != null)
                {
                    var subject = "json-unique-ids|" + subjectBase;
                    var need = Math.Max(2, (minObservations + 1) / 2);
                    if (st.IdMissing || st.IdDuplicate)
                        RetractVariant(subject);
                    else if (st.IdArrays >= need && st.IdMaxItems >= 2 && Room("json-unique-ids"))
                    {
                        var idField = st.IdField;
                        var expr = LawMinerCode.JsonExpr(st.Segments, (f, p) =>
                        {
                            var ids = $"{f}.Strings({LawMinerCode.Lit(p)}, {LawMinerCode.Lit(idField)})";
                            return $"({f}.Kind({LawMinerCode.Lit(p)}) != \"array\" || {ids}.Distinct().Count() == {ids}.Count)";
                        });
                        OfferVariant(subject, Make("json-unique-ids", "|" + idField, $"{display} has unique {idField} values on {method} {path}", expr,
                            $"Every '{display}' list on {method} {path} ({st.IdArrays} lists, up to {st.IdMaxItems} items) had distinct '{idField}' values.",
                            st.IdArrays,
                            [$"Lists checked: {st.IdArrays}; largest: {st.IdMaxItems} items.", "Duplicate ids: 0."]));
                    }
                }
            }

            ProposeShape(endpointKey, ep, host, method, path, pages, scorePaths, shapeFields);
        }
    }

    private const int MaxShapeFields = 12;

    /// <summary>One "response shape" proposal per endpoint: every field that was always present and non-null.</summary>
    private void ProposeShape(string endpointKey, JsonEndpointStats ep, string host, string method, string path,
        IReadOnlyCollection<string> pages, List<string> scorePaths, List<(JsonPathStats St, string Display, string Kind)> fields)
    {
        var subject = "json-shape|" + endpointKey;
        if (fields.Count == 0)
        {
            RetractVariant(subject);
            return;
        }

        var checks = fields.Select(f =>
        {
            var typed = f.Kind is "string" or "number" or "boolean" or "object" or "array";
            return LawMinerCode.JsonExpr(f.St.Segments, (facts, p) => typed
                ? $"{facts}.HasValue({LawMinerCode.Lit(p)}) && {facts}.Kind({LawMinerCode.Lit(p)}) == \"{f.Kind}\""
                : $"{facts}.HasValue({LawMinerCode.Lit(p)})");
        }).ToList();
        var expr = string.Join("\n        && ", checks);
        var names = fields.Select(f => f.Display).ToList();
        var shown = string.Join(", ", names.Take(4)) + (names.Count > 4 ? $" (+{names.Count - 4} more)" : "");
        var title = $"{method} {path} always returns {shown}";
        var samples = fields.Min(f => f.St.Seen);
        OfferVariant(subject, new LawProposal
        {
            Id = $"mining:json-shape:{endpointKey}|{StableHash(string.Join("\u001f", names.Zip(fields, (n, f) => n + ":" + f.Kind)))}",
            Title = title,
            Code = JsonLawCode(host, method, path, $"{method} {path} response shape", expr),
            Source = "mining",
            Kind = "json-shape",
            Observations = ep.Responses,
            Counterexamples = 0,
            Host = host,
            Pages = pages.Count,
            Score = Score("json-shape", ep.Responses, pages.Count, host, scorePaths),
            SimilarityKey = SimilarityKey("json-shape", host, $"{method} {path}"),
            Rationale = $"In all {ep.Responses} JSON responses for {method} {path} on {host}, these fields were present and never null: " +
                        string.Join(", ", fields.Select(f => f.Kind.Length > 0 ? $"{f.Display} ({f.Kind})" : f.Display)) + ".",
            Evidence =
            [
                $"JSON responses observed: {ep.Responses}; fewest samples of one field: {samples}.",
                "Null or missing values among those fields: 0."
            ]
        });
    }

    /// <summary>Money and stock fields, where a negative value is a defect rather than an odd but valid number.</summary>
    internal static bool IsAmountOrQuantityField(string name)
    {
        var n = name.ToLowerInvariant().Replace("_", "").Replace("-", "");
        string[] tokens = ["price", "amount", "total", "cost", "balance", "qty", "quantity", "stock", "inventory", "available", "fee", "tax"];
        return tokens.Any(t => n.Contains(t, StringComparison.Ordinal));
    }

    /// <summary>Human-written text: its few observed values are a sample, not the set of allowed values.</summary>
    private static bool IsFreeTextField(string name)
    {
        var n = name.ToLowerInvariant().Replace("_", "").Replace("-", "");
        return n is "name" or "title" or "label" or "description" or "desc" or "slug" or "text" or "message" or "summary"
                   or "comment" or "note" or "notes" or "caption" or "subtitle" or "body" or "content" or "username"
                   or "address" or "street" or "city" or "headline" or "alt" or "tooltip" or "placeholder" or "hint"
               || n.EndsWith("name", StringComparison.Ordinal) || n.EndsWith("title", StringComparison.Ordinal)
               || n.EndsWith("label", StringComparison.Ordinal) || n.EndsWith("description", StringComparison.Ordinal)
               || n.EndsWith("text", StringComparison.Ordinal) || n.EndsWith("message", StringComparison.Ordinal)
               || n.EndsWith("slug", StringComparison.Ordinal);
    }

    /// <summary>Prefers the most specific format when several match (a uuid is also a URL path segment, etc.).</summary>
    private static int PickFormat(int mask)
    {
        int[] order = [1, 0, 2, 4, 3];
        foreach (var i in order)
        {
            if ((mask & (1 << i)) != 0)
                return i;
        }
        return 0;
    }

    private static string JsonLawCode(string host, string method, string path, string name, string expr) =>
        $$"""
        Site({{LawMinerCode.Lit(host)}});

        Law({{LawMinerCode.Lit(name)}})
            .OnResponse({{LawMinerCode.Lit(method + " " + path)}})
            .When(r => r.Status >= 200 && r.Status < 300 && r.Json.IsValid{{LawMinerCode.SegmentGuard(path)}})
            .Expect(r => {{expr}})
            .Severity(Severity.Low);
        """;

    /// <summary>Short stable hash (FNV-1a) for proposal ids; not security-relevant.</summary>
    internal static string StableHash(string s)
    {
        unchecked
        {
            var h = 2166136261u;
            foreach (var c in s)
            {
                h ^= c;
                h *= 16777619u;
            }
            return h.ToString("x8", System.Globalization.CultureInfo.InvariantCulture);
        }
    }
}
