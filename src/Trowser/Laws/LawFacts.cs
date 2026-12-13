using System.Globalization;
using System.Text.Json;
using Trowser.Automation;

namespace Trowser.Laws;

public sealed class LawFactsPendingException : Exception
{
    public IReadOnlyList<string> Selectors { get; }

    public LawFactsPendingException(IEnumerable<string> selectors)
        : base("DOM facts pending")
    {
        Selectors = selectors.Distinct(StringComparer.Ordinal).ToList();
    }
}

/// <summary>
/// Thrown by a fact that does not exist in this situation (no matching response on the page,
/// truncated JSON). The Law counts as not applicable with <see cref="Exception.Message"/> as the reason.
/// </summary>
public sealed class LawNotApplicableException : Exception
{
    internal LawNotApplicableException(string reason)
        : base(reason)
    {
    }
}

/// <summary>What a single Law evaluation can see besides the DOM: culture, network log, session memory.</summary>
internal sealed class LawFactsEnvironment
{
    public string? Culture { get; init; }
    public Func<IReadOnlyList<NetworkEntry>>? Network { get; init; }
    public LawSessionMemory? Memory { get; init; }
    public string LawId { get; init; } = "";
    public LawSessionStaging Staging { get; } = new();
}

/// <summary>Read-only page facts for Law lambdas. Selectors are fetched in batches by <see cref="LawEvaluator"/>.</summary>
public sealed class PageFacts
{
    internal const char TextsSeparator = '\u001f';
    internal const char RowSeparator = '\u001e';
    internal const int MaxRows = 200;

    private readonly Dictionary<string, object?> _cache;
    private readonly HashSet<string> _pending;
    private readonly List<string>? _trace;
    private readonly LawFactsEnvironment? _env;
    private SessionFacts? _session;

    internal PageFacts(
        Dictionary<string, object?> cache,
        HashSet<string> pending,
        string url,
        string title,
        List<string>? trace = null,
        LawFactsEnvironment? environment = null)
    {
        _cache = cache;
        _pending = pending;
        Url = url;
        Title = title;
        _trace = trace;
        _env = environment;
    }

    /// <summary>When true, missing DOM keys are queued and safe defaults are returned (batch prefetch pass).</summary>
    internal bool CollectMode { get; set; }

    internal string? Culture => _env?.Culture;

    /// <summary>Name used in evidence: <c>p</c>, or <c>b</c>/<c>a</c> for the before/after facts of a transition.</summary>
    internal string Owner { get; init; } = "p";

    /// <summary>A snapshot taken before a transition: missing facts cannot be fetched any more.</summary>
    internal bool Frozen { get; init; }

    /// <summary>When set, <c>Response(s)</c> only see entries with a larger id (requests made after the action).</summary>
    internal int? AfterNetworkId { get; init; }

    public string Url { get; }
    public string Title { get; }

    /// <summary>URL path (no query), e.g. <c>/cart</c>.</summary>
    public string Path => Uri.TryCreate(Url, UriKind.Absolute, out var u) ? u.AbsolutePath : "";

    /// <summary>Host of the page URL, e.g. <c>shop.example.com</c>.</summary>
    public string Host => Uri.TryCreate(Url, UriKind.Absolute, out var u) ? u.Host : "";

    public string Text(string selector) => Traced(Owner, "Text", selector, Raw(selector, "text"));

    public bool Exists(string selector) => TracedBool(Owner, "Exists", selector, Raw(selector, "exists"));

    public bool Visible(string selector) => TracedBool(Owner, "Visible", selector, Raw(selector, "visible"));

    public int Count(string selector) => TracedInt(Owner, "Count", selector, Raw(selector, "count"));

    public string? Attr(string selector, string attribute)
    {
        var s = Raw(selector, "attr", attribute);
        AddTrace($"{Owner}.Attr(\"{TrimTrace(selector)}\", \"{attribute}\") = {TrimTrace(s)}");
        return s;
    }

    /// <summary>Current value of the first matching input/select/textarea.</summary>
    public string Value(string selector) => Traced(Owner, "Value", selector, Raw(selector, "value"));

    /// <summary>Trimmed text of every matching element (empty texts skipped).</summary>
    public IReadOnlyList<string> Texts(string selector)
    {
        var list = SplitTexts(Raw(selector, "texts"));
        AddTrace($"{Owner}.Texts(\"{TrimTrace(selector)}\") = {FormatList(list)}");
        return list;
    }

    /// <summary>The last number in the element's text (<c>Qty: 3</c> → 3, <c>1 234,50 kr</c> → 1234.5); NaN when none.</summary>
    public double Number(string selector) =>
        TracedNumber(Owner, "Number", selector, Raw(selector, "text"), money: false, Culture);

    /// <summary>The amount next to a currency sign or code (<c>Was $20, now $15</c> → 15 when the last is the price); NaN when none.</summary>
    public double Money(string selector) =>
        TracedNumber(Owner, "Money", selector, Raw(selector, "text"), money: true, Culture);

    /// <summary>One number per matching element (see <see cref="Number"/>); elements without a number are skipped.</summary>
    public IReadOnlyList<double> Numbers(string selector) =>
        TracedNumbers(Owner, "Numbers", selector, Raw(selector, "texts"), money: false, Culture);

    /// <summary>One money amount per matching element (see <see cref="Money"/>); elements without a number are skipped.</summary>
    public IReadOnlyList<double> Amounts(string selector) =>
        TracedNumbers(Owner, "Amounts", selector, Raw(selector, "texts"), money: true, Culture);

    /// <summary>True when <paramref name="predicate"/> holds for every element matching <paramref name="rowSelector"/> (first 200).</summary>
    public bool Every(string rowSelector, Func<ElementFacts, bool> predicate) => Quantify("Every", rowSelector, predicate);

    /// <summary>True when <paramref name="predicate"/> holds for at least one element matching <paramref name="rowSelector"/>.</summary>
    public bool Any(string rowSelector, Func<ElementFacts, bool> predicate) => Quantify("Any", rowSelector, predicate);

    /// <summary>True when <paramref name="predicate"/> holds for no element matching <paramref name="rowSelector"/>.</summary>
    public bool None(string rowSelector, Func<ElementFacts, bool> predicate) => Quantify("None", rowSelector, predicate);

    /// <summary>
    /// The latest response on this page matching <paramref name="pattern"/> (same syntax as <c>OnResponse</c>,
    /// e.g. <c>"GET /api/cart*"</c>). When there is none, the Law is not applicable on this page.
    /// </summary>
    public ResponseFacts Response(string pattern)
    {
        var matches = MatchResponses(pattern);
        if (matches.Count == 0)
            throw new LawNotApplicableException($"no response matching \"{pattern}\" on this page");
        return new ResponseFacts(matches[^1], _trace, $"{Owner}.Response(\"{TrimTrace(pattern)}\")", ResponseSession());
    }

    /// <summary>Every response on this page matching <paramref name="pattern"/>, oldest first (may be empty).</summary>
    public IReadOnlyList<ResponseFacts> Responses(string pattern)
    {
        var matches = MatchResponses(pattern);
        AddTrace($"{Owner}.Responses(\"{TrimTrace(pattern)}\") = {matches.Count} response(s)");
        return matches
            .Select((e, i) => new ResponseFacts(e, _trace, $"{Owner}.Responses(\"{TrimTrace(pattern)}\")[{i}]", ResponseSession()))
            .ToList();
    }

    /// <summary>True when this page made a request matching <paramref name="pattern"/>. Handy in <c>.When(...)</c>.</summary>
    public bool HasResponse(string pattern) => MatchResponses(pattern).Count > 0;

    /// <summary>What this Law remembered on earlier pages in this session.</summary>
    public SessionFacts Session =>
        _session ??= _env?.Memory != null
            ? new SessionFacts(_env.Memory, _env.LawId, Url, _env.Staging, _trace, Owner + ".Session")
            : throw new InvalidOperationException("p.Session is only available while a Law is being checked.");

    private SessionFacts? ResponseSession() =>
        _env?.Memory != null ? new SessionFacts(_env.Memory, _env.LawId, Url, _env.Staging, _trace, "r.Session") : null;

    private List<NetworkEntry> MatchResponses(string pattern)
    {
        var entries = _env?.Network?.Invoke();
        if (entries == null || entries.Count == 0)
            return [];
        var after = AfterNetworkId;
        return ScopeToPage(entries, Url)
            .Where(e => after == null || e.Id > after)
            .Where(e => !e.IsTrowserGenerated && LawPathMatch.ResponseMatches(pattern, e))
            .OrderBy(e => e.Id)
            .ToList();
    }

    /// <summary>Entries since the document load for <paramref name="pageUrl"/> (or the latest document load for SPAs).</summary>
    internal static IEnumerable<NetworkEntry> ScopeToPage(IReadOnlyList<NetworkEntry> entries, string pageUrl)
    {
        NetworkEntry? doc = null;
        NetworkEntry? lastDoc = null;
        foreach (var e in entries)
        {
            if (!string.Equals(e.ResourceType, "Document", StringComparison.OrdinalIgnoreCase) || e.CdpFrameId != null)
                continue;
            if (lastDoc == null || e.Id > lastDoc.Id)
                lastDoc = e;
            if (SameDocument(e.Url, pageUrl) && (doc == null || e.Id > doc.Id))
                doc = e;
        }

        var start = doc ?? lastDoc;
        return start == null ? entries : entries.Where(e => e.Id >= start.Id);
    }

    private static bool SameDocument(string a, string b)
    {
        static string Strip(string u)
        {
            var hash = u.IndexOf('#');
            return (hash >= 0 ? u[..hash] : u).TrimEnd('/');
        }
        return string.Equals(Strip(a), Strip(b), StringComparison.OrdinalIgnoreCase);
    }

    private bool Quantify(string name, string rowSelector, Func<ElementFacts, bool> predicate)
    {
        var vacuous = name != "Any";
        var total = ParseInt(Raw(rowSelector, "count"));
        var n = Math.Min(total, MaxRows);

        // Replay the predicate over every row with defaults first so all rows' facts arrive in one round trip.
        var collected = CollectRows(rowSelector, n, predicate);
        if (CollectMode)
            return vacuous;
        if (collected)
            throw Missing();

        var label = $"{Owner}.{name}(\"{TrimTrace(rowSelector)}\")";
        if (total == 0)
        {
            AddTrace($"{label}: no elements matched");
            return vacuous;
        }

        for (var i = 0; i < n; i++)
        {
            var rowTrace = new List<string>();
            bool holds;
            // Rows that do not decide Any/None are not failures; keep their Must messages out of the evidence.
            using (name == "Every" ? null : MustScope.Suspend())
                holds = predicate(new ElementFacts(this, rowSelector, i, rowTrace));

            if (name == "Any" && holds)
            {
                AddTrace($"{label}: element {i + 1} of {total} matched");
                return true;
            }

            if ((name == "Every" && !holds) || (name == "None" && holds))
            {
                var rowText = Raw(RowSelector(rowSelector, i, ""), "in:text");
                var detail = rowTrace.Count == 0 ? "" : ": " + string.Join(", ", rowTrace.Take(6));
                AddTrace($"{label} {(name == "Every" ? "failed" : "matched")} on element {i + 1} of {total} \"{TrimTrace(Collapse(rowText), 50)}\"{detail}");
                return false;
            }
        }

        var note = total > n ? $" (first {n} of {total} checked)" : "";
        AddTrace(name == "Any"
            ? $"{label}: none of {n} element(s) matched{note}"
            : $"{label}: held for {n} element(s){note}");
        return vacuous;
    }

    /// <summary>Runs the row predicate in collect mode; true when new facts were queued.</summary>
    private bool CollectRows(string rowSelector, int n, Func<ElementFacts, bool> predicate)
    {
        var before = _pending.Count;
        var wasCollecting = CollectMode;
        var stagedBefore = _env?.Staging.Writes.Count ?? 0;
        CollectMode = true;
        try
        {
            using (MustScope.Suspend())
            {
                for (var i = 0; i < n; i++)
                {
                    try
                    {
                        predicate(new ElementFacts(this, rowSelector, i, trace: null));
                    }
                    catch (LawFactsPendingException)
                    {
                        /* keys are already queued */
                    }
                    catch (Exception)
                    {
                        /* the real pass reports predicate errors */
                    }
                }
            }
        }
        finally
        {
            CollectMode = wasCollecting;
            if (_env != null && _env.Staging.Writes.Count > stagedBefore)
                _env.Staging.Writes.RemoveRange(stagedBefore, _env.Staging.Writes.Count - stagedBefore);
        }

        return _pending.Count > before;
    }

    internal static string RowSelector(string rowSelector, int index, string innerSelector) =>
        $"{rowSelector}{RowSeparator}{index.ToString(CultureInfo.InvariantCulture)}{RowSeparator}{innerSelector}";

    internal string Raw(string selector, string kind, string? extra = null)
    {
        var key = Key(selector, kind, extra);
        if (_cache.TryGetValue(key, out var v) && v != null)
            return v.ToString() ?? "";

        _pending.Add(key);
        if (CollectMode)
            return DefaultForKind(kind);

        throw Missing();
    }

    /// <summary>Live facts ask the evaluator to fetch; frozen "before" facts cannot, so the run is not applicable.</summary>
    private Exception Missing() =>
        Frozen
            ? new LawNotApplicableException($"{Owner}: a fact was not captured before the action (it is captured from the next run)")
            : new LawFactsPendingException(_pending);

    private static string DefaultForKind(string kind)
    {
        var k = kind.StartsWith("in:", StringComparison.Ordinal) ? kind[3..] : kind;
        return k switch
        {
            "count" => "0",
            "exists" or "visible" => "false",
            _ => ""
        };
    }

    internal static string Key(string selector, string kind, string? extra = null) =>
        extra == null ? $"{kind}\0{selector}" : $"{kind}\0{selector}\0{extra}";

    internal static string? FormatEvidence(IReadOnlyList<string> trace) =>
        trace.Count == 0 ? null : string.Join("; ", trace.Take(10));

    internal void AddTrace(string line)
    {
        if (_trace == null || CollectMode || _trace.Count >= 12)
            return;
        _trace.Add(line);
    }

    private string Traced(string owner, string method, string selector, string value)
    {
        AddTrace($"{owner}.{method}(\"{TrimTrace(selector)}\") = {TrimTrace(value)}");
        return value;
    }

    private bool TracedBool(string owner, string method, string selector, string raw)
    {
        var b = bool.TryParse(raw, out var parsed) && parsed;
        AddTrace($"{owner}.{method}(\"{TrimTrace(selector)}\") = {(b ? "true" : "false")}");
        return b;
    }

    private int TracedInt(string owner, string method, string selector, string raw)
    {
        var n = ParseInt(raw);
        AddTrace($"{owner}.{method}(\"{TrimTrace(selector)}\") = {n.ToString(CultureInfo.InvariantCulture)}");
        return n;
    }

    private double TracedNumber(string owner, string method, string selector, string raw, bool money, string? culture)
    {
        var n = ParseNumber(raw, money, culture);
        var shown = FormatNumber(n);
        var from = Collapse(raw);
        AddTrace(string.Equals(from, shown, StringComparison.Ordinal)
            ? $"{owner}.{method}(\"{TrimTrace(selector)}\") = {shown}"
            : $"{owner}.{method}(\"{TrimTrace(selector)}\") = {shown} (from \"{TrimTrace(from, 40)}\")");
        return n;
    }

    private IReadOnlyList<double> TracedNumbers(string owner, string method, string selector, string raw, bool money, string? culture)
    {
        var list = ParseNumbers(raw, money, culture);
        AddTrace($"{owner}.{method}(\"{TrimTrace(selector)}\") = [{string.Join(", ", list.Take(8).Select(FormatNumber))}{(list.Count > 8 ? $", … {list.Count} total" : "")}]");
        return list;
    }

    // ElementFacts reuse the same formatting with an "row" owner and its own trace.
    internal string RowTraced(List<string>? trace, string method, string selector, string value)
    {
        AddRowTrace(trace, $"row.{method}(\"{TrimTrace(selector)}\") = {TrimTrace(value)}");
        return value;
    }

    internal static void AddRowTrace(List<string>? trace, string line)
    {
        if (trace == null || trace.Count >= 8)
            return;
        trace.Add(line);
    }

    internal static IReadOnlyList<string> SplitTexts(string raw) =>
        string.IsNullOrEmpty(raw)
            ? []
            : raw.Split(TextsSeparator, StringSplitOptions.RemoveEmptyEntries);

    internal static double ParseNumber(string raw, bool money, string? culture)
    {
        var ok = money
            ? LawNumberParser.TryParseMoney(raw, out var v, culture)
            : LawNumberParser.TryParseNumber(raw, out v, culture);
        return ok ? v : double.NaN;
    }

    internal static IReadOnlyList<double> ParseNumbers(string raw, bool money, string? culture)
    {
        var list = new List<double>();
        foreach (var part in SplitTexts(raw))
        {
            var n = ParseNumber(part, money, culture);
            if (!double.IsNaN(n))
                list.Add(n);
        }
        return list;
    }

    internal static int ParseInt(string raw) =>
        int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : 0;

    internal static string FormatNumber(double n) =>
        double.IsNaN(n) ? "NaN (no number found)" : n.ToString("0.########", CultureInfo.InvariantCulture);

    internal static string FormatList(IReadOnlyList<string> list) =>
        $"[{string.Join(", ", list.Take(6).Select(s => "\"" + TrimTrace(s, 30) + "\""))}{(list.Count > 6 ? $", … {list.Count} total" : "")}]";

    internal static string Collapse(string s) =>
        string.Join(' ', s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    internal static string TrimTrace(string s, int max = 80) =>
        s.Length <= max ? s : s[..(max - 3)] + "...";

    /// <summary>Last number in <paramref name="text"/> (kept for callers that parsed page text before v2).</summary>
    internal static double ParseNumber(string text) => ParseNumber(text, money: false, culture: null);

    internal static bool TryParseNumber(string text, out double value) =>
        LawNumberParser.TryParseNumber(text, out value);
}

/// <summary>
/// One element inside <c>p.Every / p.Any / p.None</c>. Selectors are relative to the element;
/// an empty selector (the default) means the element itself.
/// </summary>
public sealed class ElementFacts
{
    private readonly PageFacts _page;
    private readonly string _rowSelector;
    private readonly List<string>? _trace;

    internal ElementFacts(PageFacts page, string rowSelector, int index, List<string>? trace)
    {
        _page = page;
        _rowSelector = rowSelector;
        Index = index;
        _trace = trace;
    }

    /// <summary>Zero-based position among the matched elements.</summary>
    public int Index { get; }

    public string Text(string selector = "") => _page.RowTraced(_trace, "Text", selector, Raw(selector, "text"));

    public bool Exists(string selector) => Bool("Exists", selector, Raw(selector, "exists"));

    public bool Visible(string selector = "") => Bool("Visible", selector, Raw(selector, "visible"));

    public int Count(string selector)
    {
        var n = PageFacts.ParseInt(Raw(selector, "count"));
        PageFacts.AddRowTrace(_trace, $"row.Count(\"{PageFacts.TrimTrace(selector)}\") = {n.ToString(CultureInfo.InvariantCulture)}");
        return n;
    }

    public string? Attr(string selector, string attribute)
    {
        var s = Raw(selector, "attr", attribute);
        PageFacts.AddRowTrace(_trace, $"row.Attr(\"{PageFacts.TrimTrace(selector)}\", \"{attribute}\") = {PageFacts.TrimTrace(s)}");
        return s;
    }

    public string Value(string selector = "") => _page.RowTraced(_trace, "Value", selector, Raw(selector, "value"));

    public IReadOnlyList<string> Texts(string selector)
    {
        var list = PageFacts.SplitTexts(Raw(selector, "texts"));
        PageFacts.AddRowTrace(_trace, $"row.Texts(\"{PageFacts.TrimTrace(selector)}\") = {PageFacts.FormatList(list)}");
        return list;
    }

    public double Number(string selector = "") => Num("Number", selector, money: false);

    public double Money(string selector = "") => Num("Money", selector, money: true);

    public IReadOnlyList<double> Numbers(string selector) => Nums("Numbers", selector, money: false);

    public IReadOnlyList<double> Amounts(string selector) => Nums("Amounts", selector, money: true);

    private string Raw(string selector, string kind, string? extra = null) =>
        _page.Raw(PageFacts.RowSelector(_rowSelector, Index, selector), "in:" + kind, extra);

    private bool Bool(string method, string selector, string raw)
    {
        var b = bool.TryParse(raw, out var parsed) && parsed;
        PageFacts.AddRowTrace(_trace, $"row.{method}(\"{PageFacts.TrimTrace(selector)}\") = {(b ? "true" : "false")}");
        return b;
    }

    private double Num(string method, string selector, bool money)
    {
        var raw = Raw(selector, "text");
        var n = PageFacts.ParseNumber(raw, money, _page.Culture);
        PageFacts.AddRowTrace(_trace, $"row.{method}(\"{PageFacts.TrimTrace(selector)}\") = {PageFacts.FormatNumber(n)}");
        return n;
    }

    private IReadOnlyList<double> Nums(string method, string selector, bool money)
    {
        var list = PageFacts.ParseNumbers(Raw(selector, "texts"), money, _page.Culture);
        PageFacts.AddRowTrace(_trace, $"row.{method}(\"{PageFacts.TrimTrace(selector)}\") = [{string.Join(", ", list.Take(6).Select(PageFacts.FormatNumber))}]");
        return list;
    }
}

public sealed class ResponseFacts
{
    private readonly List<string>? _trace;
    private readonly string _label;
    private readonly SessionFacts? _session;
    private JsonFacts? _json;
    private JsonFacts? _requestJson;

    public ResponseFacts(NetworkEntry entry, List<string>? trace = null)
        : this(entry, trace, "r", session: null)
    {
    }

    internal ResponseFacts(NetworkEntry entry, List<string>? trace, string label, SessionFacts? session)
    {
        Entry = entry;
        _trace = trace;
        _label = label;
        _session = session;
    }

    public NetworkEntry Entry { get; }

    public string Url => Entry.Url;

    /// <summary>Path of the request URL without query string, e.g. <c>/api/orders/42</c>.</summary>
    public string Path => Uri.TryCreate(Url, UriKind.Absolute, out var u) ? u.AbsolutePath : Url.Split('?', '#')[0];

    public string Method => Entry.Method;
    public string ContentType => Entry.ContentType;

    public int Status
    {
        get
        {
            Record($"{_label}.Status", Entry.StatusCode.ToString(CultureInfo.InvariantCulture));
            return Entry.StatusCode;
        }
    }

    /// <summary>The response body as JSON. When the captured body was cut off at the capture limit, the Law is not applicable.</summary>
    public JsonFacts Json => _json ??= new JsonFacts(
        Entry.ResponseBody,
        _trace,
        _label + ".Json",
        Truncated ? "response body was truncated at capture, so its JSON cannot be checked" : null);

    /// <summary>The request body as JSON (POST/PUT/PATCH).</summary>
    public JsonFacts RequestJson => _requestJson ??= new JsonFacts(
        Entry.RequestBody,
        _trace,
        _label + ".RequestJson",
        NetworkCaptureLimits.IsRequestBodyTruncated(Entry.RequestBody)
            ? "request body was truncated at capture, so its JSON cannot be checked"
            : null);

    public string? Body => Entry.ResponseBody;

    public string? RequestBody => Entry.RequestBody;

    /// <summary>Milliseconds from request start to response; NaN when the browser did not report timing.</summary>
    public double DurationMs
    {
        get
        {
            var d = Entry.DurationMs ?? double.NaN;
            Record($"{_label}.DurationMs", PageFacts.FormatNumber(d));
            return d;
        }
    }

    /// <summary>True when the browser answered from its cache or a service worker.</summary>
    public bool FromCache => Entry.ServedFromCache;

    /// <summary>True when the captured response body hit the capture limit.</summary>
    public bool Truncated => NetworkCaptureLimits.IsResponseBodyTruncated(Entry) == true;

    /// <summary>What this Law remembered on earlier responses or pages in this session.</summary>
    public SessionFacts Session =>
        _session ?? throw new InvalidOperationException("r.Session is only available while a Law is being checked.");

    internal static string? FormatEvidence(IReadOnlyList<string> trace) =>
        trace.Count == 0 ? null : string.Join("; ", trace.Take(10));

    private void Record(string label, string value)
    {
        if (_trace == null || _trace.Count >= 12)
            return;
        var v = value.Length <= 80 ? value : value[..77] + "...";
        _trace.Add($"{label} = {v}");
    }

    public string? Header(string name) => FindHeader(Entry.ResponseHeaders, name);

    public string? RequestHeader(string name) => FindHeader(Entry.RequestHeaders, name);

    private static string? FindHeader(Dictionary<string, string> headers, string name)
    {
        foreach (var kvp in headers)
        {
            if (kvp.Key.Equals(name, StringComparison.OrdinalIgnoreCase))
                return kvp.Value;
        }
        return null;
    }

    public string? Cookie(string name)
    {
        var setCookie = Header("Set-Cookie");
        if (setCookie == null) return null;
        foreach (var part in setCookie.Split(';', StringSplitOptions.TrimEntries))
        {
            var eq = part.IndexOf('=');
            if (eq <= 0) continue;
            var n = part[..eq];
            if (n.Equals(name, StringComparison.OrdinalIgnoreCase))
                return part[(eq + 1)..];
        }
        return null;
    }
}

public sealed class JsonFacts
{
    private readonly JsonElement? _root;
    private readonly List<string>? _trace;
    private readonly string _label;
    private readonly string? _unavailable;

    public JsonFacts(string? json, List<string>? trace = null)
        : this(json, trace, "r.Json", unavailableReason: null)
    {
    }

    internal JsonFacts(string? json, List<string>? trace, string label, string? unavailableReason)
    {
        _trace = trace;
        _label = label;
        _unavailable = unavailableReason;
        if (unavailableReason == null && !string.IsNullOrWhiteSpace(json))
        {
            try
            {
                using var doc = JsonDocument.Parse(json);
                _root = doc.RootElement.Clone();
            }
            catch (JsonException)
            {
                /* invalid json */
            }
        }
    }

    private JsonFacts(JsonElement root, List<string>? trace, string label)
    {
        _root = root;
        _trace = trace;
        _label = label;
    }

    /// <summary>True when the body parsed as JSON.</summary>
    public bool IsValid
    {
        get
        {
            Guard();
            return _root != null;
        }
    }

    public double Number(string path)
    {
        var el = Resolve(path);
        if (el == null)
        {
            Record(path, "∅");
            return double.NaN;
        }
        if (el.Value.ValueKind == JsonValueKind.Number && el.Value.TryGetDouble(out var d))
        {
            Record(path, d.ToString(CultureInfo.InvariantCulture));
            return d;
        }
        if (el.Value.ValueKind == JsonValueKind.String
            && LawNumberParser.TryParseNumber(el.Value.GetString() ?? "", out var parsed))
        {
            Record(path, parsed.ToString(CultureInfo.InvariantCulture));
            return parsed;
        }
        Record(path, el.Value.GetRawText());
        return double.NaN;
    }

    public string? String(string path)
    {
        var s = AsString(Resolve(path));
        Record(path, s == null ? "null" : "\"" + s + "\"");
        return s;
    }

    public bool HasValue(string path)
    {
        var el = Resolve(path);
        var ok = el != null && el.Value.ValueKind != JsonValueKind.Null;
        Record(path, ok ? "present" : "null");
        return ok;
    }

    /// <summary><c>object</c>, <c>array</c>, <c>string</c>, <c>number</c>, <c>boolean</c>, <c>null</c>, or <c>missing</c>.</summary>
    public string Kind(string path = "")
    {
        var el = Resolve(path);
        var kind = el?.ValueKind switch
        {
            JsonValueKind.Object => "object",
            JsonValueKind.Array => "array",
            JsonValueKind.String => "string",
            JsonValueKind.Number => "number",
            JsonValueKind.True or JsonValueKind.False => "boolean",
            JsonValueKind.Null => "null",
            _ => "missing"
        };
        Record($"Kind({path})", kind);
        return kind;
    }

    /// <summary>Array length or object property count at <paramref name="path"/> (empty path = root); -1 when missing.</summary>
    public int Count(string path = "")
    {
        var el = Resolve(path);
        var n = el?.ValueKind switch
        {
            JsonValueKind.Array => el.Value.GetArrayLength(),
            JsonValueKind.Object => el.Value.EnumerateObject().Count(),
            _ => -1
        };
        Record($"Count({path})", n.ToString(CultureInfo.InvariantCulture));
        return n;
    }

    /// <summary>Numbers at <paramref name="arrayPath"/>[*].<paramref name="field"/> — e.g. <c>Numbers("items", "price")</c>.</summary>
    public IReadOnlyList<double> Numbers(string arrayPath, string? field = null)
    {
        var list = new List<double>();
        var arr = Resolve(arrayPath);
        if (arr is not { ValueKind: JsonValueKind.Array })
        {
            Record($"Numbers({arrayPath})", "∅");
            return list;
        }

        foreach (var item in arr.Value.EnumerateArray())
        {
            var el = string.IsNullOrWhiteSpace(field) ? item : ResolveFrom(item, field);
            if (el is { ValueKind: JsonValueKind.Number } n && n.TryGetDouble(out var d))
                list.Add(d);
            else if (el is { ValueKind: JsonValueKind.String } s && LawNumberParser.TryParseNumber(s.GetString() ?? "", out var parsed))
                list.Add(parsed);
        }

        Record($"Numbers({arrayPath}{(field == null ? "" : ", " + field)})",
            string.Join(",", list.Take(8).Select(v => v.ToString(CultureInfo.InvariantCulture))));
        return list;
    }

    /// <summary>Strings at <paramref name="arrayPath"/>[*].<paramref name="field"/> — e.g. <c>Strings("items", "sku")</c>.</summary>
    public IReadOnlyList<string> Strings(string arrayPath, string? field = null)
    {
        var list = new List<string>();
        var arr = Resolve(arrayPath);
        if (arr is not { ValueKind: JsonValueKind.Array })
        {
            Record($"Strings({arrayPath})", "∅");
            return list;
        }

        foreach (var item in arr.Value.EnumerateArray())
        {
            var s = AsString(string.IsNullOrWhiteSpace(field) ? item : ResolveFrom(item, field));
            if (s != null)
                list.Add(s);
        }

        Record($"Strings({arrayPath}{(field == null ? "" : ", " + field)})",
            string.Join(",", list.Take(6).Select(v => "\"" + (v.Length <= 20 ? v : v[..17] + "...") + "\"")));
        return list;
    }

    /// <summary>
    /// True when <paramref name="predicate"/> holds for every item of the array at <paramref name="arrayPath"/>
    /// (empty array: true; missing or not an array: false). Paths inside the predicate are relative to the item.
    /// </summary>
    public bool Each(string arrayPath, Func<JsonFacts, bool> predicate)
    {
        var arr = Resolve(arrayPath);
        var label = $"Each({arrayPath})";
        if (arr is not { ValueKind: JsonValueKind.Array })
        {
            Record(label, "not an array");
            return false;
        }

        var i = 0;
        foreach (var item in arr.Value.EnumerateArray())
        {
            var itemTrace = new List<string>();
            var itemLabel = $"{_label}.{arrayPath}[{i}]";
            if (!predicate(new JsonFacts(item, itemTrace, itemLabel)))
            {
                var detail = itemTrace.Count == 0 ? "" : ": " + string.Join(", ", itemTrace.Take(6));
                Record(label, $"failed at [{i}] of {arr.Value.GetArrayLength()}{detail}");
                return false;
            }
            i++;
        }

        Record(label, $"held for {i} item(s)");
        return true;
    }

    private void Record(string path, string value)
    {
        if (_trace == null || _trace.Count >= 12)
            return;
        var v = value.Length <= 120 ? value : value[..117] + "...";
        _trace.Add(string.IsNullOrEmpty(path) ? $"{_label} = {v}" : $"{_label}.{path} = {v}");
    }

    private void Guard()
    {
        if (_unavailable != null)
            throw new LawNotApplicableException(_unavailable);
    }

    private JsonElement? Resolve(string path)
    {
        Guard();
        if (_root == null)
            return null;
        return string.IsNullOrWhiteSpace(path) ? _root : ResolveFrom(_root.Value, path);
    }

    private static string? AsString(JsonElement? el) =>
        el?.ValueKind switch
        {
            JsonValueKind.String => el.Value.GetString(),
            JsonValueKind.Number => el.Value.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => null
        };

    /// <summary>Dotted path with array indexes: <c>items[0].price</c>, <c>items.0.price</c>, <c>[0].id</c>.</summary>
    private static JsonElement? ResolveFrom(JsonElement current, string path)
    {
        var normalized = path.Replace("[", ".").Replace("]", "");
        foreach (var segment in normalized.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (current.ValueKind == JsonValueKind.Object)
            {
                if (!current.TryGetProperty(segment, out current))
                    return null;
            }
            else if (current.ValueKind == JsonValueKind.Array
                     && int.TryParse(segment, NumberStyles.Integer, CultureInfo.InvariantCulture, out var idx))
            {
                if (idx < 0)
                    idx += current.GetArrayLength();
                if (idx < 0 || idx >= current.GetArrayLength())
                    return null;
                current = current[idx];
            }
            else
            {
                return null;
            }
        }
        return current;
    }
}

public sealed class ConsoleFacts
{
    public ConsoleFacts(ConsoleEntry entry)
    {
        Entry = entry;
        Level = entry.Level.ToString();
        Message = entry.Message;
    }

    public ConsoleEntry Entry { get; }
    public string Level { get; }
    public string Message { get; }
}

public static class LawNumberExtensions
{
    public static bool ApproxEquals(this double a, double b, double tolerance = 0.001) =>
        double.IsNaN(a) || double.IsNaN(b)
            ? false
            : Math.Abs(a - b) <= tolerance;

    public static bool ApproxEquals(this double a, IEnumerable<double> values, double tolerance = 0.001)
    {
        var sum = values.Where(v => !double.IsNaN(v)).Sum();
        return a.ApproxEquals(sum, tolerance);
    }
}
