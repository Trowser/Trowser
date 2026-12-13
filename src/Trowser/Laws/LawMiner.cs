using Trowser.Automation;

namespace Trowser.Laws;

/// <summary>
/// Passive observation of network, console and page patterns to propose Law candidates.
/// Each proposal is ranked (<see cref="LawProposal.Score"/>) and withdrawn again when a counterexample shows up.
/// Split by source: this file (HTTP status, console, ranking), <c>LawMiner.Json.cs</c> (response bodies),
/// <c>LawMiner.Dom.cs</c> (rendered pages and page↔response relations).
/// </summary>
public sealed partial class LawMiner
{
    private readonly LawProposalStore _proposals;
    private readonly Dictionary<string, int> _endpointResponses = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _endpointNon2xx = new(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _endpointPagePaths = new(StringComparer.Ordinal);
    private readonly object _lock = new();

    /// <summary>Store changes of the current pass, collected while <see cref="_lock"/> is held and applied after.</summary>
    private readonly List<LawProposal> _offers = [];
    private readonly List<string> _withdrawals = [];

    /// <summary>(host, normalized path) pairs of current Shadow findings; proposals touching them rank higher.</summary>
    private HashSet<string> _findingKeys = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Upper bound per counter so a long session (or a site with unbounded URLs) cannot grow memory forever.</summary>
    internal const int MaxKeysPerCounter = 5000;

    /// <summary>Distinct page paths an endpoint must be seen from before "always 2xx" is proposed.</summary>
    internal const int MinPagePathsForSuccessLaw = 3;

    /// <summary>
    /// Mined proposals pending per host. A short list a tester reads beats a long one they dismiss;
    /// stronger proposals displace weaker ones as more is observed.
    /// </summary>
    public const int MaxPendingPerHost = 12;

    /// <summary>
    /// Mined proposals of one kind pending per host, so one table or one wide response cannot take every slot.
    /// </summary>
    public const int MaxPendingPerHostKind = 3;

    /// <summary>
    /// Kinds the miner no longer offers. Shadow already reports 5xx responses and console errors as findings,
    /// so a Law for each endpoint or host only added noise. "Element is present" filled the list with layout
    /// containers, and "list is never empty" described the test data rather than the application.
    /// "dom-table-no-empty" (one Law per column) became "dom-table-filled" (one Law per table).
    /// Persisted proposals of these kinds are dropped on load.
    /// </summary>
    public static readonly IReadOnlySet<string> RetiredKinds =
        new HashSet<string>(StringComparer.Ordinal) { "http-no-5xx", "console-clean", "json-non-null", "dom-present", "json-array-nonempty", "dom-table-no-empty" };

    private const int MaxPagePathsPerEndpoint = 50;

    public LawMiner(LawProposalStore proposals) => _proposals = proposals;

    /// <summary>URLs of current Shadow findings, read once per ranking pass. Optional.</summary>
    public Func<IEnumerable<string>>? FindingUrls { get; set; }

    /// <summary>Forgets everything observed so far; mining starts over from the next response or page.</summary>
    public void Reset()
    {
        lock (_lock)
        {
            _endpointResponses.Clear();
            _endpointNon2xx.Clear();
            _endpointPagePaths.Clear();
            _offers.Clear();
            _withdrawals.Clear();
            _json.Clear();
            _offered.Clear();
            _pageLeaves.Clear();
            _pageLeavesOrder.Clear();
            ResetDom();
        }
    }

    /// <param name="pageUrl">The page that made the request; "always 2xx" needs the endpoint seen from several pages.</param>
    public void ObserveResponse(NetworkEntry entry, string pageHost, string? pageUrl = null)
    {
        if (IsNonMinableUrl(entry.Url))
            return;
        // Preflights and HEAD carry no contract of their own; static files are covered by Shadow's network audit.
        if (entry.Method is "OPTIONS" or "HEAD" || IsStaticAsset(entry.Url))
            return;

        var path = NormalizeEndpointPath(entry.Url);
        lock (_lock)
        {
            if (!string.IsNullOrWhiteSpace(entry.Method) && !string.IsNullOrWhiteSpace(path))
            {
                var endpointKey = $"{pageHost}|{entry.Method}|{path}";
                Bump(_endpointResponses, endpointKey);
                // 304 Not Modified is a successful revalidation, not a counterexample.
                if ((entry.StatusCode < 200 || entry.StatusCode >= 300) && entry.StatusCode != 304)
                    Bump(_endpointNon2xx, endpointKey);
                NotePagePath(endpointKey, pageUrl);
                ObserveJsonBody(entry, endpointKey, pageUrl);
            }
        }
    }

    private void NotePagePath(string endpointKey, string? pageUrl)
    {
        if (string.IsNullOrWhiteSpace(pageUrl) || !Uri.TryCreate(pageUrl, UriKind.Absolute, out var page))
            return;
        if (!_endpointPagePaths.TryGetValue(endpointKey, out var paths))
        {
            if (_endpointPagePaths.Count >= MaxKeysPerCounter)
                return;
            _endpointPagePaths[endpointKey] = paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }
        if (paths.Count < MaxPagePathsPerEndpoint)
            paths.Add(NormalizeEndpointPath(page.AbsolutePath));
    }

    private static void Bump(Dictionary<string, int> counter, string key)
    {
        if (counter.TryGetValue(key, out var n))
            counter[key] = n + 1;
        else if (counter.Count < MaxKeysPerCounter)
            counter[key] = 1;
    }

    /// <summary>
    /// Path without query string, with id-like segments (numbers, GUIDs, long hex/base64 tokens) folded
    /// to <c>*</c>, so <c>/api/orders/123</c> and <c>/api/orders/456</c> count as one endpoint.
    /// </summary>
    internal static string NormalizeEndpointPath(string url)
    {
        var path = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.AbsolutePath : url.Split('?', '#')[0];
        var segments = path.Split('/');
        for (var i = 0; i < segments.Length; i++)
        {
            if (IsIdLikeSegment(segments[i]))
                segments[i] = "*";
        }
        return string.Join('/', segments);
    }

    private static bool IsIdLikeSegment(string seg)
    {
        if (seg.Length == 0)
            return false;
        if (seg.All(char.IsDigit))
            return true;
        if (Guid.TryParse(seg, out _))
            return true;
        if (seg.Length >= 16 && seg.All(Uri.IsHexDigit))
            return true;
        // Opaque tokens: long, mixed letters+digits, no separators typical of words.
        return seg.Length >= 20
               && seg.Any(char.IsDigit)
               && seg.Any(char.IsLetter)
               && seg.All(c => char.IsLetterOrDigit(c) || c is '_' or '-');
    }

    /// <summary>Re-ranks everything observed so far: adds proposals that now hold, withdraws ones a counterexample broke.</summary>
    public void RankAndPropose(int minObservations = 5)
    {
        var findingKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var url in FindingUrls?.Invoke() ?? [])
            {
                if (Uri.TryCreate(url, UriKind.Absolute, out var u))
                    findingKeys.Add(u.Host + "|" + NormalizeEndpointPath(u.AbsolutePath));
            }
        }
        catch
        {
            /* findings are a ranking hint only */
        }

        List<LawProposal> offers;
        List<string> withdrawals;
        lock (_lock)
        {
            _findingKeys = findingKeys;
            ProposeJson(minObservations);
            ProposeHttpSuccess(minObservations);
            ProposeDom(minObservations);
            offers = [.. _offers];
            withdrawals = [.. _withdrawals];
            _offers.Clear();
            _withdrawals.Clear();
        }

        _proposals.ApplyMining(offers, withdrawals, MaxPendingPerHost, MaxPendingPerHostKind);
    }

    private void Offer(LawProposal proposal) => _offers.Add(proposal);

    private void Retract(string id) => _withdrawals.Add(id);

    // ---- ranking ----

    /// <summary>
    /// Relations between values (a total is a sum, the page shows what the API sent) are what a tester would not
    /// think to write; single-field shape facts are cheap and rank last.
    /// </summary>
    private static int KindBase(string kind) => kind switch
    {
        "dom-sum" => 60,
        "dom-json-equal" => 55,
        "json-unique-ids" => 45,
        "json-enum" or "json-format" or "dom-table-filled" => 35,
        "http-2xx" or "json-number" => 30,
        "dom-format" => 25,
        "json-shape" => 20,
        _ => 20
    };

    /// <summary>
    /// 0–100. Relations and sums beat single-field facts; more samples and more distinct pages add
    /// confidence; a Shadow finding on the same host+path suggests the area is worth guarding.
    /// </summary>
    internal int Score(string kind, int observations, int pages, string host, IEnumerable<string> paths)
    {
        var score = KindBase(kind);
        score += (int)Math.Min(20, 5 * Math.Log2(Math.Max(1, observations)));
        score += Math.Min(15, 5 * Math.Max(0, pages - 1));
        if (_findingKeys.Count > 0 && paths.Any(p => _findingKeys.Contains(host + "|" + p)))
            score += 20;
        return Math.Clamp(score, 0, 100);
    }

    private static string SimilarityKey(string kind, string host, string subject) =>
        $"{kind}|{host}|{subject}".ToLowerInvariant();

    private IReadOnlyCollection<string> PagePathsOf(string endpointKey) =>
        _endpointPagePaths.GetValueOrDefault(endpointKey) ?? (IReadOnlyCollection<string>)Array.Empty<string>();

    /// <summary>
    /// "Always 2xx" for API endpoints (ones that answered with JSON) used from several pages. 5xx alone is not
    /// proposed: Shadow already reports server errors on every endpoint as findings.
    /// </summary>
    private void ProposeHttpSuccess(int minObservations)
    {
        foreach (var (key, total) in _endpointResponses)
        {
            var parts = key.Split('|', 3);
            if (parts.Length < 3)
                continue;

            var host = parts[0];
            var method = parts[1];
            var path = parts[2];
            var successId = $"mining:http-2xx:{key}";
            var non2xx = _endpointNon2xx.GetValueOrDefault(key);

            // A counterexample seen after the proposal was made withdraws it.
            if (non2xx > 0)
            {
                Retract(successId);
                continue;
            }

            var pagePaths = PagePathsOf(key);
            if (total < minObservations || pagePaths.Count < MinPagePathsForSuccessLaw || !_json.ContainsKey(key))
                continue;

            var scorePaths = pagePaths.Append(path).ToList();
            Offer(new LawProposal
            {
                Id = successId,
                Title = $"{method} {path} always 2xx",
                Code = $$"""
                    Site("{{LawMinerCode.Escape(host)}}");

                    Law("{{LawMinerCode.Escape(method)}} {{LawMinerCode.Escape(path)}} always 2xx")
                        .OnResponse("{{LawMinerCode.Escape(method)}} {{LawMinerCode.Escape(path)}}"){{(path.Contains('*') ? $"\n    .When(r => true{LawMinerCode.SegmentGuard(path)})" : "")}}
                        .Expect(r => r.Status >= 200 && r.Status < 300 || r.Status == 304);
                    """,
                Source = "mining",
                Kind = "http-2xx",
                Observations = total,
                Counterexamples = 0,
                Host = host,
                Pages = pagePaths.Count,
                Score = Score("http-2xx", total, pagePaths.Count, host, scorePaths),
                SimilarityKey = SimilarityKey("http-2xx", host, path),
                Rationale =
                    $"All {total} captured responses for {method} {path} on {host} returned HTTP 2xx, from {pagePaths.Count} different pages.",
                Evidence =
                [
                    $"Sample size: {total} response(s) in this session, requested from {pagePaths.Count} page path(s).",
                    "Non-2xx responses: 0."
                ]
            });
        }
    }

    /// <summary><c>/api/orders/*</c> → <c>/api</c>; used to group similar endpoint proposals.</summary>
    private static string FirstSegment(string path)
    {
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length == 0 ? "/" : "/" + parts[0];
    }

    private static readonly HashSet<string> StaticExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".js", ".mjs", ".css", ".map", ".json", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico",
        ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".wasm", ".txt", ".xml", ".webmanifest"
    };

    /// <summary>
    /// Files served as-is (bundles, styles, images, fonts, translation files). Their names often carry a content hash,
    /// so a Law about them goes stale on the next deploy.
    /// </summary>
    internal static bool IsStaticAsset(string url)
    {
        var path = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.AbsolutePath : url.Split('?', '#')[0];
        var last = path[(path.LastIndexOf('/') + 1)..];
        var dot = last.LastIndexOf('.');
        return dot > 0 && StaticExtensions.Contains(last[dot..]);
    }

    private static bool IsNonMinableUrl(string url) =>
        url.StartsWith("data:", StringComparison.OrdinalIgnoreCase)
        || url.StartsWith("blob:", StringComparison.OrdinalIgnoreCase)
        || url.StartsWith("about:", StringComparison.OrdinalIgnoreCase);
}
