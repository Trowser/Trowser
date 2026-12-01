using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Trowser.Automation;
using Trowser.Security;
using Trowser.Security.Authz;
using Trowser.Security.WebSocket;

namespace Trowser.Peers;

/// <summary>A value that belongs to one peer session. Seeing it in this session's traffic is a lead.</summary>
public sealed class PeerCanary
{
    public required string Peer { get; init; }
    public required string Value { get; init; }

    /// <summary>True when Trowser generated the value; false for a value the tester typed (an email, a name, …).</summary>
    public bool Generated { get; init; }

    public DateTime AddedAt { get; init; } = DateTime.UtcNow;
}

/// <summary>One place where a peer's canary reached this session. Repeats of the same place add to <see cref="Occurrences"/>.</summary>
public sealed class PeerCanarySighting
{
    public int Id { get; init; }
    public DateTime FirstSeen { get; init; }
    public DateTime LastSeen { get; set; }
    public required string Peer { get; init; }
    public required string Canary { get; init; }

    /// <summary><c>http</c>, <c>sse</c>, or <c>websocket</c>.</summary>
    public required string Source { get; init; }

    public required string Host { get; init; }

    /// <summary>HTTP method, or <c>WS</c> for a WebSocket frame.</summary>
    public required string Method { get; init; }

    public required string Url { get; init; }
    public required string UrlTemplate { get; init; }

    /// <summary>HTTP status of the response. 0 for a WebSocket frame.</summary>
    public int Status { get; init; }

    /// <summary>Text around the first match, taken from the page response. Untrusted.</summary>
    public required string Snippet { get; init; }

    public int Occurrences { get; set; } = 1;
}

/// <summary>
/// Passive cross-identity leak detector. Canaries are values owned by a peer session (planted
/// strings, the peer's email, …). Every response body, event stream, and received WebSocket frame
/// in this session is searched for them; a hit means the peer's data reached this identity.
/// Sends no requests.
/// </summary>
public sealed class PeerCanaryWatch
{
    public const int MinValueLength = 6;
    public const int MaxValueLength = 200;
    public const int MaxCanaries = 200;
    public const int MaxSightings = 500;
    private const int MaxCountedResponses = 10_000;
    private const string GeneratedPrefix = "trwc";
    private const string GeneratedAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789";

    private static readonly Regex JsonUnicodeEscape = new(@"\\u([0-9a-fA-F]{4})", RegexOptions.Compiled);
    private static readonly Regex Whitespace = new(@"\s+", RegexOptions.Compiled);

    private readonly AutomationContext? _context;
    private readonly object _lock = new();
    private readonly List<PeerCanary> _canaries = [];
    private readonly List<PeerCanarySighting> _sightings = [];
    private readonly Dictionary<string, PeerCanarySighting> _sightingsByKey = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _countedResponses = new(StringComparer.Ordinal);
    private int _nextSightingId;
    private int _responsesScanned;
    private int _framesScanned;
    private bool _enabled;
    private PeerCanaryMultiSearch? _cachedSearch;

    public PeerCanaryWatch(AutomationContext? context = null)
    {
        _context = context;
        var stored = PeerCanarySettings.Load();
        lock (_lock)
        {
            foreach (var item in stored.Canaries)
            {
                if (string.IsNullOrWhiteSpace(item.Peer) || string.IsNullOrWhiteSpace(item.Value))
                    continue;
                if (item.Value.Length is < MinValueLength or > MaxValueLength)
                    continue;
                _canaries.Add(new PeerCanary
                {
                    Peer = item.Peer.Trim(),
                    Value = item.Value.Trim(),
                    Generated = item.Generated,
                    AddedAt = item.AddedAt == default ? DateTime.UtcNow : item.AddedAt
                });
            }
            _enabled = stored.Enabled && _canaries.Count > 0;
        }
    }

    /// <summary>Off until the first canary is added. Turning it off keeps the canaries.</summary>
    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (_enabled == value) return;
            _enabled = value;
            Persist();
        }
    }

    /// <summary>Raised once per new sighting place (not for repeats). May fire off the UI thread.</summary>
    public event Action<PeerCanarySighting>? SightingAdded;

    /// <summary>Raised after canaries are added or removed. May fire off the UI thread.</summary>
    public event Action? CanariesChanged;

    public static string Generate()
    {
        var sb = new StringBuilder(GeneratedPrefix, GeneratedPrefix.Length + 8);
        for (var i = 0; i < 8; i++)
            sb.Append(GeneratedAlphabet[RandomNumberGenerator.GetInt32(GeneratedAlphabet.Length)]);
        return sb.ToString();
    }

    /// <summary>
    /// Register a canary for <paramref name="peer"/>. A null or blank value generates one.
    /// Adding a canary turns the watch on.
    /// </summary>
    public PeerCanary Add(string peer, string? value = null)
    {
        peer = (peer ?? "").Trim();
        if (peer.Length == 0)
            throw new ArgumentException("peer is required: the session that owns the canary.");

        var generated = string.IsNullOrWhiteSpace(value);
        var canaryValue = generated ? Generate() : value!.Trim();
        if (canaryValue.Length < MinValueLength)
            throw new ArgumentException($"A canary must be at least {MinValueLength} characters; shorter values match too much unrelated text.");
        if (canaryValue.Length > MaxValueLength)
            throw new ArgumentException($"A canary must be at most {MaxValueLength} characters.");

        PeerCanary canary;
        var changed = false;
        lock (_lock)
        {
            var existing = _canaries.FirstOrDefault(c => c.Value.Equals(canaryValue, StringComparison.OrdinalIgnoreCase));
            if (existing != null)
            {
                if (!existing.Peer.Equals(peer, StringComparison.OrdinalIgnoreCase))
                    throw new ArgumentException($"\"{canaryValue}\" is already a canary of peer \"{existing.Peer}\".");
                if (!_enabled)
                {
                    _enabled = true;
                    changed = true;
                }
                canary = existing;
            }
            else
            {
                if (_canaries.Count >= MaxCanaries)
                    throw new ArgumentException($"At most {MaxCanaries} canaries can be registered.");

                canary = new PeerCanary { Peer = peer, Value = canaryValue, Generated = generated };
                _canaries.Add(canary);
                _cachedSearch = null;
                _enabled = true;
                changed = true;
            }
        }

        if (changed)
        {
            Persist();
            CanariesChanged?.Invoke();
        }
        return canary;
    }

    /// <summary>Remove one canary, or every canary of <paramref name="peer"/> when <paramref name="value"/> is null. Returns how many were removed.</summary>
    public int Remove(string peer, string? value = null)
    {
        int removed;
        lock (_lock)
        {
            removed = _canaries.RemoveAll(c =>
                c.Peer.Equals(peer?.Trim(), StringComparison.OrdinalIgnoreCase)
                && (string.IsNullOrWhiteSpace(value) || c.Value.Equals(value.Trim(), StringComparison.OrdinalIgnoreCase)));
            if (removed > 0)
                _cachedSearch = null;
        }

        if (removed > 0)
        {
            Persist();
            CanariesChanged?.Invoke();
        }
        return removed;
    }

    /// <summary>Drop all sightings. Canaries stay registered.</summary>
    public void ClearSightings()
    {
        lock (_lock)
        {
            _sightings.Clear();
            _sightingsByKey.Clear();
            _countedResponses.Clear();
            _responsesScanned = 0;
            _framesScanned = 0;
        }

        CanariesChanged?.Invoke();
    }

    public List<PeerCanary> GetCanaries(string? peer = null)
    {
        lock (_lock)
        {
            return _canaries
                .Where(c => string.IsNullOrWhiteSpace(peer) || c.Peer.Equals(peer.Trim(), StringComparison.OrdinalIgnoreCase))
                .ToList();
        }
    }

    public List<PeerCanarySighting> GetSightings(int? sinceId = null, string? peer = null)
    {
        lock (_lock)
        {
            return _sightings
                .Where(s => sinceId == null || s.Id > sinceId.Value)
                .Where(s => string.IsNullOrWhiteSpace(peer) || s.Peer.Equals(peer.Trim(), StringComparison.OrdinalIgnoreCase))
                .ToList();
        }
    }

    public object GetStatus()
    {
        lock (_lock)
        {
            return new
            {
                enabled = Enabled,
                canaries = _canaries.Select(c => new
                {
                    peer = c.Peer,
                    value = c.Value,
                    generated = c.Generated,
                    addedAt = c.AddedAt,
                    sightings = _sightings.Count(s => s.Canary.Equals(c.Value, StringComparison.OrdinalIgnoreCase))
                }).ToList(),
                canaryCount = _canaries.Count,
                sightingCount = _sightings.Count,
                responsesScanned = _responsesScanned,
                framesScanned = _framesScanned
            };
        }
    }

    /// <summary>Search a captured response body. Called again when a body arrives late or an event stream grows.</summary>
    public void OnNetworkEntry(NetworkEntry entry)
    {
        if (!Enabled || entry.IsTrowserGenerated || string.IsNullOrEmpty(entry.ResponseBody))
            return;

        List<PeerCanary> canaries;
        PeerCanaryMultiSearch search;
        lock (_lock)
        {
            if (_canaries.Count == 0) return;
            _responsesScanned++;
            canaries = _canaries.ToList();
            search = EnsureSearch_NoLock();
        }

        var matches = Match(entry.ResponseBody, search, canaries);
        if (matches.Count == 0) return;

        var host = AuthzHostKey.Canonical(entry.Url);
        var template = AttackSurfaceMapper.TemplatizePath(entry.Path);
        var source = entry.IsEventStream ? "sse" : "http";
        var responseKey = $"{entry.Timestamp.Ticks}|{entry.Id}|{entry.Url}";
        foreach (var (canary, snippet) in matches)
        {
            Record(canary, source, host, entry.Method, entry.Url,
                string.IsNullOrEmpty(template) ? "/" : template, entry.StatusCode, snippet, responseKey);
        }
    }

    /// <summary>Search a received text WebSocket frame. Frames this session sends are not searched.</summary>
    public void OnWebSocketFrame(string connectionUrl, WebSocketFrame frame)
    {
        if (!Enabled || frame.Direction != "received" || frame.DataType != "text" || string.IsNullOrEmpty(frame.Data))
            return;

        List<PeerCanary> canaries;
        PeerCanaryMultiSearch search;
        lock (_lock)
        {
            if (_canaries.Count == 0) return;
            _framesScanned++;
            canaries = _canaries.ToList();
            search = EnsureSearch_NoLock();
        }

        var matches = Match(frame.Data, search, canaries);
        if (matches.Count == 0) return;

        var host = AuthzHostKey.Canonical(connectionUrl);
        var template = "/";
        if (Uri.TryCreate(connectionUrl, UriKind.Absolute, out var uri))
            template = AttackSurfaceMapper.TemplatizePath(uri.AbsolutePath);
        foreach (var (canary, snippet) in matches)
        {
            Record(canary, "websocket", host, "WS", connectionUrl,
                string.IsNullOrEmpty(template) ? "/" : template, 0, snippet, $"ws|{frame.FrameId}");
        }
    }

    /// <summary>
    /// Canaries found in <paramref name="text"/>, case-insensitively, also after JSON, HTML-entity,
    /// and URL decoding. Each canary is reported once with the text around its first match.
    /// </summary>
    internal static List<(PeerCanary Canary, string Snippet)> Match(
        string text, IReadOnlyList<PeerCanary> canaries) =>
        Match(text, new PeerCanaryMultiSearch(canaries), canaries);

    private static List<(PeerCanary Canary, string Snippet)> Match(
        string text, PeerCanaryMultiSearch search, IReadOnlyList<PeerCanary> canaries)
    {
        var found = new List<(PeerCanary, string)>();
        if (string.IsNullOrEmpty(text) || canaries.Count == 0) return found;

        var pending = new HashSet<int>(Enumerable.Range(0, canaries.Count));
        var buffer = new List<(PeerCanary Canary, int Index)>();
        foreach (var variant in Variants(text))
        {
            search.FindFirst(variant, buffer, pending);
            foreach (var (canary, index) in buffer)
                found.Add((canary, Snippet(variant, index, canary.Value.Length)));
            if (pending.Count == 0) break;
        }

        return found;
    }

    private PeerCanaryMultiSearch EnsureSearch_NoLock()
    {
        if (_cachedSearch == null)
            _cachedSearch = new PeerCanaryMultiSearch(_canaries);
        return _cachedSearch;
    }

    private void Persist()
    {
        List<StoredPeerCanary> stored;
        bool enabled;
        lock (_lock)
        {
            stored = _canaries.Select(c => new StoredPeerCanary
            {
                Peer = c.Peer,
                Value = c.Value,
                Generated = c.Generated,
                AddedAt = c.AddedAt
            }).ToList();
            enabled = _enabled;
        }
        PeerCanarySettings.Save(new PeerCanarySettingsData { Enabled = enabled, Canaries = stored });
    }

    private static IEnumerable<string> Variants(string text)
    {
        yield return text;

        if (text.Contains('\\'))
        {
            var json = JsonUnicodeEscape.Replace(text, m => ((char)Convert.ToInt32(m.Groups[1].Value, 16)).ToString())
                .Replace("\\/", "/");
            if (json != text) yield return json;
        }

        if (text.Contains('&'))
        {
            var html = WebUtility.HtmlDecode(text);
            if (html != text) yield return html;
        }

        if (text.Contains('%'))
        {
            string url;
            try { url = Uri.UnescapeDataString(text); }
            catch (UriFormatException) { url = text; }
            if (url != text) yield return url;
        }
    }

    internal static string Snippet(string text, int index, int length)
    {
        const int context = 40;
        var start = Math.Max(0, index - context);
        var end = Math.Min(text.Length, index + length + context);
        var slice = Whitespace.Replace(text[start..end], " ");
        var sb = new StringBuilder(slice.Length + 2);
        if (start > 0) sb.Append('…');
        foreach (var ch in slice)
            sb.Append(char.IsControl(ch) ? ' ' : ch);
        if (end < text.Length) sb.Append('…');
        return sb.ToString();
    }

    private void Record(
        PeerCanary canary, string source, string host, string method, string url,
        string template, int status, string snippet, string responseKey)
    {
        PeerCanarySighting? added = null;
        lock (_lock)
        {
            if (_countedResponses.Count >= MaxCountedResponses)
                _countedResponses.Clear();
            if (!_countedResponses.Add($"{responseKey}|{canary.Value}"))
                return;

            var key = $"{canary.Peer}|{canary.Value}|{source}|{method}|{host}|{template}";
            if (_sightingsByKey.TryGetValue(key, out var existing))
            {
                existing.Occurrences++;
                existing.LastSeen = DateTime.UtcNow;
                return;
            }

            var now = DateTime.UtcNow;
            added = new PeerCanarySighting
            {
                Id = ++_nextSightingId,
                FirstSeen = now,
                LastSeen = now,
                Peer = canary.Peer,
                Canary = canary.Value,
                Source = source,
                Host = host,
                Method = method.ToUpperInvariant(),
                Url = url,
                UrlTemplate = template,
                Status = status,
                Snippet = snippet
            };
            _sightings.Add(added);
            _sightingsByKey[key] = added;
            if (_sightings.Count > MaxSightings)
            {
                var dropped = _sightings[0];
                _sightings.RemoveAt(0);
                _sightingsByKey.Remove($"{dropped.Peer}|{dropped.Canary}|{dropped.Source}|{dropped.Method}|{dropped.Host}|{dropped.UrlTemplate}");
            }
        }

        Report(added);
        SightingAdded?.Invoke(added);
    }

    /// <summary>Put a new sighting in the Live Authz Shadow log and the Shadow findings.</summary>
    private void Report(PeerCanarySighting sighting)
    {
        var where = sighting.Source switch
        {
            "websocket" => "a WebSocket frame received from",
            "sse" => "the event stream of",
            _ => "the response to"
        };
        var reason = $"Canary \"{sighting.Canary}\" of peer \"{sighting.Peer}\" appeared in {where} {sighting.Method} {sighting.Url} in this session.";

        try
        {
            _context?.LiveAuthzShadow?.RecordCanarySighting(new LiveAuthzShadowResult
            {
                Host = sighting.Host,
                Method = sighting.Method,
                Url = sighting.Url,
                UrlTemplate = sighting.UrlTemplate,
                Peer = sighting.Peer,
                Verdict = AuthzVerdictKind.ConfirmedLeak,
                Confidence = "high",
                Reason = reason,
                OwnerStatus = sighting.Status
            });

            _context?.SecurityShadow?.AddCustomFinding(
                Severity.High,
                $"Peer canary seen: {sighting.Method} {sighting.UrlTemplate}",
                reason + $" Context: {sighting.Snippet}",
                recommendation: "Check whether this identity should see the peer's data here. If not, scope the query or the " +
                    "event to the data owner server-side. If the data is meant to be shared, classify the resource as shared.",
                audit: "authz",
                url: sighting.Url);
        }
        catch (Exception ex)
        {
            TrowserLog.Warn($"Peer canary report failed: {ex.Message}");
        }
    }
}
