namespace Trowser.Security.ActiveScan;

/// <summary>Limits for one <see cref="ProbeGate"/>. 0 means "no limit" for counts.</summary>
public sealed class ProbeGateOptions
{
    /// <summary>Total probe requests allowed for the run. 0 = no cap (playbooks use their own budget).</summary>
    public int MaxRequests { get; set; }

    /// <summary>Shorten probe timeouts to about 5× the observed p95 latency (never below <see cref="MinTimeoutMs"/>).</summary>
    public bool AdaptiveTimeouts { get; set; }

    /// <summary>Floor for adaptive timeouts; high enough for 5-second time-based payloads.</summary>
    public int MinTimeoutMs { get; set; } = 8_000;

    /// <summary>Consecutive timeouts / transport errors / 502–504 before an endpoint is skipped for the rest of the run.</summary>
    public int QuarantineAfter { get; set; } = 3;

    /// <summary>WAF-shaped blocks (403/406 with a WAF marker) before an endpoint is skipped.</summary>
    public int WafBlocksBeforeSkip { get; set; } = 3;

    /// <summary>Longest wait honoured for a Retry-After or back-off.</summary>
    public int MaxBackoffMs { get; set; } = 30_000;

    /// <summary>Pause between requests once the host looks slow or rate-limited.</summary>
    public int GentlePacingMs { get; set; } = 250;
}

/// <summary>Thrown when the run's request budget is used up; the pipeline returns partial results.</summary>
public sealed class ProbeBudgetExhaustedException(int maxRequests)
    : OperationCanceledException($"Request budget ({maxRequests}) used up — returning partial results.")
{
    public int MaxRequests { get; } = maxRequests;
}

/// <summary>Thrown for a request to an endpoint the gate has stopped probing (scanners treat it like a failed request).</summary>
public sealed class ProbeGateRefusedException(string reason) : Exception(reason);

/// <summary>
/// Sits in front of every probe request of an active scan: counts requests against a budget, shortens
/// timeouts once latency is known, waits out 429/Retry-After, stops probing endpoints that keep timing out
/// or are blocked by a WAF, and slows down when the host gets slow. Thread-safe; pure logic, the caller
/// sends the request and does the waiting.
/// </summary>
public sealed class ProbeGate
{
    private readonly object _lock = new();
    private readonly Func<DateTime> _now;
    private readonly Random _jitter;
    private readonly List<long> _latencies = [];
    private readonly Dictionary<string, int> _consecutiveFailures = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _wafBlocks = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _skipped = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _endpointsTested = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _hostsWithSuccess = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _waitUntil = DateTime.MinValue;
    private int _consecutive429;
    private double _baselineMedianMs;

    public ProbeGate(ProbeGateOptions? options = null, Func<DateTime>? clock = null, int? seed = null)
    {
        Options = options ?? new ProbeGateOptions();
        _now = clock ?? (() => DateTime.UtcNow);
        _jitter = seed.HasValue ? new Random(seed.Value) : new Random();
    }

    public ProbeGateOptions Options { get; }

    public sealed record Admission(int TimeoutMs, int DelayMs);

    public sealed class Stats
    {
        public int Requests { get; init; }
        /// <summary>Distinct endpoints (method + host + path) that received at least one request.</summary>
        public int EndpointsTested { get; init; }
        public int MaxRequests { get; init; }
        public bool BudgetExhausted { get; init; }
        public int Refused { get; init; }
        public int Timeouts { get; init; }
        public int RateLimited { get; init; }
        public int WafBlocks { get; init; }
        public int BackoffMs { get; init; }
        public int? P95LatencyMs { get; init; }
        public int? AdaptiveTimeoutMs { get; init; }
        public bool GentleMode { get; init; }
        public string? GentleReason { get; init; }
        public IReadOnlyDictionary<string, string> SkippedEndpoints { get; init; } = new Dictionary<string, string>();
    }

    private int _requests, _refused, _timeouts, _rateLimited, _wafTotal, _backoffMs;
    private string? _gentleReason;

    public bool BudgetExhausted
    {
        get { lock (_lock) return Options.MaxRequests > 0 && _requests >= Options.MaxRequests; }
    }

    /// <summary>
    /// Ask to send one request. Throws <see cref="ProbeBudgetExhaustedException"/> when the budget is used up and
    /// <see cref="ProbeGateRefusedException"/> when the endpoint is no longer probed. Otherwise returns the timeout
    /// to use and how long to wait first.
    /// </summary>
    /// <param name="timingProbe">A deliberate sleep: keep the requested timeout instead of the adaptive one.</param>
    public Admission Admit(string method, string url, int requestedTimeoutMs, bool timingProbe = false)
    {
        lock (_lock)
        {
            var key = EndpointKey(method, url);
            if (_skipped.TryGetValue(key, out var why))
            {
                _refused++;
                throw new ProbeGateRefusedException($"Probe gate skipped {key}: {why}");
            }
            if (Options.MaxRequests > 0 && _requests >= Options.MaxRequests)
                throw new ProbeBudgetExhaustedException(Options.MaxRequests);
            _requests++;
            _endpointsTested.Add(key);

            var now = _now();
            var delay = _waitUntil > now ? (int)(_waitUntil - now).TotalMilliseconds : 0;
            if (_gentleReason != null)
                delay = Math.Max(delay, Options.GentlePacingMs);
            _backoffMs += delay;

            var timeout = requestedTimeoutMs;
            var adaptive = timingProbe ? null : AdaptiveTimeoutMsLocked();
            if (adaptive is { } a && requestedTimeoutMs > 0)
                timeout = Math.Min(requestedTimeoutMs, a);
            return new Admission(timeout, Math.Min(delay, Options.MaxBackoffMs));
        }
    }

    /// <summary>
    /// Record the outcome of one request. <paramref name="status"/> 0 with <paramref name="error"/> = transport failure.
    /// </summary>
    public void Observe(
        string method, string url, int status, long elapsedMs, string? error,
        string? retryAfter = null, bool wafMarker = false)
    {
        lock (_lock)
        {
            var key = EndpointKey(method, url);
            var host = HostOf(url);
            var timedOut = error != null && (error.Contains("timed out", StringComparison.OrdinalIgnoreCase)
                                             || error.Contains("timeout", StringComparison.OrdinalIgnoreCase)
                                             || error.Contains("canceled", StringComparison.OrdinalIgnoreCase));
            var transportFailure = status == 0 && error != null;
            if (timedOut) _timeouts++;

            if (status == 429)
            {
                _rateLimited++;
                _consecutive429++;
                var retrySeconds = retryAfter != null ? RateLimitRespectHelper.ParseRetryAfterSeconds(retryAfter) : 0;
                var exponential = 1000.0 * Math.Pow(2, Math.Min(_consecutive429 - 1, 5));
                var waitMs = Math.Max(retrySeconds * 1000, exponential) + _jitter.Next(0, 250);
                waitMs = Math.Min(waitMs, Options.MaxBackoffMs);
                var until = _now().AddMilliseconds(waitMs);
                if (until > _waitUntil) _waitUntil = until;
                _gentleReason ??= "the server answered 429 Too Many Requests";
                return;
            }
            _consecutive429 = 0;

            if (transportFailure || status is 502 or 503 or 504)
            {
                var n = _consecutiveFailures[key] = _consecutiveFailures.GetValueOrDefault(key) + 1;
                if (n >= Options.QuarantineAfter && !_skipped.ContainsKey(key))
                    _skipped[key] = timedOut
                        ? $"{n} timeouts in a row"
                        : status > 0 ? $"{n} gateway errors ({status}) in a row" : $"{n} failed requests in a row";
                return;
            }
            _consecutiveFailures[key] = 0;

            if (status is 403 or 406 && wafMarker && _hostsWithSuccess.Contains(host))
            {
                _wafTotal++;
                var n = _wafBlocks[key] = _wafBlocks.GetValueOrDefault(key) + 1;
                if (n >= Options.WafBlocksBeforeSkip && !_skipped.ContainsKey(key))
                    _skipped[key] = $"blocked by a WAF {n} times";
                if (_wafTotal >= Options.WafBlocksBeforeSkip * 2)
                    _gentleReason ??= "a WAF is blocking probes";
                return;
            }

            if (status is >= 200 and < 500 and not (403 or 406))
                _hostsWithSuccess.Add(host);

            if (status > 0 && elapsedMs >= 0)
            {
                _latencies.Add(elapsedMs);
                if (_latencies.Count == 5)
                    _baselineMedianMs = Math.Max(Median(_latencies), 50);
                else if (_latencies.Count > 10 && _gentleReason == null)
                {
                    var recent = Median(_latencies.Skip(_latencies.Count - 5).ToList());
                    if (recent > 3 * _baselineMedianMs && recent > 1000)
                        _gentleReason = $"responses slowed from ~{_baselineMedianMs:0} ms to ~{recent:0} ms";
                }
            }
        }
    }

    public Stats Snapshot()
    {
        lock (_lock)
        {
            return new Stats
            {
                Requests = _requests,
                EndpointsTested = _endpointsTested.Count,
                MaxRequests = Options.MaxRequests,
                BudgetExhausted = Options.MaxRequests > 0 && _requests >= Options.MaxRequests,
                Refused = _refused,
                Timeouts = _timeouts,
                RateLimited = _rateLimited,
                WafBlocks = _wafTotal,
                BackoffMs = _backoffMs,
                P95LatencyMs = _latencies.Count >= 5 ? (int)Percentile(_latencies, 0.95) : null,
                AdaptiveTimeoutMs = AdaptiveTimeoutMsLocked(),
                GentleMode = _gentleReason != null,
                GentleReason = _gentleReason,
                SkippedEndpoints = new Dictionary<string, string>(_skipped, StringComparer.OrdinalIgnoreCase)
            };
        }
    }

    private int? AdaptiveTimeoutMsLocked()
    {
        if (!Options.AdaptiveTimeouts || _latencies.Count < 5) return null;
        return (int)Math.Max(Options.MinTimeoutMs, 5 * Percentile(_latencies, 0.95));
    }

    /// <summary>Method + host + path (query dropped): one endpoint for quarantine and WAF counting.</summary>
    public static string EndpointKey(string method, string url)
    {
        var m = string.IsNullOrWhiteSpace(method) ? "GET" : method.Trim().ToUpperInvariant();
        if (Uri.TryCreate(url, UriKind.Absolute, out var u) && !string.IsNullOrEmpty(u.Host))
            return $"{m} {u.Host.ToLowerInvariant()}{u.AbsolutePath}";
        return $"{m} {url.Split('?', '#')[0]}";
    }

    private static string HostOf(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host.ToLowerInvariant() : "";

    private static readonly string[] WafBodyMarkers =
    [
        "attention required", "cf-error", "request blocked", "your request has been blocked", "modsecurity",
        "incapsula", "imperva", "sucuri", "akamai reference", "access denied by security policy", "web application firewall"
    ];

    private static readonly string[] WafHeaderMarkers = ["cf-ray", "x-sucuri-block", "x-amzn-waf-action", "x-iinfo", "x-cdn"];

    /// <summary>True for a 403/406 that looks like a WAF block page rather than the application's own denial.</summary>
    public static bool LooksLikeWafBlock(int status, IReadOnlyDictionary<string, string>? headers, string? body)
    {
        if (status is not (403 or 406)) return false;
        if (headers != null && WafHeaderMarkers.Any(h => headers.ContainsKey(h)) && status == 403
            && (body ?? "").Length < 20_000 && (body ?? "").Contains("block", StringComparison.OrdinalIgnoreCase))
            return true;
        var text = body ?? "";
        if (text.Length > 200_000) text = text[..200_000];
        return WafBodyMarkers.Any(m => text.Contains(m, StringComparison.OrdinalIgnoreCase));
    }

    private static double Median(List<long> values) => Percentile(values, 0.5);

    private static double Percentile(List<long> values, double p)
    {
        if (values.Count == 0) return 0;
        var sorted = values.OrderBy(v => v).ToList();
        var idx = (int)Math.Ceiling(p * sorted.Count) - 1;
        return sorted[Math.Clamp(idx, 0, sorted.Count - 1)];
    }
}
