using System.Text.RegularExpressions;
using Trowser.Security;

namespace Trowser.Robustness;

/// <summary>Response categories assigned by <see cref="FuzzResponseClassifier"/>, most severe first.</summary>
public static class FuzzCategory
{
    public const string ServerError = "server-error";
    public const string ErrorPattern = "error-pattern";
    public const string ReflectedUnescaped = "reflected-unescaped";
    public const string OpenRedirect = "open-redirect";
    public const string Timing = "timing";
    public const string GrepMatch = "grep-match";
    public const string StatusChange = "status-change";
    public const string LengthChange = "length-change";
    public const string ContentTypeChange = "content-type-change";
    public const string Retest = "retest";
    public const string ExpectedRejection = "expected-rejection";
    public const string BaselineLike = "baseline-like";

    public static int Severity(string category) => category switch
    {
        ServerError or ErrorPattern or OpenRedirect => 3,
        ReflectedUnescaped or Timing or GrepMatch => 2,
        StatusChange or LengthChange or ContentTypeChange or Retest => 1,
        _ => 0,
    };

    public static string Describe(string category) => category switch
    {
        ServerError => "server error",
        ErrorPattern => "stack trace / DB error",
        ReflectedUnescaped => "reflected unescaped",
        OpenRedirect => "open redirect",
        Timing => "slow response",
        GrepMatch => "grep match",
        StatusChange => "status differs from baseline",
        LengthChange => "length differs from baseline",
        ContentTypeChange => "content type differs",
        Retest => "client-side failure, retest",
        ExpectedRejection => "expected rejection",
        _ => "baseline-like",
    };
}

/// <summary>Shape of a response used for calibration and clustering.</summary>
public readonly record struct FuzzResponseSignature(int Status, int Length, int Words, int Lines, string ContentType)
{
    /// <summary>
    /// Build a signature. Occurrences of <paramref name="injected"/> values are subtracted from
    /// the length so a server that echoes input does not make every payload look different.
    /// </summary>
    public static FuzzResponseSignature From(int status, string body, string? contentType, IEnumerable<string> injected)
    {
        var length = body.Length;
        // Short values (quotes, digits) would subtract unrelated characters, so only longer ones count.
        foreach (var value in injected.Where(v => v.Length >= 4).Distinct(StringComparer.Ordinal))
            length -= CountOccurrences(body, value) * value.Length;
        var words = 0;
        var inWord = false;
        var lines = body.Length == 0 ? 0 : 1;
        foreach (var c in body)
        {
            if (c == '\n') lines++;
            var ws = char.IsWhiteSpace(c);
            if (!ws && !inWord) words++;
            inWord = !ws;
        }
        return new FuzzResponseSignature(status, Math.Max(0, length), words, lines, BaseContentType(contentType));
    }

    internal static int CountOccurrences(string haystack, string needle)
    {
        if (needle.Length == 0) return 0;
        var count = 0;
        var i = 0;
        while ((i = haystack.IndexOf(needle, i, StringComparison.Ordinal)) >= 0)
        {
            count++;
            i += needle.Length;
        }
        return count;
    }

    private static string BaseContentType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType)) return "";
        var semi = contentType.IndexOf(';');
        return (semi >= 0 ? contentType[..semi] : contentType).Trim().ToLowerInvariant();
    }
}

/// <summary>
/// The "normal" response learned from the baseline (base values) and, when enabled, two benign
/// random values (ffuf <c>-ac</c> idea).
/// </summary>
public sealed class FuzzCalibration
{
    public List<FuzzResponseSignature> Samples { get; } = [];
    public int MaxDurationMs { get; set; }

    /// <summary>Error patterns already present in calibration responses (ignored afterwards).</summary>
    public HashSet<string> ErrorPatternsPresent { get; } = new(StringComparer.OrdinalIgnoreCase);

    public void Add(int status, string body, string? contentType, IEnumerable<string> injected, int durationMs)
    {
        Samples.Add(FuzzResponseSignature.From(status, body, contentType, injected));
        MaxDurationMs = Math.Max(MaxDurationMs, durationMs);
        foreach (var p in FuzzResponseClassifier.ErrorPatterns)
            if (body.Contains(p, StringComparison.OrdinalIgnoreCase))
                ErrorPatternsPresent.Add(p);
    }

    public bool HasSamples => Samples.Count > 0;

    public int LengthTolerance
    {
        get
        {
            if (Samples.Count == 0) return 0;
            var min = Samples.Min(s => s.Length);
            var max = Samples.Max(s => s.Length);
            return Math.Max(50, (int)(max * 0.05)) + (max - min);
        }
    }

    public bool StatusMatches(int status) => Samples.Any(s => s.Status == status);

    public bool LengthMatches(int length)
    {
        if (Samples.Count == 0) return true;
        var tol = LengthTolerance;
        return length >= Samples.Min(s => s.Length) - tol && length <= Samples.Max(s => s.Length) + tol;
    }

    public bool ContentTypeMatches(string contentType) =>
        Samples.Count == 0 || Samples.Any(s => s.ContentType == contentType);

    public string Describe()
    {
        if (Samples.Count == 0) return "no baseline";
        var statuses = string.Join("/", Samples.Select(s => s.Status).Distinct());
        return $"status {statuses}, length {Samples.Min(s => s.Length)}–{Samples.Max(s => s.Length)} (±{LengthTolerance}), {Samples.Count} sample(s)";
    }
}

/// <summary>
/// One classifier for fuzz responses: absolute signals (5xx, stack traces / DB errors,
/// unescaped reflection, open redirect, timing, user grep) and differences from calibration.
/// </summary>
public sealed class FuzzResponseClassifier
{
    /// <summary>Error patterns merged from the request fuzzer and the authz parameter fuzzer.</summary>
    public static readonly string[] ErrorPatterns =
    [
        "stack trace", "stacktrace", "at System.", "at Microsoft.", "at java.", "at org.springframework",
        "NullReferenceException", "NullPointerException", "ArgumentException", "InvalidOperationException",
        "System.Exception", "Unhandled exception", "Internal Server Error",
        "SQLSTATE", "SQL syntax", "MySQLSyntaxError", "mysql_", "pg_query", "ORA-",
        "sqlite3.", "SQLITE_ERROR", "syntax error",
        "django.core.exceptions", "Traceback (most recent call last)",
        "PHP Fatal error", "PHP Warning", "PHP Notice",
        "java.lang.", "javax.", "org.springframework",
        "TypeError:", "ReferenceError:", "SyntaxError:",
        "ECONNREFUSED", "ENOTFOUND", "ETIMEDOUT",
    ];

    private readonly FuzzCalibration _calibration;
    private readonly HashSet<int>? _acceptable;
    private readonly int _timingDeltaMs;
    private readonly Regex? _grepMatch;
    private readonly Regex? _grepExtract;

    public FuzzResponseClassifier(FuzzCalibration calibration, FuzzerOptions options)
    {
        _calibration = calibration;
        _acceptable = options.AcceptableResponseStatuses is { Count: > 0 } a ? new HashSet<int>(a) : null;
        _timingDeltaMs = Math.Max(100, options.TimingDeltaMs);
        _grepMatch = BuildRegex(options.GrepMatch);
        _grepExtract = BuildRegex(options.GrepExtract);
    }

    public FuzzCalibration Calibration => _calibration;

    /// <summary>Validate a user regex up front so a bad pattern is a 400, not a silent no-op.</summary>
    public static void ValidateRegex(string? pattern, string field)
    {
        if (string.IsNullOrEmpty(pattern)) return;
        try
        {
            _ = new Regex(pattern, RegexOptions.None, TimeSpan.FromMilliseconds(200));
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException($"{field} is not a valid regular expression: {ex.Message}");
        }
    }

    private static Regex? BuildRegex(string? pattern) =>
        string.IsNullOrEmpty(pattern)
            ? null
            : new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));

    /// <summary>Set <see cref="FuzzRequestResult.Category"/>, reasons, signature and grep extract.</summary>
    public void Classify(FuzzRequestResult r, string body, string? contentType, string? requestUrl, string? redirectMode)
    {
        if (r.Error != null)
        {
            r.Category = FuzzCategory.Retest;
            r.Reasons = [$"Client-side failure: {r.Error}"];
            return;
        }

        var active = r.ActivePayloadValues().ToList();
        var sig = FuzzResponseSignature.From(r.Status, body, contentType, active);
        r.Signature = sig;
        var reasons = new List<(string Category, string Detail)>();

        if (r.Status >= 500)
            reasons.Add((FuzzCategory.ServerError, $"HTTP {r.Status} {r.StatusText}".Trim()));

        foreach (var pattern in ErrorPatterns)
        {
            if (!body.Contains(pattern, StringComparison.OrdinalIgnoreCase)) continue;
            // Patterns the baseline already shows are page furniture, not a reaction to the payload.
            if (_calibration.ErrorPatternsPresent.Contains(pattern)) continue;
            reasons.Add((FuzzCategory.ErrorPattern, $"Error pattern \"{pattern}\""));
            break;
        }

        foreach (var payload in active)
        {
            if (payload.Length < 2 || payload.IndexOfAny(['<', '>', '"', '\'']) < 0) continue;
            if (!body.Contains(payload, StringComparison.Ordinal)) continue;
            var note = XssReflectionAnalyzer.GetFuzzerReflectionContextNote(payload, body);
            reasons.Add((FuzzCategory.ReflectedUnescaped,
                $"Payload reflected unescaped: {Truncate(FuzzText.Clean(payload), 60)}" + (note != null ? $" ({note})" : "")));
            break;
        }

        if (redirectMode is "manual" && RedirectAnalysis.IsRedirectStatus(r.Status) &&
            !string.IsNullOrEmpty(r.Location) && Uri.TryCreate(requestUrl, UriKind.Absolute, out var reqUri) &&
            (RedirectAnalysis.IsExternalRedirect(reqUri, r.Location, RedirectAnalysis.DefaultProbeHost) ||
             RedirectAnalysis.IsDangerousRedirectScheme(r.Location)))
        {
            reasons.Add((FuzzCategory.OpenRedirect, $"Location: {Truncate(r.Location, 120)}"));
        }

        if (_calibration.HasSamples && r.DurationMs >= _calibration.MaxDurationMs + _timingDeltaMs)
            reasons.Add((FuzzCategory.Timing, $"{r.DurationMs} ms (baseline max {_calibration.MaxDurationMs} ms)"));

        if (_grepMatch != null)
        {
            try
            {
                var m = _grepMatch.Match(body);
                if (m.Success)
                    reasons.Add((FuzzCategory.GrepMatch, $"Matched: {Truncate(FuzzText.Clean(m.Value), 80)}"));
            }
            catch (RegexMatchTimeoutException) { }
        }

        if (_grepExtract != null)
        {
            try
            {
                var m = _grepExtract.Match(body);
                if (m.Success)
                    r.Extract = FuzzText.Clean(m.Groups.Count > 1 ? m.Groups[1].Value : m.Value);
            }
            catch (RegexMatchTimeoutException) { }
        }

        var expected = _acceptable != null && _acceptable.Contains(r.Status);
        if (_calibration.HasSamples && !expected)
        {
            if (!_calibration.StatusMatches(r.Status))
                reasons.Add((FuzzCategory.StatusChange, $"Status {r.Status} (baseline: {string.Join("/", _calibration.Samples.Select(s => s.Status).Distinct())})"));
            else if (!_calibration.LengthMatches(sig.Length))
                reasons.Add((FuzzCategory.LengthChange, $"Length {sig.Length} (baseline: {_calibration.Describe()})"));
            else if (!_calibration.ContentTypeMatches(sig.ContentType))
                reasons.Add((FuzzCategory.ContentTypeChange, $"Content-Type {sig.ContentType}"));
        }

        if (reasons.Count == 0)
        {
            r.Category = expected && _calibration.HasSamples && !_calibration.StatusMatches(r.Status)
                ? FuzzCategory.ExpectedRejection
                : FuzzCategory.BaselineLike;
            r.Reasons = [];
            return;
        }

        r.Category = reasons.OrderByDescending(x => FuzzCategory.Severity(x.Category)).First().Category;
        r.Reasons = reasons.Select(x => x.Detail).ToList();
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..(max - 3)] + "...";
}

/// <summary>A group of fuzz responses that look alike (same category and status).</summary>
public sealed class FuzzResponseCluster
{
    public string Id { get; init; } = "";
    public string Category { get; init; } = "";
    public int Severity { get; init; }
    public int Status { get; init; }
    public int Count { get; init; }
    public bool Collapsed { get; init; }
    public string Label { get; init; } = "";
    public List<string> Positions { get; init; } = [];
    public List<string> Reasons { get; init; } = [];
    public List<int> RequestIndices { get; init; } = [];
    public int MinLength { get; init; }
    public int MaxLength { get; init; }
}

public static class FuzzResponseClusters
{
    /// <summary>
    /// Group results by category and status; order by severity, then rarity. Baseline-like and
    /// expected rejections are collapsed to a count.
    /// </summary>
    public static List<FuzzResponseCluster> Build(IEnumerable<FuzzRequestResult> results)
    {
        var all = results as IReadOnlyList<FuzzRequestResult> ?? results.ToList();
        var groups = all
            .GroupBy(r => (r.Category ?? FuzzCategory.BaselineLike, r.Error != null ? 0 : r.Status))
            .Select(g => (Key: g.Key, Rows: g.OrderBy(r => r.Index).ToList()))
            .OrderByDescending(g => FuzzCategory.Severity(g.Key.Item1))
            .ThenBy(g => g.Rows.Count)
            .ThenBy(g => g.Key.Item2)
            .ToList();

        var clusters = new List<FuzzResponseCluster>();
        var n = 1;
        foreach (var (key, rows) in groups)
        {
            var (category, status) = key;
            var severity = FuzzCategory.Severity(category);
            var positions = rows.SelectMany(r => r.ActivePositions()).Distinct(StringComparer.Ordinal).OrderBy(p => p, StringComparer.Ordinal).ToList();
            var statusText = status > 0 ? status.ToString() : "no response";
            var label = $"{statusText} · {FuzzCategory.Describe(category)} · {rows.Count} request{(rows.Count == 1 ? "" : "s")}";
            if (positions.Count is > 0 and <= 4 && severity > 0)
                label += $" · position {string.Join(", ", positions)}";

            clusters.Add(new FuzzResponseCluster
            {
                Id = $"c{n++}",
                Category = category,
                Severity = severity,
                Status = status,
                Count = rows.Count,
                Collapsed = severity == 0,
                Label = label,
                Positions = positions,
                Reasons = rows.SelectMany(r => r.Reasons).Distinct(StringComparer.Ordinal).Take(3).ToList(),
                RequestIndices = rows.Select(r => r.Index).ToList(),
                MinLength = rows.Min(r => r.ResponseLength),
                MaxLength = rows.Max(r => r.ResponseLength),
            });
            foreach (var row in rows)
                row.ClusterId = clusters[^1].Id;
        }
        return clusters;
    }
}
