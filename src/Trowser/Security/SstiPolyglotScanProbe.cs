using System.Diagnostics;
using Trowser.Automation;
using Trowser.Security.Probing;

namespace Trowser.Security;

/// <summary>
/// Fast reflected SSTI probe — one GET carrying a random-operand expression per engine syntax, each wrapped in random delimiters.
/// A hit needs a delimited product that the baseline does not contain, so pages that already show "49" or echo the payload never match.
/// Inspired by OWASP WSTG-INPV-18 and ZAP's delimiter-wrapped SSTI check.
/// Trowser-specific: traffic + scaffold paths over GET, plus the app's own recorded JSON/form writes (response and readback).
/// </summary>
public sealed class SstiPolyglotScanProbe
{
    public const string Canary = "trowser-ssti-canary";

    private readonly AutomationContext _ctx;
    private readonly Action<string, string> _log;

    public SstiPolyglotScanProbe(AutomationContext context, Action<string, string> log)
    {
        _ctx = context;
        _log = log;
    }

    public sealed class SstiPolyglotScanOptions
    {
        public int MaxCandidates { get; set; } = 25;
        /// <summary>Max path×param probe attempts (each = baseline + attack GET). 0 = unlimited.</summary>
        public int MaxProbes { get; set; }
        /// <summary>Max query parameter names to try per path. 0 = all defaults.</summary>
        public int MaxParams { get; set; }
        public int TimeoutMs { get; set; } = 12000;
        public bool IncludeScaffold { get; set; } = true;
        public bool IncludeBrowserCookies { get; set; } = true;
        public List<string>? Paths { get; set; }
        public List<string>? Params { get; set; }
        /// <summary>Replay recorded same-origin POST/PUT/PATCH writes with the polyglot in one text field. Max writes; 0 = off.</summary>
        public int MaxObservedWrites { get; set; } = 6;
    }

    public sealed class SstiPolyglotFinding
    {
        public string Category { get; init; } = "ssti-polyglot";
        public string Severity { get; init; } = "high";
        public string Url { get; init; } = "";
        public string ParamName { get; init; } = "";
        public string Detail { get; init; } = "";
        public string Evidence { get; init; } = "";
        public string Source { get; init; } = "scaffold";
        public string Method { get; init; } = "GET";
        /// <summary>Engine family of the expression that evaluated.</summary>
        public string? Engine { get; init; }
    }

    public sealed class SstiPolyglotScanResult
    {
        public string Message { get; init; } = "";
        public int CandidatesProbed { get; init; }
        public int ElapsedMs { get; init; }
        public List<SstiPolyglotFinding> Findings { get; init; } = [];
        public bool HasFindings => Findings.Count > 0;
    }

    public static readonly string[] DefaultPaths =
    [
        "/",
        "/search",
        "/api/search",
        "/q",
        "/lookup",
        "/name",
        "/greet",
        "/preview",
        "/render",
        "/template",
        "/msg",
        "/text"
    ];

    public static readonly string[] DefaultParams =
    [
        "q", "query", "search", "name", "message", "text", "greet", "template", "content"
    ];


    public async Task<SstiPolyglotScanResult> RunAsync(
        SstiPolyglotScanOptions options,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var currentUrl = await _ctx.GetCurrentUrl();
        if (string.IsNullOrEmpty(currentUrl) || !Uri.TryCreate(currentUrl, UriKind.Absolute, out var currentUri))
            throw new InvalidOperationException("Navigate to a page before running ssti-polyglot-scan.");

        var origin = currentUri.GetLeftPart(UriPartial.Authority);
        var paths = BuildPaths(origin, options);
        var paramNames = options.Params is { Count: > 0 }
            ? options.Params
            : DefaultParams.ToList();
        if (options.MaxParams > 0)
            paramNames = paramNames.Take(options.MaxParams).ToList();

        var findings = new List<SstiPolyglotFinding>();
        var probed = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var maxPaths = options.MaxCandidates > 0 ? options.MaxCandidates : int.MaxValue;

        foreach (var (path, pathSource) in paths.Take(maxPaths))
        {
            foreach (var param in paramNames)
            {
                if (options.MaxProbes > 0 && probed >= options.MaxProbes)
                    goto done;

                ct.ThrowIfCancellationRequested();
                probed++;

                var baselineUrl = BuildUrl(origin, path, param, Canary);
                var baseline = await LoginInjectionHelpers.SendAsync(
                    _ctx, baselineUrl, "GET", null, null, options.TimeoutMs,
                    followRedirects: true, options.IncludeBrowserCookies, ct);
                if (baseline.Status != 200)
                    continue;

                var polyglot = CreatePolyglot();
                var attackUrl = BuildUrl(origin, path, param, polyglot.Payload);
                var attack = await LoginInjectionHelpers.SendAsync(
                    _ctx, attackUrl, "GET", null, null, options.TimeoutMs,
                    followRedirects: true, options.IncludeBrowserCookies, ct);
                if (attack.Status != 200)
                    continue;

                var severity = Classify(baseline.Body, attack.Body, polyglot);
                if (severity == null)
                    continue;

                var key = $"{path}::{param}";
                if (!seen.Add(key))
                    continue;

                var evidence = EvidenceAround(attack.Body, polyglot);

                findings.Add(new SstiPolyglotFinding
                {
                    Severity = severity,
                    Url = attackUrl,
                    ParamName = param,
                    Detail = "A random product wrapped in random delimiters was evaluated by the server.",
                    Evidence = evidence,
                    Source = pathSource
                });
                _log($"  FLAG SSTI polyglot: {param} on {path} ({severity})", "#F44747");
            }
        }

        done:
        if (options.MaxObservedWrites > 0)
            probed += await ProbeObservedWritesAsync(origin, options, findings, ct);

        return new SstiPolyglotScanResult
        {
            Message = findings.Count > 0
                ? $"{findings.Count} SSTI polyglot finding(s) across {probed} probe(s)."
                : $"No SSTI polyglot indicators across {probed} probe(s).",
            CandidatesProbed = probed,
            Findings = findings,
            ElapsedMs = (int)sw.ElapsedMilliseconds
        };
    }

    /// <summary>
    /// Body SSTI: each recorded write is replayed with the polyglot in one text field, other fields unchanged. A hit in the
    /// write response is reflected SSTI; a hit in a later GET of a related page is stored SSTI.
    /// </summary>
    private async Task<int> ProbeObservedWritesAsync(
        string origin, SstiPolyglotScanOptions options, List<SstiPolyglotFinding> findings, CancellationToken ct)
    {
        var entries = _ctx.Network.Entries.ToList();
        var probed = 0;
        foreach (var plan in XssStoredScanProbe.PlanWrites(entries, origin, options.MaxObservedWrites))
        {
            ct.ThrowIfCancellationRequested();
            probed++;
            var polyglot = CreatePolyglot();
            var write = await LoginInjectionHelpers.SendAsync(
                _ctx, plan.Url, plan.Method, plan.Headers, XssStoredScanProbe.FillTemplate(plan, polyglot.Payload),
                options.TimeoutMs, followRedirects: true, options.IncludeBrowserCookies, ct);
            if (write.Status is < 200 or >= 400) continue;

            var (hitUrl, hitBody, source) = (plan.Url, write.Body, "observed-write");
            if (EvaluatedProbe(write.Body, polyglot) == null)
            {
                hitBody = "";
                foreach (var readUrl in XssStoredScanProbe.ReadbackUrls(entries, origin, plan.Url, 3))
                {
                    ct.ThrowIfCancellationRequested();
                    var read = await LoginInjectionHelpers.SendAsync(
                        _ctx, readUrl, "GET", null, null, options.TimeoutMs,
                        followRedirects: true, options.IncludeBrowserCookies, ct);
                    if (EvaluatedProbe(read.Body, polyglot) == null) continue;
                    (hitUrl, hitBody, source) = (readUrl, read.Body, "observed-write-readback");
                    break;
                }
            }

            var probe = EvaluatedProbe(hitBody, polyglot);
            if (probe == null) continue;
            var engine = SstiRandomProbe.EngineFamily(probe.Format);
            findings.Add(new SstiPolyglotFinding
            {
                Category = source == "observed-write" ? "ssti-polyglot" : "ssti-stored",
                Severity = source == "observed-write" ? "high" : "critical",
                Url = hitUrl,
                ParamName = plan.Field,
                Method = source == "observed-write" ? plan.Method : "GET",
                Engine = engine,
                Detail = source == "observed-write"
                    ? $"A random product in random delimiters sent in body field '{plan.Field}' was evaluated ({engine})."
                    : $"A random product written via {plan.Method} {plan.Url} field '{plan.Field}' came back evaluated on this page ({engine}).",
                Evidence = EvidenceAround(hitBody, polyglot),
                Source = source
            });
            _log($"  FLAG SSTI ({source}): {plan.Field} via {plan.Method} {plan.Url}", "#F44747");
        }

        return probed;
    }

    private static SstiRandomProbe.Probe? EvaluatedProbe(string? body, PolyglotProbe polyglot) =>
        string.IsNullOrEmpty(body) ? null : polyglot.Probes.FirstOrDefault(p => SstiRandomProbe.Evaluated(p, null, body));

    internal static string? Classify(string baselineBody, string attackBody, PolyglotProbe polyglot) =>
        polyglot.Probes.Any(p => SstiRandomProbe.Evaluated(p, baselineBody, attackBody)) ? "high" : null;

    public sealed record PolyglotProbe(string Payload, IReadOnlyList<SstiRandomProbe.Probe> Probes);

    private static readonly string[] PolyglotFormats = ["${EXPR}", "{{EXPR}}", "{{=EXPR}}", "<%= EXPR %>", "#{EXPR}"];

    /// <summary>One random-operand expression per engine syntax, each in its own random delimiters.</summary>
    public static PolyglotProbe CreatePolyglot()
    {
        var probes = PolyglotFormats.Select(f => SstiRandomProbe.Create(f)).ToList();
        return new PolyglotProbe(string.Concat(probes.Select(p => p.Payload)), probes);
    }

    private static string EvidenceAround(string body, PolyglotProbe polyglot)
    {
        foreach (var p in polyglot.Probes)
        {
            var m = p.EvaluatedRx.Match(body);
            if (m.Success)
                return body[Math.Max(0, m.Index - 64)..Math.Min(body.Length, m.Index + m.Length + 64)];
        }

        return body[..Math.Min(body.Length, 128)];
    }

    private static string BuildUrl(string origin, string path, string param, string value)
    {
        var root = path.StartsWith("http", StringComparison.OrdinalIgnoreCase)
            ? path
            : origin.TrimEnd('/') + (path.StartsWith('/') ? path : "/" + path);
        var sep = root.Contains('?', StringComparison.Ordinal) ? "&" : "?";
        return $"{root}{sep}{Uri.EscapeDataString(param)}={Uri.EscapeDataString(value)}";
    }

    private List<(string Path, string Source)> BuildPaths(string origin, SstiPolyglotScanOptions options)
    {
        var paths = new List<(string, string)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (options.Paths is { Count: > 0 })
        {
            foreach (var p in options.Paths)
            {
                if (seen.Add(p))
                    paths.Add((p, "explicit"));
            }
        }

        foreach (var entry in _ctx.Network.Entries)
        {
            if (!Uri.TryCreate(entry.Url, UriKind.Absolute, out var uri))
                continue;
            if (!string.Equals(uri.GetLeftPart(UriPartial.Authority), origin, StringComparison.OrdinalIgnoreCase))
                continue;
            var path = uri.AbsolutePath;
            if (string.IsNullOrEmpty(path))
                path = "/";
            if (seen.Add(path))
                paths.Add((path, "network"));
        }

        if (options.IncludeScaffold)
        {
            foreach (var p in DefaultPaths)
            {
                if (seen.Add(p))
                    paths.Add((p, "scaffold"));
            }

            foreach (var tpl in InjectionScaffold.SstiAlwaysProbed)
            {
                var qIdx = tpl.IndexOf('?', StringComparison.Ordinal);
                var pathOnly = qIdx >= 0 ? tpl[..qIdx] : tpl;
                if (seen.Add(pathOnly))
                    paths.Add((pathOnly, "scaffold"));
            }
        }

        return paths;
    }
}
