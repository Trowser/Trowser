using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using Trowser.Automation;
using Trowser.Security;

namespace Trowser.Robustness;

/// <summary>
/// Browser-context request fuzzer (Intruder-style). Takes a request template with
/// §MARKER§, {{MARKER}} or FUZZ injection points, iterates through payload sets using
/// configurable attack strategies, and classifies the responses.
///
/// Unlike Burp Intruder, this runs fetch() inside the WebView2 — with real cookies,
/// CSRF tokens, and session state. Trowser's killer differentiator for authenticated fuzzing.
/// </summary>
public class RequestFuzzer
{
    private const string DefaultBaseValue = "test";

    /// <summary>Payload set for positions without one, when nothing else applies (see <see cref="DefaultSetFor"/>).</summary>
    public const string DefaultPayloadSetId = "starter/quick-check";

    private readonly AutomationContext _ctx;
    private readonly Action<string, string> _log;

    public RequestFuzzer(AutomationContext context, Action<string, string> log)
    {
        _ctx = context;
        _log = log;
    }

    /// <summary>What a run would do, without sending anything (<c>dryRun</c>).</summary>
    public sealed record FuzzPreview(
        int Requests, int CalibrationRequests, int MaxRequests, List<FuzzPositionInfo> Positions, List<string> Notes,
        string? FirstMethod, string? FirstUrl, string? FirstBody, string? BaselineUrl, string? BaselineBody);

    public static FuzzPreview Preview(FuzzerOptions options)
    {
        var plan = Prepare(options);
        var first = plan.Combinations.Count > 0 ? RenderCombination(plan, plan.Combinations[0]) : null;
        var baseline = RenderBase(plan, null);
        return new FuzzPreview(plan.Combinations.Count, options.Calibrate ? 3 : 1, Math.Clamp(options.MaxRequests, 1, 10000),
            plan.Positions, plan.Notes, first?.Method, first?.Url, first?.Body, baseline.Url, baseline.Body);
    }

    /// <summary>Number of requests a run will send (payload requests, before the maxRequests cap) and the calibration overhead.</summary>
    public static (int Requests, int Calibration) CountRequests(FuzzerOptions options)
    {
        var plan = Prepare(options);
        return (plan.Combinations.Count, options.Calibrate ? 3 : 1);
    }

    public Task<FuzzerResult> RunAsync(FuzzerOptions options) => RunAsync(options, null, CancellationToken.None);

    public async Task<FuzzerResult> RunAsync(FuzzerOptions options, IProgress<FuzzRequestResult>? progress, CancellationToken ct)
    {
        var startTime = DateTime.UtcNow;
        var concurrency = Math.Clamp(options.MaxConcurrency, 1, 20);
        var maxRequests = Math.Clamp(options.MaxRequests, 1, 10000);
        FuzzResponseClassifier.ValidateRegex(options.GrepMatch, "grepMatch");
        FuzzResponseClassifier.ValidateRegex(options.GrepExtract, "grepExtract");

        var plan = Prepare(options, ApplyCallbackMarkerSubstitution);
        var combinations = plan.Combinations;
        if (combinations.Count > maxRequests)
        {
            _log($"RequestFuzzer: capping {combinations.Count} combinations to {maxRequests}", "#CCCC00");
            combinations = combinations.Take(maxRequests).ToList();
        }

        _log($"RequestFuzzer: {combinations.Count} request(s), concurrency={concurrency}, attack={options.AttackType}", "#888888");

        var calibration = new FuzzCalibration();
        var baseline = await SendBaselineRequest(options, plan, calibration);
        var calibrationRequests = 1;
        _log($"  Baseline: {baseline.Status} ({baseline.DurationMs}ms, {baseline.ResponseLength}b)", "#888888");
        if (options.Calibrate && !ct.IsCancellationRequested)
        {
            for (var i = 0; i < 2; i++)
            {
                await SendCalibrationRequest(options, plan, calibration);
                calibrationRequests++;
            }
        }
        if (calibration.HasSamples)
            _log($"  Calibration: {calibration.Describe()}", "#888888");
        var classifier = new FuzzResponseClassifier(calibration, options);

        var results = new ConcurrentBag<FuzzRequestResult>();
        var semaphore = new SemaphoreSlim(concurrency, concurrency);
        var stoppedEarly = false;
        string? stopReason = null;
        var stopLock = new object();
        var completedCount = 0;

        var tasks = new List<Task>();
        for (int i = 0; i < combinations.Count; i++)
        {
            bool shouldStop;
            lock (stopLock) { shouldStop = stoppedEarly; }
            if (shouldStop) break;

            if (ct.IsCancellationRequested)
            {
                lock (stopLock) { stoppedEarly = true; stopReason ??= "Cancelled"; }
                break;
            }

            var index = i;
            var combo = combinations[i];

            try
            {
                await semaphore.WaitAsync(ct);
            }
            catch (OperationCanceledException)
            {
                lock (stopLock) { stoppedEarly = true; stopReason ??= "Cancelled"; }
                break;
            }

            tasks.Add(Task.Run(async () =>
            {
                try
                {
                    bool localStop;
                    lock (stopLock) { localStop = stoppedEarly; }
                    if (localStop) return;

                    var result = await SendFuzzRequest(options, plan, combo, index, baseline, classifier);
                    results.Add(result);
                    progress?.Report(result);
                    var count = Interlocked.Increment(ref completedCount);

                    if (result.Interesting && result.Category != FuzzCategory.Retest)
                    {
                        var payloadStr = string.Join(", ", combo.Payloads
                            .Where(kv => combo.Indices.TryGetValue(kv.Key, out var pi) && pi >= 0)
                            .Select(kv => $"{kv.Key}={Truncate(FuzzText.Clean(kv.Value), 40)}"));
                        _log($"  [{index}] {result.Status} {result.Category}: {Truncate(FuzzText.Clean(result.Reasons.FirstOrDefault() ?? ""), 80)} — {payloadStr}", "#CCCC00");
                    }
                    else if (count % 50 == 0)
                    {
                        _log($"  Progress: {count}/{combinations.Count}", "#888888");
                    }

                    if (options.StopOnStatus != null && options.StopOnStatus.Contains(result.Status))
                    {
                        lock (stopLock)
                        {
                            if (!stoppedEarly)
                            {
                                stoppedEarly = true;
                                stopReason = $"Status {result.Status} matched stopOnStatus trigger";
                                _log($"  STOP: {stopReason}", "#F44747");
                            }
                        }
                    }

                    if (options.DelayMs > 0)
                        await Task.Delay(options.DelayMs, CancellationToken.None);
                }
                finally
                {
                    semaphore.Release();
                }
            }, CancellationToken.None));
        }

        await Task.WhenAll(tasks);
        if (stopReason == "Cancelled")
            _log($"  Cancelled after {completedCount}/{combinations.Count} request(s)", "#CCCC00");

        var elapsed = (DateTime.UtcNow - startTime).TotalSeconds;
        var orderedResults = results.OrderBy(r => r.Index).ToList();

        var timings = orderedResults.Where(r => r.Error == null).Select(r => r.DurationMs).OrderBy(t => t).ToArray();
        FuzzerTimingStats? timing = null;
        if (timings.Length > 0)
        {
            timing = new FuzzerTimingStats
            {
                AvgMs = (int)timings.Average(),
                MinMs = timings[0],
                MaxMs = timings[^1],
                P95Ms = timings[(int)(timings.Length * 0.95)],
            };
        }

        var statusDist = orderedResults
            .Where(r => r.Status > 0)
            .GroupBy(r => r.Status)
            .ToDictionary(g => g.Key, g => g.Count());

        return new FuzzerResult
        {
            Timestamp = startTime,
            DurationSeconds = elapsed,
            AttackType = options.AttackType,
            TotalRequests = combinations.Count,
            Completed = orderedResults.Count,
            Errors = orderedResults.Count(r => r.Error != null),
            Flagged = orderedResults.Count(r => r.Flagged),
            StoppedEarly = stoppedEarly,
            StopReason = stopReason,
            StatusDistribution = statusDist,
            Timing = timing,
            Results = orderedResults,
            Options = options,
            Clusters = FuzzResponseClusters.Build(orderedResults),
            CalibrationRequests = calibrationRequests,
            CalibrationSummary = calibration.Describe(),
            Positions = plan.Positions,
            Notes = plan.Notes,
        };
    }

    // ─────────────── Preparation ───────────────

    private sealed class FuzzPlan
    {
        public FuzzCompiledTemplate Template { get; init; } = null!;
        public bool HasJson { get; init; }
        public List<KeyValuePair<string, FuzzerInjectionPoint>> Points { get; init; } = [];
        public Dictionary<string, FuzzerInjectionPoint> PointMap { get; init; } = new(StringComparer.Ordinal);
        public List<FuzzCombination> Combinations { get; init; } = [];
        public List<FuzzPositionInfo> Positions { get; init; } = [];
        public List<string> Notes { get; init; } = [];
    }

    private static FuzzPlan Prepare(FuzzerOptions options, Func<FuzzerTemplateData, FuzzerTemplateData>? preprocess = null)
    {
        var notes = new List<string>();
        var data = SerializeTemplate(options.Request);
        if (preprocess != null)
            data = preprocess(data);
        var autoMarked = new List<FuzzMarkerParser.Position>();
        if (options.AutoMark)
            data = ApplyAutoMark(data, autoMarked, notes);
        var template = FuzzCompiledTemplate.Compile(data.Url, data.Method, data.Headers, data.Body, data.HasJson);

        // Work on a copy: the caller's options stay as given, so counting and running agree.
        var defaultEncoding = options.DefaultEncoding ?? (options.AutoMark ? FuzzEncoding.Auto : FuzzEncoding.Raw);
        var autoBase = autoMarked.ToDictionary(p => p.Name, p => p.BaseValue, StringComparer.Ordinal);
        FuzzerInjectionPoint NewPoint(string name) => new()
        {
            BaseValue = autoBase.TryGetValue(name, out var b) ? b : null,
            Encoding = defaultEncoding,
        };

        // CALLBACK is an OOB URL substitution marker, not a fuzz injection point.
        var pointMap = new Dictionary<string, FuzzerInjectionPoint>(options.InjectionPoints, StringComparer.Ordinal);
        pointMap.Remove("CALLBACK");
        if (pointMap.Count == 0)
        {
            foreach (var marker in template.MarkerNames)
            {
                if (marker.Equals("CALLBACK", StringComparison.OrdinalIgnoreCase)) continue;
                pointMap[marker] = NewPoint(marker);
            }
        }
        else
        {
            // Bare FUZZ keywords and autoMark positions are always positions, even next to explicit injectionPoints.
            foreach (var name in template.KeywordMarkers.Concat(autoMarked.Select(p => p.Name)))
                pointMap.TryAdd(name, NewPoint(name));
        }

        foreach (var name in pointMap.Keys.ToList())
        {
            var p = pointMap[name];
            if (!string.IsNullOrWhiteSpace(p.PayloadSet)) continue;
            var (set, extra) = DefaultSetFor(name, options);
            pointMap[name] = new FuzzerInjectionPoint
            {
                PayloadSet = set,
                ExtraPayloadSets = extra,
                BaseValue = p.BaseValue,
                Encoding = p.Encoding,
            };
            var guessed = !options.PayloadSets.ContainsKey(name) && string.IsNullOrWhiteSpace(options.DefaultPayloadSet);
            if (guessed)
                notes.Add($"{name}: no payloadSet given, using {set}.");
        }

        var points = pointMap.ToList();
        if (points.Count == 0)
            throw new ArgumentException(InjectionRequestErrors.WithRequestExample(
                "No injection points defined. Use §MARKER§ (or {{MARKER}}, or FUZZ) in request.url, body, or headers, " +
                "or set autoMark: true to mark every query, form and JSON value; " +
                "injectionPoints is optional when markers are present."));

        var used = new HashSet<string>(points.SelectMany(p => p.Value.AllSetIds), StringComparer.OrdinalIgnoreCase);
        foreach (var unused in options.PayloadSets.Keys.Where(k => !used.Contains(k)))
            notes.Add($"payloadSets '{unused}' is not used by any position ({string.Join(", ", points.Select(p => p.Key))}). " +
                      "Name a marker after it or set injectionPoints.<marker>.payloadSet.");

        var payloads = ResolvePayloadSets(options, points, notes);

        var combinations = options.AttackType switch
        {
            FuzzerAttackType.Sniper => GenerateSniper(points, payloads),
            FuzzerAttackType.BatteringRam => GenerateBatteringRam(points, payloads),
            FuzzerAttackType.Pitchfork => GeneratePitchfork(points, payloads),
            FuzzerAttackType.ClusterBomb => GenerateClusterBomb(points, payloads),
            _ => throw new ArgumentException($"Unknown attack type: {options.AttackType}")
        };

        var positions = points.Select(p => new FuzzPositionInfo(
            p.Key,
            template.Locations.TryGetValue(p.Key, out var loc) ? loc.ToLabel() : "not-in-template",
            p.Value.Encoding == FuzzEncoding.Auto ? "auto" : "raw",
            p.Value.BaseValue,
            string.Join(" + ", p.Value.AllSetIds),
            payloads[p.Value.ResolutionKey].Length)).ToList();
        foreach (var p in positions.Where(p => p.Location == "not-in-template"))
            notes.Add($"Injection point {p.Name} does not appear in the request template.");

        return new FuzzPlan
        {
            Template = template,
            HasJson = data.HasJson,
            Points = points,
            PointMap = pointMap,
            Combinations = combinations,
            Positions = positions,
            Notes = notes.Distinct(StringComparer.Ordinal).ToList(),
        };
    }

    /// <summary>
    /// Payload set for a position that has none: an inline <c>payloadSets</c> entry with the same
    /// name as the marker, then <see cref="FuzzerOptions.DefaultPayloadSet"/>, then the first inline
    /// set, then a built-in named like the marker, otherwise <see cref="DefaultPayloadSetId"/>.
    /// </summary>
    public static (string Set, List<string>? Extra) DefaultSetFor(string marker, FuzzerOptions options)
    {
        if (options.PayloadSets.ContainsKey(marker))
            return (marker, null);
        if (!string.IsNullOrWhiteSpace(options.DefaultPayloadSet))
            return (options.DefaultPayloadSet!, options.DefaultExtraPayloadSets);
        if (options.PayloadSets.Count > 0)
            return (options.PayloadSets.Keys.First(), null);
        if (FuzzerPayloads.BuiltIn.ContainsKey(marker))
            return (marker, null);
        return (DefaultPayloadSetId, null);
    }

    /// <summary>
    /// API "Auto §": wrap query values, form values and JSON leaves as §P1§, §P2§ … with the
    /// original text as base value. Parts that already contain markers are left alone.
    /// </summary>
    private static FuzzerTemplateData ApplyAutoMark(FuzzerTemplateData data, List<FuzzMarkerParser.Position> added, List<string> notes)
    {
        static bool HasMarkers(string s) =>
            s.Contains(FuzzMarkerParser.Mark) || FuzzCompiledTemplate.MarkerRegex.IsMatch(s) ||
            FuzzCompiledTemplate.NormalizeFuzzKeywords(s) != s;

        var existing = FuzzCompiledTemplate.Compile(data.Url, data.Method, data.Headers, data.Body, data.HasJson).MarkerNames;
        var next = 1 + existing
            .Select(n => System.Text.RegularExpressions.Regex.Match(n, @"^P(\d+)$"))
            .Where(m => m.Success)
            .Select(m => int.Parse(m.Groups[1].Value))
            .DefaultIfEmpty(0)
            .Max();

        var url = data.Url;
        var q = url.IndexOf('?');
        if (q >= 0)
        {
            var hash = url.IndexOf('#', q);
            var query = hash >= 0 ? url[(q + 1)..hash] : url[(q + 1)..];
            var tail = hash >= 0 ? url[hash..] : "";
            if (HasMarkers(query))
            {
                notes.Add("autoMark: the query already has markers; left as written.");
            }
            else if (query.Length > 0)
            {
                var parsed = FuzzMarkerParser.Parse(FuzzMarkerParser.AutoMark("?" + query, null).Url[1..], next);
                added.AddRange(parsed.Positions);
                next += parsed.Positions.Count;
                url = url[..(q + 1)] + parsed.Text + tail;
            }
        }

        var body = data.Body;
        if (!string.IsNullOrEmpty(body))
        {
            if (HasMarkers(body))
            {
                notes.Add("autoMark: the body already has markers; left as written.");
            }
            else
            {
                var markedBody = FuzzMarkerParser.AutoMark("", body).Body;
                if (markedBody != null && markedBody != body)
                {
                    var parsed = FuzzMarkerParser.Parse(markedBody, next);
                    added.AddRange(parsed.Positions);
                    body = parsed.Text;
                }
                else
                {
                    notes.Add("autoMark: the body is not JSON or form data; mark its positions with §NAME§ or FUZZ.");
                }
            }
        }

        if (added.Count == 0)
            notes.Add("autoMark found no query, form or JSON values to mark.");

        return new FuzzerTemplateData { Url = url, Method = data.Method, Headers = data.Headers, Body = body, HasJson = data.HasJson };
    }

    /// <summary>
    /// Resolve each injection point's payload set ids to concrete payload arrays: inline
    /// <c>payloadSets</c> first, then the <see cref="PayloadLibrary"/> (built-in names, starter,
    /// user, extra folders, corpora), then generators. Destructive payloads in built-in sets
    /// are skipped unless <see cref="FuzzerOptions.AllowDestructive"/>.
    /// </summary>
    private static Dictionary<string, string[]> ResolvePayloadSets(
        FuzzerOptions options, List<KeyValuePair<string, FuzzerInjectionPoint>> points, List<string> notes)
    {
        var library = options.Library ?? PayloadLibrary.Default;
        var resolved = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);

        string[] SkipDestructive(string id, string[] arr)
        {
            if (options.AllowDestructive) return arr;
            var kept = arr.Where(p => !FuzzerPayloads.IsDestructive(p)).ToArray();
            if (kept.Length < arr.Length)
                notes.Add($"{id}: {arr.Length - kept.Length} destructive payload(s) skipped (DROP TABLE, xp_cmdshell …); they need safetyMode \"aggressive\".");
            return kept;
        }

        string[]? FromLibrary(string id)
        {
            var arr = library.Resolve(id, options.PayloadProfile, out var info, out _);
            return arr != null && info?.Source == "built-in" ? SkipDestructive(info.Id, arr) : arr;
        }

        string[] ResolveOne(string setName)
        {
            if (options.PayloadSets.TryGetValue(setName, out var customSet))
            {
                if (customSet.Count == 1 && customSet[0].Equals("built-in", StringComparison.OrdinalIgnoreCase))
                {
                    var builtIn = FuzzerPayloads.Resolve(setName, options.PayloadProfile) ?? throw new ArgumentException(
                        $"Unknown built-in payload set '{setName}'. Available: {string.Join(", ", FuzzerPayloads.AvailableNames)}");
                    return SkipDestructive(setName, builtIn);
                }
                return customSet.ToArray();
            }

            var arr = library.Resolve(setName, options.PayloadProfile, out var info, out var error);
            if (arr == null)
                throw new ArgumentException(
                    $"{error} Define it in payloadSets, use a library id from GET /api/fuzz/payloads (starter/quick-check, user/…), " +
                    $"or a built-in: {string.Join(", ", FuzzerPayloads.AvailableNames)}");
            if (info is { Destructive: true } && !options.AllowDestructive)
                throw new ArgumentException($"Payload set '{info.Id}' is tagged destructive and needs safetyMode \"aggressive\".");
            if (info is { DuplicatesRemoved: > 0 })
                notes.Add($"{info.Id}: {info.DuplicatesRemoved} duplicate line(s) removed.");
            return info?.Source == "built-in" ? SkipDestructive(info.Id, arr) : arr;
        }

        foreach (var ip in points)
        {
            var key = ip.Value.ResolutionKey;
            if (resolved.ContainsKey(key)) continue;

            var ids = ip.Value.AllSetIds.ToList();
            var list = ids.Count == 1
                ? ResolveOne(ids[0])
                : PayloadFileFormat.Dedupe(ids.SelectMany(ResolveOne), out _).ToArray();

            if (options.PayloadGenerators.TryGetValue(ip.Value.PayloadSet, out var generators))
            {
                var generated = new List<string>(list);
                foreach (var gen in generators)
                    generated.AddRange(GeneratePayloads(gen, FromLibrary));
                list = generated.ToArray();
            }
            resolved[key] = list;
        }

        return resolved;
    }
    /// <summary>
    /// E3: Generate payloads from a generator definition (range, pattern, combine).
    /// </summary>
    private static IEnumerable<string> GeneratePayloads(FuzzerPayloadGenerator gen, Func<string, string[]?> resolveSet)
    {
        switch (gen.Type?.ToLowerInvariant())
        {
            case "range":
            {
                var from = gen.From;
                var to = Math.Min(gen.To, from + 100000);
                var step = Math.Max(gen.Step, 1);
                for (var i = from; i <= to; i += step)
                    yield return i.ToString();
                break;
            }
            case "pattern":
            {
                var template = gen.Template ?? "value{N}";
                var rangeFrom = gen.From;
                var rangeTo = Math.Min(gen.To, rangeFrom + 100000);
                for (var i = rangeFrom; i <= rangeTo; i++)
                    yield return template.Replace("{N}", i.ToString());
                break;
            }
            case "combine":
            {
                var basePl = resolveSet(gen.BaseSet ?? "") ?? [];
                var encodings = gen.Encodings ?? ["url-encode"];
                foreach (var payload in basePl)
                    foreach (var encoding in encodings)
                        yield return ApplyEncoding(payload, encoding);
                break;
            }
        }
    }

    /// <summary>Apply encoding transforms to a payload string.</summary>
    private static string ApplyEncoding(string payload, string encoding)
    {
        return encoding.ToLowerInvariant() switch
        {
            "url-encode" or "urlencode" => Uri.EscapeDataString(payload),
            "double-url-encode" or "doubleurlencode" => Uri.EscapeDataString(Uri.EscapeDataString(payload)),
            "base64" => Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(payload)),
            "html-entity" or "htmlentity" => System.Net.WebUtility.HtmlEncode(payload),
            "unicode" => string.Concat(payload.Select(c => $"\\u{(int)c:x4}")),
            "hex" => string.Concat(System.Text.Encoding.UTF8.GetBytes(payload).Select(b => $"%{b:x2}")),
            _ => payload,
        };
    }

    private static string BaseOf(FuzzerInjectionPoint point) => point.BaseValue ?? DefaultBaseValue;

    private static List<FuzzCombination> GenerateSniper(
        List<KeyValuePair<string, FuzzerInjectionPoint>> points,
        Dictionary<string, string[]> payloads)
    {
        var combos = new List<FuzzCombination>();
        foreach (var activePoint in points)
        {
            var payloadArr = payloads[activePoint.Value.ResolutionKey];
            for (int pi = 0; pi < payloadArr.Length; pi++)
            {
                var combo = new Dictionary<string, string>();
                var indices = new Dictionary<string, int>();
                foreach (var point in points)
                {
                    var active = point.Key == activePoint.Key;
                    combo[point.Key] = active ? payloadArr[pi] : BaseOf(point.Value);
                    indices[point.Key] = active ? pi : -1;
                }
                combos.Add(new FuzzCombination(combo, indices));
            }
        }
        return combos;
    }

    private static List<FuzzCombination> GenerateBatteringRam(
        List<KeyValuePair<string, FuzzerInjectionPoint>> points,
        Dictionary<string, string[]> payloads)
    {
        var payloadArr = payloads[points[0].Value.ResolutionKey];
        var combos = new List<FuzzCombination>();
        for (int pi = 0; pi < payloadArr.Length; pi++)
        {
            var combo = new Dictionary<string, string>();
            var indices = new Dictionary<string, int>();
            foreach (var point in points)
            {
                combo[point.Key] = payloadArr[pi];
                indices[point.Key] = pi;
            }
            combos.Add(new FuzzCombination(combo, indices));
        }
        return combos;
    }

    private static List<FuzzCombination> GeneratePitchfork(
        List<KeyValuePair<string, FuzzerInjectionPoint>> points,
        Dictionary<string, string[]> payloads)
    {
        var minLen = points.Min(p => payloads[p.Value.ResolutionKey].Length);
        var combos = new List<FuzzCombination>();
        for (int i = 0; i < minLen; i++)
        {
            var combo = new Dictionary<string, string>();
            var indices = new Dictionary<string, int>();
            foreach (var point in points)
            {
                combo[point.Key] = payloads[point.Value.ResolutionKey][i];
                indices[point.Key] = i;
            }
            combos.Add(new FuzzCombination(combo, indices));
        }
        return combos;
    }

    private static List<FuzzCombination> GenerateClusterBomb(
        List<KeyValuePair<string, FuzzerInjectionPoint>> points,
        Dictionary<string, string[]> payloads)
    {
        var sets = points.Select(p => payloads[p.Value.ResolutionKey]).ToList();
        var names = points.Select(p => p.Key).ToList();
        var combos = new List<FuzzCombination>();
        if (sets.Any(s => s.Length == 0)) return combos;
        var idxArr = new int[sets.Count];

        while (true)
        {
            var combo = new Dictionary<string, string>();
            var indices = new Dictionary<string, int>();
            for (int i = 0; i < names.Count; i++)
            {
                combo[names[i]] = sets[i][idxArr[i]];
                indices[names[i]] = idxArr[i];
            }
            combos.Add(new FuzzCombination(combo, indices));
            if (combos.Count > 100_000) break;

            int carry = sets.Count - 1;
            while (carry >= 0)
            {
                idxArr[carry]++;
                if (idxArr[carry] < sets[carry].Length) break;
                idxArr[carry] = 0;
                carry--;
            }
            if (carry < 0) break;
        }
        return combos;
    }

    private static FuzzerTemplateData SerializeTemplate(FuzzerRequestTemplate template)
    {
        string? bodyStr = template.Body;
        if (bodyStr == null && template.Json != null)
        {
            bodyStr = template.Json is JsonElement je
                ? je.GetRawText()
                : JsonSerializer.Serialize(template.Json);
        }

        return new FuzzerTemplateData
        {
            Url = template.Url,
            Method = template.Method,
            Headers = template.Headers ?? new Dictionary<string, string>(),
            Body = bodyStr,
            HasJson = template.Json != null && template.Body == null,
        };
    }

    /// <summary>Auto-substitute {{CALLBACK}} / §CALLBACK§ with the live callback URL (docs contract).</summary>
    private FuzzerTemplateData ApplyCallbackMarkerSubstitution(FuzzerTemplateData template)
    {
        var detector = _ctx.CallbackDetector;
        if (detector == null) return template;

        var hasMarker = CallbackDetector.ContainsCallbackMarker(template.Url)
            || CallbackDetector.ContainsCallbackMarker(template.Body)
            || template.Headers.Values.Any(CallbackDetector.ContainsCallbackMarker);
        if (!hasMarker) return template;

        if (!detector.Active)
            detector.Start();

        var headers = new Dictionary<string, string>(template.Headers, StringComparer.OrdinalIgnoreCase);
        foreach (var key in headers.Keys.ToList())
            headers[key] = detector.SubstituteMarkers(headers[key]);

        _log($"RequestFuzzer: substituted CALLBACK → {detector.CallbackUrl}", "#888888");
        return new FuzzerTemplateData
        {
            Url = detector.SubstituteMarkers(template.Url),
            Method = template.Method,
            Headers = headers,
            Body = template.Body != null ? detector.SubstituteMarkers(template.Body) : null,
            HasJson = template.HasJson
        };
    }

    // ─────────────── Sending ───────────────

    private sealed record RenderedRequest(string Url, string Method, Dictionary<string, string> Headers, string? Body);

    private static RenderedRequest RenderCombination(FuzzPlan plan, FuzzCombination combo) =>
        Render(plan, seg =>
        {
            if (!plan.PointMap.TryGetValue(seg.Marker!, out var point) || !combo.Payloads.TryGetValue(seg.Marker!, out var value))
                return null;
            return combo.Indices.TryGetValue(seg.Marker!, out var idx) && idx >= 0
                ? FuzzCompiledTemplate.Encode(value, seg.Location, point.Encoding)
                : value;
        });

    private static RenderedRequest Render(FuzzPlan plan, Func<FuzzCompiledTemplate.Segment, string?> valueFor)
    {
        var t = plan.Template;
        var url = FuzzCompiledTemplate.Render(t.Url, valueFor);
        var method = FuzzCompiledTemplate.Render(t.Method, valueFor);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in t.Headers)
            headers[name] = FuzzCompiledTemplate.Render(value, valueFor);
        var body = t.Body != null ? FuzzCompiledTemplate.Render(t.Body, valueFor) : null;
        if (plan.HasJson && body != null)
            headers.TryAdd("Content-Type", "application/json");
        return new RenderedRequest(url, method, headers, body);
    }

    /// <summary>Every marker gets its base value (or <c>test</c>); <paramref name="overrideValue"/> replaces the base of configured positions.</summary>
    private static RenderedRequest RenderBase(FuzzPlan plan, string? overrideValue)
    {
        var points = plan.PointMap;
        return Render(plan, seg =>
        {
            if (points.TryGetValue(seg.Marker!, out var point))
            {
                if (overrideValue != null)
                    return FuzzCompiledTemplate.Encode(overrideValue, seg.Location, point.Encoding);
                if (point.BaseValue != null)
                    return point.BaseValue;
            }
            return seg.Location == FuzzLocation.Method ? "GET" : DefaultBaseValue;
        });
    }

    private static RenderedRequest ForTransport(FuzzerOptions options, RenderedRequest req)
    {
        if (!string.Equals(options.Transport, "direct", StringComparison.OrdinalIgnoreCase))
            return req;
        var headers = new Dictionary<string, string>(req.Headers, StringComparer.OrdinalIgnoreCase);
        RequestEditorHttp.SyncContentLength(headers, req.Method, req.Body);
        return req with { Headers = headers };
    }

    private Task<string> FetchAsync(FuzzerOptions options, RenderedRequest req) =>
        _ctx.Fetch(req.Url, req.Method, req.Headers, req.Body, options.TimeoutMs, options.Redirect,
            serverSide: string.Equals(options.Transport, "direct", StringComparison.OrdinalIgnoreCase),
            includeBrowserCookies: options.UseBrowserCookies);

    private async Task<BaselineData> SendBaselineRequest(FuzzerOptions options, FuzzPlan plan, FuzzCalibration calibration)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var req = ForTransport(options, RenderBase(plan, null));
            var responseJson = await FetchAsync(options, req);
            sw.Stop();

            using var doc = JsonDocument.Parse(responseJson);
            var root = doc.RootElement;
            var status = root.GetProperty("status").GetInt32();
            var body = ReadFetchBody(root);
            var headers = ReadFetchHeaders(root);
            calibration.Add(status, body, ContentTypeOf(headers),
                plan.Points.Select(p => p.Value.BaseValue ?? DefaultBaseValue), (int)sw.ElapsedMilliseconds);

            return new BaselineData
            {
                Status = status,
                DurationMs = (int)sw.ElapsedMilliseconds,
                ResponseLength = body.Length,
                BodyHash = body.GetHashCode(),
            };
        }
        catch
        {
            sw.Stop();
            return new BaselineData { Status = 0, DurationMs = (int)sw.ElapsedMilliseconds };
        }
    }

    private async Task SendCalibrationRequest(FuzzerOptions options, FuzzPlan plan, FuzzCalibration calibration)
    {
        var value = "trw" + Guid.NewGuid().ToString("N")[..8];
        var sw = Stopwatch.StartNew();
        try
        {
            var responseJson = await FetchAsync(options, ForTransport(options, RenderBase(plan, value)));
            sw.Stop();
            using var doc = JsonDocument.Parse(responseJson);
            var root = doc.RootElement;
            calibration.Add(root.GetProperty("status").GetInt32(), ReadFetchBody(root),
                ContentTypeOf(ReadFetchHeaders(root)), [value], (int)sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            _log($"  Calibration request failed: {ex.Message}", "#CCCC00");
        }
    }

    private async Task<FuzzRequestResult> SendFuzzRequest(
        FuzzerOptions options, FuzzPlan plan, FuzzCombination combo, int index,
        BaselineData baseline, FuzzResponseClassifier classifier)
    {
        var payloads = combo.Payloads;
        var req = ForTransport(options, RenderCombination(plan, combo));

        var sw = Stopwatch.StartNew();
        try
        {
            var responseJson = await FetchAsync(options, req);
            sw.Stop();

            using var doc = JsonDocument.Parse(responseJson);
            var root = doc.RootElement;
            var status = root.GetProperty("status").GetInt32();
            var statusText = root.TryGetProperty("statusText", out var st) ? st.GetString() : null;
            var responseBody = ReadFetchBody(root);
            var responseHeaders = ReadFetchHeaders(root);
            var contentType = ContentTypeOf(responseHeaders);
            var location = RedirectAnalysis.TryGetLocationFromFetchJson(responseJson);

            var (flags, flagDetails) = AnalyzeResponse(status, statusText, responseBody, location, req.Url,
                (int)sw.ElapsedMilliseconds, combo, baseline, options);

            var snippetLen = options.BodySnippetLength;
            var snippet = snippetLen > 0 && responseBody.Length > 0
                ? SanitizeSnippet(responseBody.Length > snippetLen ? responseBody[..snippetLen] + "..." : responseBody)
                : null;

            var maxBody = options.MaxResponseBodyLength;
            var bodyField = maxBody > 0 && responseBody.Length > 0
                ? PrepareResultBody(responseBody, maxBody)
                : null;

            var result = new FuzzRequestResult
            {
                Index = index,
                Payloads = payloads,
                PayloadIndices = combo.Indices,
                Status = status,
                StatusText = statusText,
                DurationMs = (int)sw.ElapsedMilliseconds,
                ResponseLength = responseBody.Length,
                Body = bodyField,
                BodySnippet = snippet,
                Flags = flags,
                FlagDetails = flagDetails,
                InjectedUrl = req.Url,
                InjectedBody = req.Body,
                InjectedMethod = req.Method,
                InjectedHeaders = req.Headers,
                ResponseHeaders = responseHeaders,
                ContentType = contentType,
                Location = location,
            };
            classifier.Classify(result, responseBody, contentType, req.Url, options.Redirect);
            return result;
        }
        catch (Exception ex)
        {
            sw.Stop();
            // A thrown fetch is a CLIENT-side failure (illegal header value, non-ISO-8859-1 header,
            // request aborted/timed out, network/CORS error) — the request usually never reached the
            // server, so it is NOT a server bug. It is kept as a "retest" row instead of a flag.
            var result = new FuzzRequestResult
            {
                Index = index,
                Payloads = payloads,
                PayloadIndices = combo.Indices,
                DurationMs = (int)sw.ElapsedMilliseconds,
                Error = ex.Message,
                Flags = FuzzFlag.None,
                FlagDetails = [],
                InjectedUrl = req.Url,
                InjectedBody = req.Body,
                InjectedMethod = req.Method,
                InjectedHeaders = req.Headers,
            };
            classifier.Classify(result, "", null, req.Url, options.Redirect);
            return result;
        }
    }

    /// <summary>Legacy per-row flags (kept for the <c>flags</c> / <c>flagged</c> API fields).</summary>
    private static (FuzzFlag flags, List<string> details) AnalyzeResponse(
        int status, string? statusText, string body, string? location, string requestUrl,
        int durationMs, FuzzCombination combo, BaselineData baseline,
        FuzzerOptions options)
    {
        var flags = FuzzFlag.None;
        var details = new List<string>();
        var acceptableResponseStatuses = options.AcceptableResponseStatuses;

        var acceptable = acceptableResponseStatuses is { Count: > 0 }
            ? new HashSet<int>(acceptableResponseStatuses)
            : null;

        // When the server returns e.g. 400/403/412 for bad input, status and body size often differ from baseline — usually expected, not an anomaly.
        bool IsAcceptableFuzzStatus() => acceptable != null && acceptable.Contains(status);

        if (status >= 500)
        {
            flags |= FuzzFlag.ServerError;
            details.Add($"Server error: {status} {statusText}");
        }

        if (options.Redirect is "manual" && RedirectAnalysis.IsRedirectStatus(status) &&
            !string.IsNullOrEmpty(location) && Uri.TryCreate(requestUrl, UriKind.Absolute, out var reqUri))
        {
            var probeHost = RedirectAnalysis.DefaultProbeHost;
            if (RedirectAnalysis.IsExternalRedirect(reqUri, location, probeHost) ||
                RedirectAnalysis.IsDangerousRedirectScheme(location))
            {
                flags |= FuzzFlag.OpenRedirect;
                details.Add($"Open redirect: HTTP {status} Location: {Truncate(location, 120)}");
            }
        }

        if (baseline.Status > 0 && status != baseline.Status)
        {
            if (!IsAcceptableFuzzStatus())
            {
                flags |= FuzzFlag.StatusAnomaly;
                details.Add($"Status changed: baseline {baseline.Status} → {status}");
            }
        }

        foreach (var kv in combo.Payloads)
        {
            // Only active positions: inactive Sniper positions carry their base value.
            if (!combo.Indices.TryGetValue(kv.Key, out var idx) || idx < 0) continue;
            if (kv.Value.Length >= 4 && body.Contains(kv.Value, StringComparison.OrdinalIgnoreCase))
            {
                flags |= FuzzFlag.Reflection;
                details.Add($"Payload reflected in response: {kv.Key}={Truncate(FuzzText.Clean(kv.Value), 50)}");
                var contextNote = XssReflectionAnalyzer.GetFuzzerReflectionContextNote(kv.Value, body);
                if (contextNote != null)
                    details.Add(contextNote);
                break;
            }
        }

        foreach (var pattern in FuzzResponseClassifier.ErrorPatterns)
        {
            if (body.Contains(pattern, StringComparison.OrdinalIgnoreCase))
            {
                flags |= FuzzFlag.ErrorPattern;
                details.Add($"Error pattern detected: \"{pattern}\"");
                break;
            }
        }

        if (baseline.DurationMs > 0 && durationMs > Math.Max(baseline.DurationMs * 3, 1000))
        {
            flags |= FuzzFlag.TimingAnomaly;
            details.Add($"Slow response: {durationMs}ms (baseline: {baseline.DurationMs}ms)");
        }

        if (baseline.ResponseLength > 100)
        {
            var ratio = (double)body.Length / baseline.ResponseLength;
            if (ratio < 0.3 || ratio > 3.0)
            {
                if (!IsAcceptableFuzzStatus())
                {
                    flags |= FuzzFlag.LengthAnomaly;
                    details.Add($"Response length anomaly: {body.Length}b (baseline: {baseline.ResponseLength}b)");
                }
            }
        }

        return (flags, details);
    }

    /// <summary>Read fetch() JSON <c>body</c> whether encoded as string, null, or unexpected kind.</summary>
    private static string ReadFetchBody(JsonElement root)
    {
        if (!root.TryGetProperty("body", out var b))
            return "";
        return b.ValueKind switch
        {
            JsonValueKind.String => b.GetString() ?? "",
            JsonValueKind.Null => "",
            _ => b.GetRawText()
        };
    }

    private static Dictionary<string, string>? ReadFetchHeaders(JsonElement root)
    {
        if (!root.TryGetProperty("headers", out var h) || h.ValueKind != JsonValueKind.Object)
            return null;
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in h.EnumerateObject())
        {
            dict[p.Name] = p.Value.ValueKind switch
            {
                JsonValueKind.String => p.Value.GetString() ?? "",
                JsonValueKind.Array => string.Join(", ", p.Value.EnumerateArray().Select(v => v.ValueKind == JsonValueKind.String ? v.GetString() : v.GetRawText())),
                _ => p.Value.GetRawText(),
            };
        }
        return dict;
    }

    private static string? ContentTypeOf(Dictionary<string, string>? headers) =>
        headers != null && headers.TryGetValue("Content-Type", out var ct) ? ct : null;

    /// <summary>Truncate and strip NULs so large/binary fragments do not break JSON APIs.</summary>
    private static string PrepareResultBody(string responseBody, int maxLen)
    {
        var s = responseBody.Length <= maxLen ? responseBody : responseBody[..maxLen];
        if (s.IndexOf('\0') >= 0)
            s = s.Replace("\0", "", StringComparison.Ordinal);
        return s;
    }

    /// <summary>
    /// Replace control characters (U+0000–U+001F except \t \n \r) with Unicode escapes
    /// so the snippet is safe for all JSON parsers including PowerShell's ConvertFrom-Json.
    /// </summary>
    private static string SanitizeSnippet(string s)
    {
        var sb = new System.Text.StringBuilder(s.Length);
        foreach (var c in s)
        {
            if (c < ' ' && c != '\t' && c != '\n' && c != '\r')
                sb.Append($"\\u{(int)c:x4}");
            else if (c == '\n')
                sb.Append("\\n");
            else if (c == '\r')
                sb.Append("\\r");
            else if (c == '\t')
                sb.Append("\\t");
            else
                sb.Append(c);
        }
        return sb.ToString();
    }

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..(max - 3)] + "...";

    private class FuzzerTemplateData
    {
        public string Url { get; init; } = "";
        public string Method { get; init; } = "GET";
        public Dictionary<string, string> Headers { get; init; } = new();
        public string? Body { get; init; }
        public bool HasJson { get; init; }
    }

    private class BaselineData
    {
        public int Status { get; init; }
        public int DurationMs { get; init; }
        public int ResponseLength { get; init; }
        public int BodyHash { get; init; }
    }
}
