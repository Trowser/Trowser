using System.Globalization;
using Trowser.Automation;

namespace Trowser.Laws;

public interface IPageFactsFetcher
{
    Task<Dictionary<string, object?>> FetchAsync(IReadOnlyList<string> keys, CancellationToken ct);
}

public sealed partial class LawEvaluator
{
    private int _predicateTimeoutMs = LawRuntimeLimits.DefaultPredicateTimeoutMs;

    public void SetPredicateTimeoutMs(int ms) =>
        _predicateTimeoutMs = ms > 0 ? ms : LawRuntimeLimits.DefaultPredicateTimeoutMs;

    /// <summary>What Laws remembered across pages (<c>p.Session</c>, <c>r.Session</c>).</summary>
    public LawSessionMemory Memory { get; } = new();

    /// <summary>Network log snapshot for <c>p.Response(...)</c>; null means no responses are visible.</summary>
    public Func<IReadOnlyList<NetworkEntry>>? NetworkSnapshot { get; set; }

    /// <summary>Pass/fail/error per Law × location this session (reports, JUnit).</summary>
    public LawOutcomeLedger Ledger { get; } = new();

    /// <summary>Delay before the confirmation re-read of a failing page Law.</summary>
    public int ConfirmDelayMs { get; set; } = 250;

    /// <summary>The verdict of one evaluation before it is recorded on the Law.</summary>
    private readonly record struct Outcome(
        LawVerdict Verdict,
        string Url,
        string? Message,
        string? Evidence,
        LawSessionStaging? Staging = null);

    private readonly record struct PredicateRun(
        bool? Result,
        string? Error,
        string? NotApplicable,
        IReadOnlyList<string> Must,
        IReadOnlyList<string> Trace,
        LawSessionStaging? Staging);

    private readonly record struct CheckRun(string? Name, bool Forbid, string Label, PredicateRun Run)
    {
        public bool Violated =>
            Run.Error == null && Run.NotApplicable == null
            && (Forbid ? Run.Result == true : Run.Result == false || Run.Must.Count > 0);
    }

    public LawCheckResult EvaluatePageLaw(
        LawDefinition law,
        string pageUrl,
        string pageHost,
        string pageTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct) =>
        EvaluatePageLawAsync(law, pageUrl, pageHost, pageTitle, fetcher, ct).GetAwaiter().GetResult();

    /// <param name="prefetched">Facts already read for this page snapshot (see <see cref="PrefetchAsync"/>); copied, not mutated.</param>
    public async Task<LawCheckResult> EvaluatePageLawAsync(
        LawDefinition law,
        string pageUrl,
        string pageHost,
        string pageTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct,
        IReadOnlyDictionary<string, object?>? prefetched = null)
    {
        var outcome = await EvaluatePageOutcome(law, pageUrl, pageHost, pageTitle, fetcher, ct, prefetched);
        if (outcome.Verdict == LawVerdict.Fail && law.ConfirmOnFail)
        {
            // Re-read the DOM after a short settle so late renders / transitions are not reported.
            // The confirmation decides the verdict; only that one is recorded.
            await Task.Delay(ConfirmDelayMs, ct);
            outcome = await EvaluatePageCore(law, pageUrl, pageTitle, fetcher, ct, prefetched: null);
        }

        return Record(law, Commit(outcome));
    }

    /// <summary>
    /// Like <see cref="EvaluatePageLawAsync"/>, but a failure that wants confirmation is not re-read here: nothing is
    /// recorded and null is returned. The caller confirms such Laws together with <see cref="ConfirmPageLawAsync"/>
    /// after one shared <see cref="ConfirmDelayMs"/>, so confirmations do not eat a time budget meant for other Laws.
    /// </summary>
    public async Task<LawCheckResult?> EvaluatePageLawDeferringConfirmAsync(
        LawDefinition law,
        string pageUrl,
        string pageHost,
        string pageTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct,
        IReadOnlyDictionary<string, object?>? prefetched = null)
    {
        var outcome = await EvaluatePageOutcome(law, pageUrl, pageHost, pageTitle, fetcher, ct, prefetched);
        if (outcome.Verdict == LawVerdict.Fail && law.ConfirmOnFail)
            return null;
        return Record(law, Commit(outcome));
    }

    /// <summary>The confirmation read for a Law deferred by <see cref="EvaluatePageLawDeferringConfirmAsync"/>; its verdict is recorded.</summary>
    public async Task<LawCheckResult> ConfirmPageLawAsync(
        LawDefinition law,
        string pageUrl,
        string pageHost,
        string pageTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct,
        IReadOnlyDictionary<string, object?>? freshFacts = null) =>
        Record(law, Commit(await EvaluatePageOutcome(law, pageUrl, pageHost, pageTitle, fetcher, ct, freshFacts)));

    private async Task<Outcome> EvaluatePageOutcome(
        LawDefinition law,
        string pageUrl,
        string pageHost,
        string pageTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct,
        IReadOnlyDictionary<string, object?>? prefetched)
    {
        if (!LawPathMatch.HostMatches(law.SiteFilter, pageHost))
            return NotApplicable(pageUrl, "Site filter");
        if (!law.UsesPageFacts)
            return NotApplicable(pageUrl, "Wrong trigger");
        if (law.Trigger == LawTriggerKind.Page && !LawPathMatch.PagePathMatches(law.TriggerPattern, pageUrl))
            return NotApplicable(pageUrl, "Path pattern");
        return await EvaluatePageCore(law, pageUrl, pageTitle, fetcher, ct, prefetched);
    }

    /// <summary>
    /// Runs every Law's page predicates in collect mode to learn which DOM facts they need, then reads
    /// them all in one round trip. Laws that branch on facts may still fetch extra keys later.
    /// </summary>
    public async Task<Dictionary<string, object?>> PrefetchAsync(
        IEnumerable<LawDefinition> laws,
        string pageUrl,
        string pageTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct)
    {
        var cache = new Dictionary<string, object?>(StringComparer.Ordinal);
        var pending = new HashSet<string>(StringComparer.Ordinal);
        foreach (var law in laws)
        {
            var predicates = law.PageChecks.Select(c => c.Predicate).Prepend(law.PageWhen);
            foreach (var predicate in predicates)
            {
                if (predicate == null)
                    continue;
                var facts = new PageFacts(cache, pending, pageUrl, pageTitle, trace: null, Environment(law))
                {
                    CollectMode = true
                };
                try
                {
                    var run = Task.Run(() => RunInvariant(() => predicate(facts)), ct);
                    await run.WaitAsync(TimeSpan.FromMilliseconds(Math.Min(_predicateTimeoutMs, 1000)), ct);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (TimeoutException)
                {
                    break;
                }
                catch
                {
                    /* collect pass is best-effort; the real evaluation reports errors */
                }
            }
        }

        if (pending.Count == 0)
            return cache;

        var fetched = await fetcher.FetchAsync(pending.ToList(), ct);
        foreach (var kvp in fetched)
            cache[kvp.Key] = kvp.Value;
        return cache;
    }

    public LawCheckResult EvaluateResponseLaw(LawDefinition law, string pageUrl, string pageHost, NetworkEntry entry) =>
        Record(law, Commit(EvaluateResponseCore(law, pageUrl, pageHost, entry)), LawOutcomeLedger.ResponseLocation(entry.Method, entry.Url));

    private Outcome EvaluateResponseCore(LawDefinition law, string pageUrl, string pageHost, NetworkEntry entry)
    {
        if (law.Trigger != LawTriggerKind.Response)
            return NotApplicable(pageUrl, "Wrong trigger");

        if (!LawPathMatch.ResponseInScope(law.SiteFilter, law.AnyHost, pageHost, entry))
            return NotApplicable(pageUrl, "Site filter");

        if (!LawPathMatch.ResponseMatches(law.TriggerPattern, entry))
            return NotApplicable(pageUrl, "Response pattern");

        var contextUrl = string.IsNullOrWhiteSpace(entry.Url) ? pageUrl : entry.Url;
        var staging = new LawSessionStaging();

        ResponseFacts Facts(List<string>? trace) =>
            new(entry, trace, "r", new SessionFacts(Memory, law.Id, contextUrl, staging, trace, "r.Session"));

        if (law.ResponseWhen != null)
        {
            var when = RunPredicateWithTimeout(trace => law.ResponseWhen(Facts(trace)));
            if (when.NotApplicable != null)
                return NotApplicable(contextUrl, when.NotApplicable);
            if (when.Error != null)
                return Error(contextUrl, when.Error);
            if (when.Result != true)
                return NotApplicable(contextUrl, "When guard");
        }

        var runs = Labelled(law.ResponseChecks)
            .Select(c => new CheckRun(c.Check.Name, c.Check.Forbid, c.Label,
                RunPredicateWithTimeout(trace => c.Check.Predicate(Facts(trace)))))
            .ToList();

        return Judge(contextUrl, runs, staging, extraEvidence: null);
    }

    public LawCheckResult EvaluateConsoleLaw(LawDefinition law, string pageUrl, string pageHost, ConsoleEntry entry) =>
        Record(law, EvaluateConsoleCore(law, pageUrl, pageHost, entry));

    private Outcome EvaluateConsoleCore(LawDefinition law, string pageUrl, string pageHost, ConsoleEntry entry)
    {
        if (!LawPathMatch.HostMatches(law.SiteFilter, pageHost))
            return NotApplicable(pageUrl, "Site filter");

        if (law.Trigger != LawTriggerKind.Console)
            return NotApplicable(pageUrl, "Wrong trigger");

        if (!string.IsNullOrEmpty(law.TriggerPattern)
            && !entry.Level.ToString().Contains(law.TriggerPattern, StringComparison.OrdinalIgnoreCase))
            return NotApplicable(pageUrl, "Console level");

        var facts = new ConsoleFacts(entry);
        if (law.ConsoleWhen != null)
        {
            var when = RunPredicateWithTimeout(_ => law.ConsoleWhen(facts));
            if (when.NotApplicable != null)
                return NotApplicable(pageUrl, when.NotApplicable);
            if (when.Error != null)
                return Error(pageUrl, when.Error);
            if (when.Result != true)
                return NotApplicable(pageUrl, "When guard");
        }

        var runs = Labelled(law.ConsoleChecks)
            .Select(c => new CheckRun(c.Check.Name, c.Check.Forbid, c.Label,
                RunPredicateWithTimeout(_ => c.Check.Predicate(facts))))
            .ToList();

        var outcome = Judge(pageUrl, runs, staging: null, extraEvidence: $"c.Level = {facts.Level}; c.Message = {Trim(facts.Message)}");
        if (outcome.Verdict == LawVerdict.Fail && runs.Count(r => r.Violated) == 1 && runs.First(r => r.Violated) is { Name: null } only)
            outcome = outcome with { Message = only.Forbid ? "Forbidden console message" : "Console expectation failed" };
        return outcome;
    }

    private async Task<Outcome> EvaluatePageCore(
        LawDefinition law,
        string pageUrl,
        string pageTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct,
        IReadOnlyDictionary<string, object?>? prefetched)
    {
        try
        {
            var cache = prefetched != null
                ? new Dictionary<string, object?>(prefetched, StringComparer.Ordinal)
                : new Dictionary<string, object?>(StringComparer.Ordinal);
            var staging = new LawSessionStaging();

            if (law.PageWhen != null)
            {
                var when = await RunPagePredicateAsync(law, cache, pageUrl, pageTitle, fetcher, ct, law.PageWhen);
                if (when.Staging != null)
                    staging.AddFrom(when.Staging);
                if (when.NotApplicable != null)
                    return NotApplicable(pageUrl, when.NotApplicable, staging);
                if (when.Error != null)
                    return Error(pageUrl, when.Error);
                if (when.Result != true)
                    return NotApplicable(pageUrl, "When guard", staging);
            }

            var runs = new List<CheckRun>();
            foreach (var (check, label) in Labelled(law.PageChecks))
            {
                var run = await RunPagePredicateAsync(law, cache, pageUrl, pageTitle, fetcher, ct, check.Predicate);
                if (run.Staging != null)
                    staging.AddFrom(run.Staging);
                runs.Add(new CheckRun(check.Name, check.Forbid, label, run));
            }

            return Judge(pageUrl, runs, staging, extraEvidence: null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return Error(pageUrl, ex.Message);
        }
    }

    /// <summary>Forbids first (they usually guard against broken states), then expectations, in declared order.</summary>
    private static IEnumerable<(LawCheck<T> Check, string Label)> Labelled<T>(IReadOnlyList<LawCheck<T>> checks)
    {
        var forbids = checks.Where(c => c.Forbid).ToList();
        var expects = checks.Where(c => !c.Forbid).ToList();
        for (var i = 0; i < forbids.Count; i++)
            yield return (forbids[i], forbids[i].Name != null ? $"'{forbids[i].Name}'" : $"Forbid #{i + 1}");
        for (var i = 0; i < expects.Count; i++)
            yield return (expects[i], expects[i].Name != null ? $"'{expects[i].Name}'" : $"Expect #{i + 1}");
    }

    private static Outcome Judge(string url, IReadOnlyList<CheckRun> runs, LawSessionStaging? staging, string? extraEvidence)
    {
        var failures = runs.Where(r => r.Violated).ToList();
        if (failures.Count > 0)
        {
            string message;
            string? evidence;
            if (failures.Count == 1)
            {
                var f = failures[0];
                message = f.Name != null
                    ? $"Check {f.Label} failed"
                    : (f.Forbid ? "Forbidden condition held" : "Expectation failed") + (runs.Count > 1 ? $" ({f.Label})" : "");
                evidence = Evidence(f.Run, extraEvidence);
            }
            else
            {
                message = $"{failures.Count} checks failed: {string.Join(", ", failures.Select(f => f.Label))}";
                evidence = string.Join(" | ", failures.Select(f => $"[{f.Label}] {Evidence(f.Run, extraEvidence)}"));
            }

            var errored = runs.FirstOrDefault(r => r.Run.Error != null);
            if (errored.Run.Error != null)
                evidence += $" | [{errored.Label}] error: {errored.Run.Error}";
            return new Outcome(LawVerdict.Fail, url, message, evidence, staging);
        }

        var error = runs.FirstOrDefault(r => r.Run.Error != null);
        if (error.Run.Error != null)
            return Error(url, runs.Count > 1 || error.Name != null ? $"{error.Label}: {error.Run.Error}" : error.Run.Error);

        if (runs.Count > 0 && runs.All(r => r.Run.NotApplicable != null))
            return NotApplicable(url, runs[0].Run.NotApplicable!, staging);

        return new Outcome(LawVerdict.Pass, url, null, null, staging);
    }

    private static string? Evidence(PredicateRun run, string? extra)
    {
        var lines = run.Must.Concat(run.Trace).ToList();
        if (!string.IsNullOrWhiteSpace(extra))
            lines.Add(extra);
        return lines.Count == 0 ? null : string.Join("; ", lines.Take(10));
    }

    private LawFactsEnvironment Environment(LawDefinition law) => new()
    {
        Culture = law.Culture,
        Network = NetworkSnapshot,
        Memory = Memory,
        LawId = law.Id
    };

    private async Task<PredicateRun> RunPagePredicateAsync(
        LawDefinition law,
        Dictionary<string, object?> cache,
        string pageUrl,
        string pageTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct,
        Func<PageFacts, bool> predicate)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        for (var attempt = 0; attempt < 16; attempt++)
        {
            if (sw.ElapsedMilliseconds > _predicateTimeoutMs)
                return Failed($"Law timed out after {_predicateTimeoutMs} ms");
            ct.ThrowIfCancellationRequested();

            // Fresh trace, Must scope and session writes per round: a round that stops for missing facts does not count.
            var pending = new HashSet<string>(StringComparer.Ordinal);
            var trace = new List<string>();
            var env = Environment(law);
            var facts = new PageFacts(cache, pending, pageUrl, pageTitle, trace, env);
            var scope = new MustScope();
            try
            {
                // Off the caller's (often UI) thread so a runaway predicate cannot freeze the browser.
                var remaining = Math.Max(1, _predicateTimeoutMs - (int)sw.ElapsedMilliseconds);
                var run = Task.Run(() => RunInvariant(() => MustScope.Run(scope, () => predicate(facts))), ct);
                var result = await run.WaitAsync(TimeSpan.FromMilliseconds(remaining), ct);
                return new PredicateRun(result, null, null, scope.Failures, trace, env.Staging);
            }
            catch (TimeoutException)
            {
                return Failed($"Law timed out after {_predicateTimeoutMs} ms");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (LawFactsPendingException)
            {
                if (pending.Count == 0)
                    return Failed("Facts pending with empty selector set");

                var fetched = await fetcher.FetchAsync(pending.ToList(), ct);
                foreach (var key in pending)
                    cache[key] = fetched.TryGetValue(key, out var v) ? v : "";
            }
            catch (LawNotApplicableException ex)
            {
                return new PredicateRun(null, null, ex.Message, [], trace, env.Staging);
            }
            catch (Exception ex)
            {
                return Failed(ex.Message);
            }
        }

        return Failed("Too many DOM fetch rounds");
    }

    private static PredicateRun Failed(string error) => new(null, error, null, [], [], null);

    private PredicateRun RunPredicateWithTimeout(Func<List<string>, bool> predicate)
    {
        var trace = new List<string>();
        var scope = new MustScope();
        var task = Task.Run(() => RunInvariant(() => MustScope.Run(scope, () => predicate(trace))));
        try
        {
            if (!task.Wait(_predicateTimeoutMs))
                return Failed($"Law timed out after {_predicateTimeoutMs} ms");
        }
        catch (AggregateException)
        {
            /* inspected below */
        }

        if (task.IsFaulted)
        {
            var ex = task.Exception?.GetBaseException();
            return ex is LawNotApplicableException na
                ? new PredicateRun(null, null, na.Message, [], trace, null)
                : Failed(ex?.Message ?? "Law predicate failed");
        }

        return new PredicateRun(task.Result, null, null, scope.Failures, trace, null);
    }

    private static T RunInvariant<T>(Func<T> action)
    {
        var prev = CultureInfo.CurrentCulture;
        var prevUi = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
            CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture;
            return action();
        }
        finally
        {
            CultureInfo.CurrentCulture = prev;
            CultureInfo.CurrentUICulture = prevUi;
        }
    }

    private Outcome Commit(Outcome outcome)
    {
        if (outcome.Staging != null && outcome.Verdict != LawVerdict.Error)
            Memory.Commit(outcome.Staging);
        return outcome;
    }

    private static string Trim(string? s) =>
        string.IsNullOrEmpty(s) ? "" : s.Length <= 80 ? s : s[..77] + "...";

    private static Outcome NotApplicable(string url, string reason, LawSessionStaging? staging = null) =>
        new(LawVerdict.NotApplicable, url, reason, null, staging);

    private static Outcome Error(string url, string message) =>
        new(LawVerdict.Error, url, message, null);

    /// <summary>Records the one verdict of an evaluation on the Law (counters, last failure) and builds the result.</summary>
    private LawCheckResult Record(LawDefinition law, Outcome outcome, string? location = null)
    {
        var (verdict, url, message, evidence, _) = outcome;
        law.LastEvaluatedUtc = DateTime.UtcNow;
        if (verdict != LawVerdict.NotApplicable)
            law.LastVerdict = verdict;
        switch (verdict)
        {
            case LawVerdict.Pass:
                law.PassCount++;
                law.LastFailDetail = null;
                law.LastFailUrl = null;
                law.NoteCheckedOn(url);
                break;
            case LawVerdict.Fail:
                law.FailCount++;
                law.LastFailDetail = LawResultDetail.Format(message, evidence);
                law.LastFailUrl = url;
                law.NoteCheckedOn(url);
                break;
            case LawVerdict.NotApplicable:
                law.NotApplicableCount++;
                law.NoteNotApplicable(message);
                break;
        }

        var result = LawResultDetail.WithDetail(new LawCheckResult
        {
            LawId = law.Id,
            Name = law.Name,
            Verdict = verdict,
            Message = message,
            Evidence = evidence,
            Severity = law.Severity,
            SourceFile = law.SourceFile,
            ContextUrl = url
        });
        Ledger.Record(result, location ?? LawOutcomeLedger.PageLocation(url));
        return result;
    }
}
