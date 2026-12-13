namespace Trowser.Laws;

/// <summary>The "before" side of a transition Law: frozen page facts and the network log up to the action.</summary>
public sealed class TransitionCapture
{
    internal TransitionCapture(LawDefinition law, string url, string title)
    {
        Law = law;
        Url = url;
        Title = title;
    }

    public LawDefinition Law { get; }
    public string Url { get; }
    public string Title { get; }
    internal Dictionary<string, object?> Facts { get; } = new(StringComparer.Ordinal);
    internal IReadOnlyList<Automation.NetworkEntry> NetworkBefore { get; set; } = [];

    /// <summary>Largest network entry id seen before the action; <c>a.Responses(...)</c> only sees later ones.</summary>
    internal int MaxNetworkId { get; set; }

    /// <summary>False when the When guard did not hold before the action (no need to perform it).</summary>
    public bool WhenHeld { get; internal set; } = true;

    /// <summary>Why the Law is not applicable before the action (guard, missing response, error); null when it is.</summary>
    public string? SkipReason { get; internal set; }
}

public sealed partial class LawEvaluator
{
    /// <summary>
    /// Runs the When guard and every check in collect mode to learn which "before" facts they read,
    /// plus keys learned on earlier runs. Used to capture the snapshot (actively, or in-page for passive Laws).
    /// </summary>
    internal async Task<IReadOnlyList<string>> CollectBeforeKeysAsync(LawDefinition law, string url, string title)
    {
        var cache = new Dictionary<string, object?>(StringComparer.Ordinal);
        var beforePending = new HashSet<string>(StringComparer.Ordinal);
        var afterPending = new HashSet<string>(StringComparer.Ordinal);
        var env = Environment(law);
        var before = new PageFacts(cache, beforePending, url, title, trace: null, env) { CollectMode = true, Owner = "b" };
        var after = new PageFacts(new Dictionary<string, object?>(StringComparer.Ordinal), afterPending, url, title, trace: null, env)
        {
            CollectMode = true,
            Owner = "a"
        };

        var runs = new List<Func<bool>>();
        if (law.PageWhen != null)
            runs.Add(() => law.PageWhen(before));
        foreach (var check in law.TransitionChecks)
            runs.Add(() => check.Predicate(new TransitionFacts(before, after)));

        foreach (var run in runs)
        {
            try
            {
                var task = Task.Run(() => RunInvariant(() => MustScope.Run(new MustScope(), run)));
                await task.WaitAsync(TimeSpan.FromMilliseconds(Math.Min(_predicateTimeoutMs, 1000)));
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

        foreach (var k in law.LearnedBeforeKeys.Keys)
            beforePending.Add(k);
        return beforePending.ToList();
    }

    /// <summary>Reads the "before" facts of a transition Law from the live page, then evaluates its When guard on them.</summary>
    public async Task<TransitionCapture> CaptureBeforeAsync(
        LawDefinition law,
        string url,
        string title,
        IPageFactsFetcher fetcher,
        CancellationToken ct)
    {
        var capture = new TransitionCapture(law, url, title);
        SnapshotNetwork(capture);

        var keys = await CollectBeforeKeysAsync(law, url, title);
        if (keys.Count > 0)
        {
            var fetched = await fetcher.FetchAsync(keys, ct);
            foreach (var k in keys)
                capture.Facts[k] = fetched.TryGetValue(k, out var v) ? v : "";
        }

        if (law.PageWhen != null)
        {
            // Live run so a guard that branches on facts fetches what it needs before the page changes.
            var when = await RunPagePredicateAsync(law, capture.Facts, url, title, fetcher, ct, law.PageWhen);
            if (when.NotApplicable != null)
                capture.SkipReason = when.NotApplicable;
            else if (when.Error != null)
                capture.SkipReason = "When guard error: " + when.Error;
            else if (when.Result != true)
                capture.SkipReason = "When guard";
            capture.WhenHeld = capture.SkipReason == null;
        }

        return capture;
    }

    /// <summary>Builds a capture from facts read in the page itself (passive Laws: the snapshot is taken in the event handler).</summary>
    internal TransitionCapture CaptureFromSnapshot(
        LawDefinition law,
        string url,
        string title,
        IReadOnlyDictionary<string, object?> facts)
    {
        var capture = new TransitionCapture(law, url, title);
        foreach (var kv in facts)
            capture.Facts[kv.Key] = kv.Value;
        SnapshotNetwork(capture);
        return capture;
    }

    private void SnapshotNetwork(TransitionCapture capture)
    {
        var entries = NetworkSnapshot?.Invoke() ?? [];
        capture.NetworkBefore = entries.ToList();
        capture.MaxNetworkId = capture.NetworkBefore.Count == 0 ? 0 : capture.NetworkBefore.Max(e => e.Id);
    }

    /// <summary>Records a transition Law as not applicable without evaluating it (guard false before the action, refused, …).</summary>
    public LawCheckResult RecordTransitionNotApplicable(LawDefinition law, string url, string reason) =>
        Record(law, NotApplicable(url, reason));

    /// <summary>Records a transition Law error (the action itself failed).</summary>
    public LawCheckResult RecordTransitionError(LawDefinition law, string url, string message) =>
        Record(law, Error(url, message));

    /// <summary>Evaluates a transition Law's checks: frozen "before" facts against the live page after the action.</summary>
    public async Task<LawCheckResult> EvaluateTransitionAfterAsync(
        TransitionCapture capture,
        string afterUrl,
        string afterTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct)
    {
        var law = capture.Law;
        Outcome outcome;
        if (law.Trigger != LawTriggerKind.Transition)
            outcome = NotApplicable(afterUrl, "Wrong trigger");
        else if (capture.SkipReason != null)
            outcome = NotApplicable(capture.Url, capture.SkipReason);
        else
        {
            outcome = await EvaluateTransitionCore(capture, afterUrl, afterTitle, fetcher, ct);
            if (outcome.Verdict == LawVerdict.Fail && law.ConfirmOnFail)
            {
                await Task.Delay(ConfirmDelayMs, ct);
                outcome = await EvaluateTransitionCore(capture, afterUrl, afterTitle, fetcher, ct);
            }
        }

        return Record(law, Commit(outcome));
    }

    private async Task<Outcome> EvaluateTransitionCore(
        TransitionCapture capture,
        string afterUrl,
        string afterTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct)
    {
        var law = capture.Law;
        try
        {
            var afterCache = new Dictionary<string, object?>(StringComparer.Ordinal);
            var staging = new LawSessionStaging();
            var transitionEvidence = $"transition: {law.TransitionLabel} ({PageFacts.TrimTrace(capture.Url, 60)} → {PageFacts.TrimTrace(afterUrl, 60)})";

            if (law.PageWhen != null)
            {
                var when = await RunTransitionPredicateAsync(capture, afterCache, afterUrl, afterTitle, fetcher, ct,
                    (b, _) => law.PageWhen(b));
                if (when.Staging != null)
                    staging.AddFrom(when.Staging);
                if (when.NotApplicable != null)
                    return NotApplicable(afterUrl, when.NotApplicable, staging);
                if (when.Error != null)
                    return Error(afterUrl, when.Error);
                if (when.Result != true)
                    return NotApplicable(afterUrl, "When guard", staging);
            }

            var runs = new List<CheckRun>();
            foreach (var (check, label) in Labelled(law.TransitionChecks))
            {
                var run = await RunTransitionPredicateAsync(capture, afterCache, afterUrl, afterTitle, fetcher, ct,
                    (b, a) => check.Predicate(new TransitionFacts(b, a)));
                if (run.Staging != null)
                    staging.AddFrom(run.Staging);
                runs.Add(new CheckRun(check.Name, check.Forbid, label, run));
            }

            return Judge(afterUrl, runs, staging, transitionEvidence);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return Error(afterUrl, ex.Message);
        }
    }

    private async Task<PredicateRun> RunTransitionPredicateAsync(
        TransitionCapture capture,
        Dictionary<string, object?> afterCache,
        string afterUrl,
        string afterTitle,
        IPageFactsFetcher fetcher,
        CancellationToken ct,
        Func<PageFacts, PageFacts, bool> predicate)
    {
        var law = capture.Law;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        for (var attempt = 0; attempt < 16; attempt++)
        {
            if (sw.ElapsedMilliseconds > _predicateTimeoutMs)
                return Failed($"Law timed out after {_predicateTimeoutMs} ms");
            ct.ThrowIfCancellationRequested();

            var beforeMissing = new HashSet<string>(StringComparer.Ordinal);
            var afterPending = new HashSet<string>(StringComparer.Ordinal);
            var trace = new List<string>();
            var beforeEnv = new LawFactsEnvironment
            {
                Culture = law.Culture,
                Network = () => capture.NetworkBefore,
                Memory = Memory,
                LawId = law.Id
            };
            var afterEnv = Environment(law);
            var before = new PageFacts(capture.Facts, beforeMissing, capture.Url, capture.Title, trace, beforeEnv)
            {
                Owner = "b",
                Frozen = true
            };
            var after = new PageFacts(afterCache, afterPending, afterUrl, afterTitle, trace, afterEnv)
            {
                Owner = "a",
                AfterNetworkId = capture.MaxNetworkId
            };
            var scope = new MustScope();
            try
            {
                var remaining = Math.Max(1, _predicateTimeoutMs - (int)sw.ElapsedMilliseconds);
                var run = Task.Run(() => RunInvariant(() => MustScope.Run(scope, () => predicate(before, after))), ct);
                var result = await run.WaitAsync(TimeSpan.FromMilliseconds(remaining), ct);
                afterEnv.Staging.AddFrom(beforeEnv.Staging);
                return new PredicateRun(result, null, null, scope.Failures, trace, afterEnv.Staging);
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
                if (afterPending.Count == 0)
                    return Failed("Facts pending with empty selector set");
                var fetched = await fetcher.FetchAsync(afterPending.ToList(), ct);
                foreach (var key in afterPending)
                    afterCache[key] = fetched.TryGetValue(key, out var v) ? v : "";
            }
            catch (LawNotApplicableException ex)
            {
                foreach (var k in beforeMissing)
                    law.LearnedBeforeKeys.TryAdd(k, 0);
                return new PredicateRun(null, null, ex.Message, [], trace, afterEnv.Staging);
            }
            catch (Exception ex)
            {
                return Failed(ex.Message);
            }
        }

        return Failed("Too many DOM fetch rounds");
    }
}
