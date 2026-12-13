using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Trowser.Recording;
using Trowser.Security.Orchestration;

namespace Trowser.Laws;

/// <summary>Options for <see cref="LawService.ExploreAsync"/>.</summary>
public sealed class LawExploreOptions
{
    /// <summary>Wall-clock budget for the exploring part (not shrinking). 5–1800 s.</summary>
    public int DurationSeconds { get; init; } = 60;

    /// <summary>Maximum actions before stopping. 1–500.</summary>
    public int MaxSteps { get; init; } = 40;

    /// <summary>Same seed and same starting page state → same choices. Null picks one (printed in the report).</summary>
    public int? Seed { get; init; }

    /// <summary>Only Laws whose name contains this text act as oracles.</summary>
    public string? NameFilter { get; init; }

    /// <summary>Shrink the trail to the fewest steps that still break the Law.</summary>
    public bool Shrink { get; init; } = true;

    /// <summary>Navigation scope for the run; default is the current site.</summary>
    public string? Scope { get; init; }

    /// <summary><c>safe</c> skips form submissions; <c>active</c> allows them; <c>aggressive</c> also clicks destructive-looking controls.</summary>
    public SafetyMode SafetyMode { get; init; } = SafetyMode.Safe;

    /// <summary>Where to write the repro script; default is the user Laws folder's <c>repro</c> subfolder.</summary>
    public string? ReproFolder { get; init; }

    public Action<string, string>? Log { get; init; }
}

/// <summary>One generated action of an explore run.</summary>
public sealed class LawExploreStep
{
    /// <summary><c>click</c>, <c>fill</c>, <c>select</c>, <c>reload</c> or <c>back</c>.</summary>
    public string Kind { get; init; } = "";
    public string? Selector { get; init; }
    public string? Value { get; init; }
    public string Label { get; init; } = "";

    public override string ToString() => Label;

    /// <summary>The step as a script statement. Page-derived text goes through <see cref="ScriptRecorder.Escape"/>.</summary>
    internal string ToCsx() => Kind switch
    {
        "click" => $"await Click({ScriptRecorder.Escape(Selector ?? "")});",
        "fill" => $"await Type({ScriptRecorder.Escape(Selector ?? "")}, {ScriptRecorder.Escape(Value ?? "")});",
        "select" => $"await Select({ScriptRecorder.Escape(Selector ?? "")}, {ScriptRecorder.Escape(Value ?? "")});",
        "reload" => "await Reload();",
        "back" => "await GoBack();",
        _ => "// unknown step"
    };
}

/// <summary>Result of an explore run.</summary>
public sealed class LawExploreReport
{
    public int Seed { get; init; }
    public string StartUrl { get; init; } = "";
    public int StepsRun { get; init; }
    public double DurationSeconds { get; init; }
    public int LawChecks { get; init; }
    public IReadOnlyList<LawExploreStep> Trail { get; init; } = [];

    /// <summary>The first violation; null when every Law held.</summary>
    public LawCheckResult? Violation { get; init; }

    /// <summary>The shortest trail found that still breaks the Law (same as <see cref="Trail"/> when not shrunk; empty when no Law broke).</summary>
    public IReadOnlyList<LawExploreStep> ShrunkTrail { get; init; } = [];

    public int ShrinkReplays { get; init; }
    public string? ReproPath { get; init; }
    public string StopReason { get; init; } = "";

    public bool Passed => Violation == null;

    public string SummaryLine => Violation == null
        ? $"Explore (seed {Seed}): {StepsRun} step(s), {LawChecks} Law check(s), no violation ({StopReason})."
        : $"Explore (seed {Seed}): \"{Violation.Name}\" broke after {Trail.Count} step(s)"
          + (ShrunkTrail.Count < Trail.Count ? $", shrunk {Trail.Count} → {ShrunkTrail.Count}" : "")
          + (ReproPath != null ? $"; repro: {ReproPath}" : "");
}

public sealed partial class LawService
{
    private const int MaxShrinkReplays = 30;

    private static readonly string[] FillPool =
    [
        "test", "", "0", "-1", "1", "999999999", "1.5", "a@b.c", "  padded  ", "Ünïcødé ✓", new string('x', 120)
    ];

    // Identity changes are out of scope (single-identity explore), whatever the safety mode.
    private static readonly Regex IdentityWords = new(
        @"log\s*-?\s*(out|off|in)|sign\s*-?\s*(out|off|in|up)|register|switch\s+(user|account)|impersonat",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex DestructiveWords = new(
        @"\b(delete|remove|destroy|drop|purge|erase|deactivate|close\s+account|unsubscribe|cancel\s+(order|subscription)|pay|purchase|place\s+order|buy\s+now)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>
    /// Explore the current page with seeded random actions (clicks, fills, selects, reload, back) and use the
    /// loaded Laws as oracles after every step: page Laws, response/console Laws on the step's traffic, and
    /// transition Laws whose action or transition matches the step. Stops on the first violation, shrinks the
    /// trail and writes a repro <c>.csx</c>. Uses the current session only (no log-in/out); <c>p.Session</c>
    /// memory is reset at the start and before every replay so the repro behaves like the run.
    /// </summary>
    public async Task<LawExploreReport> ExploreAsync(LawExploreOptions? options = null, CancellationToken ct = default)
    {
        if (_context == null)
            throw new InvalidOperationException("LawService is not wired to a browser context.");
        options ??= new LawExploreOptions();
        var log = options.Log ?? ((_, _) => { });
        var duration = Math.Clamp(options.DurationSeconds, 5, 1800);
        var maxSteps = Math.Clamp(options.MaxSteps, 1, 500);
        var seed = options.Seed ?? Random.Shared.Next(1, 1_000_000);
        var rng = new Random(seed);

        var startUrl = await _context.GetCurrentUrl();
        if (!IsHttpDocumentUrl(startUrl))
            throw new InvalidOperationException("Explore needs an http(s) page; navigate first.");

        var previousGuard = _context.NavigationGuard;
        var appliedScope = false;
        if (!string.IsNullOrWhiteSpace(options.Scope))
        {
            var explicitGuard = new NavigationGuard(options.Scope.Trim());
            if (!explicitGuard.IsAllowed(startUrl))
            {
                var hint = Uri.TryCreate(startUrl, UriKind.Absolute, out var su) ? $" For example: {su.GetLeftPart(UriPartial.Authority)}/*" : "";
                throw new InvalidOperationException(
                    $"Explore scope '{options.Scope.Trim()}' does not include the start page {startUrl}. " +
                    $"Include the scheme, host and port, or leave scope empty to stay on the current site.{hint}");
            }
            _context.NavigationGuard = explicitGuard;
            appliedScope = true;
        }
        else if (_context.NavigationGuard is not { IsRestricted: true }
                 && NavigationGuard.TryBuildTemporaryScopeFromPageUrl(startUrl, out var autoScope))
        {
            _context.NavigationGuard = new NavigationGuard(autoScope);
            appliedScope = true;
        }

        var started = DateTime.UtcNow;
        var trail = new List<LawExploreStep>();
        LawCheckResult? violation = null;
        var checks = 0;
        var stopReason = "step limit";
        var shrunk = new List<LawExploreStep>();
        var replays = 0;
        string? reproPath = null;

        Interlocked.Increment(ref _activeTransitionDepth);
        try
        {
            log($"Explore with Laws — seed {seed}, up to {maxSteps} steps / {duration}s on {startUrl}", "#569CD6");
            ResetMemory();

            var baseline = await CheckStepAsync(null, options.NameFilter, null, null, ct);
            checks += baseline.Checks;
            violation = baseline.Violation;
            if (violation != null)
                stopReason = "violated before any step";

            while (violation == null && trail.Count < maxSteps)
            {
                ct.ThrowIfCancellationRequested();
                if ((DateTime.UtcNow - started).TotalSeconds >= duration)
                {
                    stopReason = "time budget";
                    break;
                }

                                // Back only after the run itself left the start page, so it never walks into older history.
                var canGoBack = !string.Equals(await _context.GetCurrentUrl(), startUrl, StringComparison.Ordinal);
                var step = await PickStepAsync(rng, options.SafetyMode, trail.Count, canGoBack, ct);
                if (step == null)
                {
                    stopReason = "nothing left to try on this page";
                    break;
                }

                trail.Add(step);
                log($"  {trail.Count,3}. {step.Label}", "#DCDCAA");
                var outcome = await RunAndCheckStepAsync(step, options.NameFilter, null, ct);
                checks += outcome.Checks;
                violation = outcome.Violation;

                if (!IsInScope(await _context.GetCurrentUrl()))
                {
                    try
                    {
                        await ReturnToAsync(startUrl);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        log($"Could not return to {startUrl}: {ex.Message}", "#CCA700");
                        stopReason = "could not return to the start page";
                        break;
                    }
                }
            }

            if (violation != null)
            {
                stopReason = "violation";
                log($"Law broken: {violation.Name} — {violation.Detail ?? violation.Message}", "#F44747");
                shrunk = trail.ToList();
                if (options.Shrink && trail.Count > 1)
                {
                    (shrunk, replays) = await ShrinkAsync(startUrl, trail, violation.LawId, ct);
                    log($"Shrunk {trail.Count} step(s) → {shrunk.Count} in {replays} replay(s).", "#569CD6");
                }

                reproPath = await WriteReproAsync(options.ReproFolder, startUrl, seed, shrunk, violation, ct);
                log($"Repro script: {reproPath}", "#569CD6");
                var brokenLawId = violation.LawId;
                var brokenLaw = Registry.All.FirstOrDefault(l => l.Id == brokenLawId);
                if (brokenLaw != null)
                {
                    brokenLaw.LastReproPath = reproPath;
                    brokenLaw.LastReproSteps = shrunk.Select(s => s.Label).Prepend($"Open {startUrl}").ToList();
                }
                ReportResult(violation);
            }
            else
            {
                log($"No Law broke in {trail.Count} step(s) ({stopReason}).", "#4EC9B0");
                if (checks == 0)
                    log("No Law applied to these pages: check the Laws' OnPage patterns, and that their files are ticked in Shadow → Laws.", "#CCA700");
            }

            try
            {
                await ReturnToAsync(startUrl);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log($"Could not return to {startUrl}: {ex.Message}", "#CCA700");
            }
        }
        finally
        {
            Interlocked.Decrement(ref _activeTransitionDepth);
            if (appliedScope)
                _context.NavigationGuard = previousGuard;
        }

        return new LawExploreReport
        {
            Seed = seed,
            StartUrl = startUrl,
            StepsRun = trail.Count,
            DurationSeconds = (DateTime.UtcNow - started).TotalSeconds,
            LawChecks = checks,
            Trail = trail,
            Violation = violation,
            ShrunkTrail = shrunk,
            ShrinkReplays = replays,
            ReproPath = reproPath,
            StopReason = stopReason
        };

        bool IsInScope(string url) =>
            IsHttpDocumentUrl(url) && (_context.NavigationGuard?.IsAllowed(url) ?? true);
    }

    private readonly record struct StepOutcome(LawCheckResult? Violation, int Checks);

    /// <summary>Performs <paramref name="step"/> with transition Laws captured around it, then checks the oracles.</summary>
    private async Task<StepOutcome> RunAndCheckStepAsync(LawExploreStep step, string? nameFilter, string? onlyLawId, CancellationToken ct)
    {
        var ctx = _context!;
        var url = await ctx.GetCurrentUrl();
        var title = await ctx.GetTitle();
        var host = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : "";

        var captures = new List<TransitionCapture>();
        foreach (var law in await TransitionLawsForStepAsync(step, url, host, nameFilter, onlyLawId))
        {
            var c = await Evaluator.CaptureBeforeAsync(law, url, title, this, ct);
            if (c.WhenHeld)
                captures.Add(c);
        }

        var netBefore = ctx.Network.Entries.Count > 0 ? ctx.Network.Entries.Max(e => e.Id) : 0;
        var consoleBefore = ctx.Console.Entries.Count > 0 ? ctx.Console.Entries.Max(e => e.Id) : 0;

        try
        {
            await PerformStepAsync(step, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // A step the page refuses (element gone, navigation blocked) is not a Law verdict.
            TrowserLog.Info($"Explore step skipped ({step.Label}): {ex.Message}");
        }

        return await CheckStepAsync(captures, nameFilter, onlyLawId, (netBefore, consoleBefore), ct);
    }

    private async Task<StepOutcome> CheckStepAsync(
        List<TransitionCapture>? captures,
        string? nameFilter,
        string? onlyLawId,
        (int Net, int Console)? trafficSince,
        CancellationToken ct,
        List<LawCheckResult>? collect = null)
    {
        // collect != null: gather every failure instead of stopping at the first.
        bool Stop(LawCheckResult r)
        {
            if (collect == null)
                return true;
            if (collect.All(c => c.LawId != r.LawId))
                collect.Add(r);
            return false;
        }

        var ctx = _context!;
        var url = await ctx.GetCurrentUrl();
        var title = await ctx.GetTitle();
        var host = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : "";
        var checks = 0;

        if (captures != null)
        {
            foreach (var c in captures)
            {
                var r = await Evaluator.EvaluateTransitionAfterAsync(c, url, title, this, ct);
                checks++;
                if (r.Verdict == LawVerdict.Fail && Stop(r))
                    return new StepOutcome(r, checks);
            }
        }

        if (!IsHttpDocumentUrl(url))
            return new StepOutcome(null, checks);

        var pageLaws = OracleLaws(nameFilter, onlyLawId).Where(l => l.UsesPageFacts && PageLawApplies(l, url, host)).ToList();
        if (pageLaws.Count > 0)
        {
            var prefetched = await Evaluator.PrefetchAsync(pageLaws, url, title, this, ct);
            foreach (var law in pageLaws)
            {
                var r = await Evaluator.EvaluatePageLawAsync(law, url, host, title, this, ct, prefetched);
                checks++;
                if (r.Verdict == LawVerdict.Fail && Stop(r))
                    return new StepOutcome(r, checks);
            }
        }

        if (trafficSince is { } since)
        {
            var responseLaws = OracleLaws(nameFilter, onlyLawId).Where(l => l.Trigger == LawTriggerKind.Response).ToList();
            if (responseLaws.Count > 0)
            {
                foreach (var entry in ctx.Network.Entries.Where(e => e.Id > since.Net).ToList())
                {
                    foreach (var law in responseLaws)
                    {
                        var r = Evaluator.EvaluateResponseLaw(law, url, host, entry);
                        checks++;
                        if (r.Verdict == LawVerdict.Fail && Stop(r))
                            return new StepOutcome(r, checks);
                    }
                }
            }

            var consoleLaws = OracleLaws(nameFilter, onlyLawId).Where(l => l.Trigger == LawTriggerKind.Console).ToList();
            if (consoleLaws.Count > 0)
            {
                foreach (var entry in ctx.Console.Entries.Where(e => e.Id > since.Console).ToList())
                {
                    foreach (var law in consoleLaws)
                    {
                        var r = Evaluator.EvaluateConsoleLaw(law, url, host, entry);
                        checks++;
                        if (r.Verdict == LawVerdict.Fail && Stop(r))
                            return new StepOutcome(r, checks);
                    }
                }
            }
        }

        return new StepOutcome(null, checks);
    }

    /// <summary>
    /// Per-step oracle for other explorers (Monkey Trowser): page Laws on the current page plus response/console
    /// Laws on traffic newer than the given ids. Returns the failures; does not report them to Shadow.
    /// </summary>
    public async Task<IReadOnlyList<LawCheckResult>> CheckStepOracleAsync(int networkSinceId, int consoleSinceId, CancellationToken ct = default)
    {
        if (_context == null)
            return [];
        var failures = new List<LawCheckResult>();
        await CheckStepAsync(null, null, null, (networkSinceId, consoleSinceId), ct, failures);
        return failures;
    }

    /// <summary>Every active Law, including ones declared by the running script (explore is often started from one).</summary>
    private IEnumerable<LawDefinition> OracleLaws(string? nameFilter, string? onlyLawId)
    {
        IEnumerable<LawDefinition> laws = _shadow != null ? QueryForShadow() : Registry.All;
        if (!string.IsNullOrWhiteSpace(nameFilter))
            laws = laws.Where(l => l.Name.Contains(nameFilter, StringComparison.OrdinalIgnoreCase));
        return onlyLawId == null ? laws : laws.Where(l => l.Id == onlyLawId);
    }

    /// <summary>Transition Laws to evaluate around a step: <c>Across(Reload)</c> for reloads; <c>After(action)</c> whose selector covers the step's element.</summary>
    private async Task<List<LawDefinition>> TransitionLawsForStepAsync(
        LawExploreStep step, string url, string host, string? nameFilter, string? onlyLawId)
    {
        var candidates = OracleLaws(nameFilter, onlyLawId)
            .Where(l => TransitionLawApplies(l, url, host))
            .ToList();
        var matched = new List<LawDefinition>();
        foreach (var law in candidates)
        {
            if (step.Kind == "reload" && law.Transition?.Kind == "reload")
            {
                matched.Add(law);
                continue;
            }

            var action = law.TransitionAction;
            if (action == null || step.Selector == null || action.Selector == null)
                continue;
            var sameKind = (action.Kind, step.Kind) is ("click", "click") or ("fill", "fill") or ("select", "select");
            if (!sameKind)
                continue;
            if (string.Equals(action.Selector, step.Selector, StringComparison.Ordinal)
                || await SelectorCoversAsync(step.Selector, action.Selector))
                matched.Add(law);
        }

        return matched;
    }

    private async Task<bool> SelectorCoversAsync(string elementSelector, string lawSelector)
    {
        var js = "(function(){ try { var el = document.querySelector(" + JsonSerializer.Serialize(elementSelector) + ");"
                 + " return el && el.closest(" + JsonSerializer.Serialize(lawSelector) + ") ? 'yes' : 'no'; } catch (e) { return 'no'; } })()";
        var result = await _context!.ExecuteJs(js);
        return UnwrapJsString(result ?? "") == "yes";
    }

    private async Task PerformStepAsync(LawExploreStep step, CancellationToken ct)
    {
        var ctx = _context!;
        switch (step.Kind)
        {
            case "click":
                await ctx.Click(step.Selector!, timeoutMs: 5000);
                break;
            case "fill":
                await ctx.Type(step.Selector!, step.Value ?? "", timeoutMs: 5000);
                break;
            case "select":
                await ctx.Select(step.Selector!, step.Value ?? "", timeoutMs: 5000);
                break;
            case "reload":
                await ctx.Reload();
                break;
            case "back":
                await ctx.GoBack();
                break;
        }

        await Task.Delay(150, ct);
        await ctx.WaitForIdle(quietPeriodMs: 400, timeoutMs: 8000);
    }

    /// <summary>Seeded choice of the next action from what the page offers now.</summary>
    private async Task<LawExploreStep?> PickStepAsync(Random rng, SafetyMode safety, int stepIndex, bool canGoBack, CancellationToken ct)
    {
        List<Dictionary<string, object>> elements;
        try { elements = await _context!.GetInteractiveElements(); }
        catch { elements = []; }
        ct.ThrowIfCancellationRequested();

        // Sort for determinism: same page → same candidate order → same seeded choice.
        var visible = elements
            .Where(e => Prop(e, "visible") == "True" || Prop(e, "visible") == "true")
            .Where(e => Prop(e, "enabled") is not ("False" or "false"))
            .Where(e => !string.IsNullOrEmpty(Prop(e, "selector")))
            .OrderBy(e => Prop(e, "selector"), StringComparer.Ordinal)
            .ToList();

        var clickables = visible.Where(e => IsClickable(e) && AllowedClick(e, safety)).ToList();
        if (!safety.AllowsWriteVerbs() && clickables.Count > 0)
        {
            var submits = await FormSubmittersAsync(clickables.Select(e => Prop(e, "selector")).ToList());
            clickables = clickables.Where(e => !submits.Contains(Prop(e, "selector"))).ToList();
        }

        var inputs = visible.Where(IsFillable).ToList();
        var selects = visible.Where(e => Prop(e, "tag").Equals("select", StringComparison.OrdinalIgnoreCase)).ToList();

        // Weighted: clicks drive state, fills and selects feed it, reload/back probe persistence.
        var roll = rng.Next(100);
        if (roll < 8 && stepIndex > 0)
            return new LawExploreStep { Kind = "reload", Label = "Reload" };
        if (roll < 12 && canGoBack)
            return new LawExploreStep { Kind = "back", Label = "Back" };
        if (roll < 35 && inputs.Count > 0)
        {
            var el = inputs[rng.Next(inputs.Count)];
            var value = FillPool[rng.Next(FillPool.Length)];
            return new LawExploreStep
            {
                Kind = "fill", Selector = Prop(el, "selector"), Value = value,
                Label = $"Fill {Describe(el)} with \"{Shorten(value, 24)}\""
            };
        }

        if (roll < 45 && selects.Count > 0)
        {
            var el = selects[rng.Next(selects.Count)];
            var sel = Prop(el, "selector");
            var value = await PickOptionAsync(sel, rng.Next(1000));
            if (value != null)
                return new LawExploreStep { Kind = "select", Selector = sel, Value = value, Label = $"Select \"{Shorten(value, 24)}\" in {Describe(el)}" };
        }

        if (clickables.Count > 0)
        {
            var el = clickables[rng.Next(clickables.Count)];
            return new LawExploreStep { Kind = "click", Selector = Prop(el, "selector"), Label = $"Click {Describe(el)}" };
        }

        if (inputs.Count > 0)
        {
            var el = inputs[rng.Next(inputs.Count)];
            var value = FillPool[rng.Next(FillPool.Length)];
            return new LawExploreStep { Kind = "fill", Selector = Prop(el, "selector"), Value = value, Label = $"Fill {Describe(el)} with \"{Shorten(value, 24)}\"" };
        }

        return stepIndex > 0 ? new LawExploreStep { Kind = "reload", Label = "Reload" } : null;
    }

    private static bool IsClickable(Dictionary<string, object> e)
    {
        var tag = Prop(e, "tag").ToLowerInvariant();
        var type = Prop(e, "type").ToLowerInvariant();
        return tag is "button" or "a"
               || (tag == "input" && type is "button" or "submit" or "checkbox" or "radio");
    }

    private static bool IsFillable(Dictionary<string, object> e)
    {
        var tag = Prop(e, "tag").ToLowerInvariant();
        var type = Prop(e, "type").ToLowerInvariant();
        return tag == "textarea"
               || (tag == "input" && type is "" or "text" or "email" or "search" or "url" or "tel" or "number");
    }

    internal static bool AllowedClick(Dictionary<string, object> e, SafetyMode safety)
    {
        var text = Prop(e, "label") + " " + Prop(e, "href");
        if (IdentityWords.IsMatch(text))
            return false;
        if (safety != SafetyMode.Aggressive && DestructiveWords.IsMatch(Prop(e, "label")))
            return false;
        var href = Prop(e, "href");
        if (href.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase)
            || href.StartsWith("tel:", StringComparison.OrdinalIgnoreCase)
            || href.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase))
            return false;
        return true;
    }

    private async Task<HashSet<string>> FormSubmittersAsync(List<string> selectors)
    {
        var js = "(function(){ var s = " + JsonSerializer.Serialize(selectors) + "; var out = [];"
                 + " for (var i = 0; i < s.length; i++) { try { var el = document.querySelector(s[i]);"
                 + " if (el && el.form && (el.type === 'submit' || el.type === 'image')) out.push(s[i]); } catch (e) {} }"
                 + " return JSON.stringify(out); })()";
        try
        {
            var raw = UnwrapJsString(await _context!.ExecuteJs(js) ?? "[]");
            return JsonSerializer.Deserialize<List<string>>(raw)?.ToHashSet(StringComparer.Ordinal) ?? [];
        }
        catch
        {
            return [];
        }
    }

    private async Task<string?> PickOptionAsync(string selector, int pick)
    {
        var js = "(function(){ var el = document.querySelector(" + JsonSerializer.Serialize(selector) + ");"
                 + " if (!el || !el.options || el.options.length < 2) return '\\u0000';"
                 + " return el.options[" + pick + " % el.options.length].value; })()";
        var raw = UnwrapJsString(await _context!.ExecuteJs(js) ?? "");
        return raw == "\0" ? null : raw;
    }

    private static string Prop(Dictionary<string, object> e, string key) =>
        e.TryGetValue(key, out var v) && v != null ? v.ToString() ?? "" : "";

    private static string Describe(Dictionary<string, object> e)
    {
        var label = Prop(e, "label");
        var tag = Prop(e, "tag").ToLowerInvariant();
        return string.IsNullOrWhiteSpace(label) ? $"{tag} {Shorten(Prop(e, "selector"), 40)}" : $"{tag} '{Shorten(label, 30)}'";
    }

    private static string Shorten(string s, int max) =>
        s.Length <= max ? s : s[..(max - 1)] + "…";

    /// <summary>Replays <paramref name="steps"/> from the start URL with only the target Law as oracle. Returns the failing prefix length, or -1.</summary>
    private async Task<int> ReplayAsync(string startUrl, IReadOnlyList<LawExploreStep> steps, string lawId, CancellationToken ct)
    {
        ResetMemory();
        // reload: a fresh document even when already on the start URL, so page state never leaks between replays.
        await _context!.Navigate(startUrl, reload: true);
        await _context.WaitForIdle(quietPeriodMs: 400, timeoutMs: 8000);
        if ((await CheckStepAsync(null, null, lawId, null, ct)).Violation != null)
            return 0;
        for (var i = 0; i < steps.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            if ((await RunAndCheckStepAsync(steps[i], null, lawId, ct)).Violation != null)
                return i + 1;
        }

        return -1;
    }

    /// <summary>One-step-removal delta debugging, capped at <see cref="MaxShrinkReplays"/> replays.</summary>
    private async Task<(List<LawExploreStep> Steps, int Replays)> ShrinkAsync(
        string startUrl, List<LawExploreStep> trail, string lawId, CancellationToken ct)
    {
        var current = trail.ToList();
        var replays = 0;

        // Try the halves first: long trails usually carry a short cause.
        if (current.Count >= 4)
        {
            var half = current.Count / 2;
            var secondHalf = current.Skip(half).ToList();
            replays++;
            var hit = await ReplayAsync(startUrl, secondHalf, lawId, ct);
            if (hit >= 0)
                current = secondHalf.Take(hit).ToList();
        }

        var i = 0;
        while (i < current.Count && replays < MaxShrinkReplays)
        {
            var candidate = current.Where((_, j) => j != i).ToList();
            replays++;
            var hit = await ReplayAsync(startUrl, candidate, lawId, ct);
            if (hit >= 0)
                current = candidate.Take(hit).ToList();
            else
                i++;
        }

        return (current, replays);
    }

    private async Task<string> WriteReproAsync(
        string? folder, string startUrl, int seed, IReadOnlyList<LawExploreStep> steps, LawCheckResult violation, CancellationToken ct)
    {
        var dir = string.IsNullOrWhiteSpace(folder) ? Path.Combine(UserLawsFolder, ReproFolderName) : folder;
        Directory.CreateDirectory(dir);
        var safeName = new string(violation.Name.Select(c => char.IsLetterOrDigit(c) ? c : '-').ToArray()).Trim('-');
        if (safeName.Length > 60)
            safeName = safeName[..60];
        if (safeName.Length == 0)
            safeName = "law";
        var path = Path.Combine(dir, $"repro-{safeName}-{DateTime.Now:yyyyMMdd-HHmmss}.csx");
        await File.WriteAllTextAsync(path, BuildReproScript(startUrl, seed, steps, violation), Encoding.UTF8, ct);
        return path;
    }

    internal string BuildReproScript(string startUrl, int seed, IReadOnlyList<LawExploreStep> steps, LawCheckResult violation)
    {
        var law = Registry.All.FirstOrDefault(l => l.Id == violation.LawId);
        var sb = new StringBuilder();
        // Page text can hold anything (including */ or newlines): keep it out of comments, only in escaped literals.
        sb.AppendLine($"// Repro written by Trowser ExploreWithLaws (seed {seed}). Run it to see the Law break again.");
        sb.AppendLine($"var lawName = {ScriptRecorder.Escape(violation.Name)};");
        sb.AppendLine("ResetLawMemory();");
        sb.AppendLine($"await Navigate({ScriptRecorder.Escape(startUrl)}, reload: true);");
        sb.AppendLine("await WaitForIdle(400, 8000);");

        var fromScript = law == null || IsEphemeralScriptSource(law.SourceFile);
        if (fromScript)
            sb.Insert(0, "// The Law was declared in a script: paste its Law(...) declaration here before running.\r\n");
        var allLoaded = fromScript ? "false" : "true";
        var isTransition = law?.Trigger == LawTriggerKind.Transition;
        var replay = isTransition && steps.Count > 0 ? steps.Take(steps.Count - 1) : steps;
        foreach (var step in replay)
        {
            sb.AppendLine(step.ToCsx());
            sb.AppendLine("await WaitForIdle(400, 8000);");
        }

        if (isTransition)
            sb.AppendLine($"await AssertTransitionLaws(lawName, allLoaded: {allLoaded});");
        else if (law?.Trigger is LawTriggerKind.Response or LawTriggerKind.Console)
            sb.AppendLine($"await AssertLaws(lawName, allLoaded: {allLoaded}, includeTraffic: true);");
        else
            sb.AppendLine($"await AssertLaws(lawName, allLoaded: {allLoaded});");
        return sb.ToString();
    }
}
