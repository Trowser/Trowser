using System.Text.Json;
using Trowser.Security.Orchestration;

namespace Trowser.Laws;

public sealed partial class LawService
{
    /// <summary>Guards passive <c>__trowser_law_before</c> messages; the arm script keeps it in a closure.</summary>
    public string PassiveToken { get; } = Guid.NewGuid().ToString("N");

    /// <summary>Above zero while Trowser itself performs a transition (checks, explore): passive messages are ignored then.</summary>
    private int _activeTransitionDepth;

    private const int MaxPassiveMessageChars = 2_000_000;

    /// <summary>
    /// Checks transition Laws that apply to the current page by performing their transition or action:
    /// read "before" facts, act, wait for the page to settle, read "after" facts, restore (viewport, network).
    /// Laws sharing a transition share one run of it. The page is returned to its start URL between groups.
    /// </summary>
    /// <param name="transitionFilter">Only this transition: <c>reload</c>, <c>back-forward</c>, <c>viewport</c>, <c>offline</c>, <c>double-submit</c>, or an action kind (<c>click</c>, …).</param>
    /// <param name="safetyMode">Transitions that change server state (<c>DoubleSubmit</c>) need <see cref="SafetyMode.Active"/>.</param>
    public async Task<LawCheckSummary> CheckTransitionLawsAsync(
        string? nameFilter = null,
        string? transitionFilter = null,
        SafetyMode safetyMode = SafetyMode.Safe,
        LawCheckScope scope = LawCheckScope.AllLoaded,
        string? sourceFile = null,
        CancellationToken ct = default)
    {
        if (_context == null)
            throw new InvalidOperationException("LawService is not wired to a browser context.");

        var startUrl = await _context.GetCurrentUrl();
        var host = Uri.TryCreate(startUrl, UriKind.Absolute, out var uri) ? uri.Host : "";

        var laws = SelectLawsForCheck(scope, sourceFile, nameFilter)
            .Where(l => l.Trigger == LawTriggerKind.Transition)
            .Where(l => TransitionMatchesFilter(l, transitionFilter))
            .ToList();

        var results = new List<LawCheckResult>();
        foreach (var law in laws.Where(l => !TransitionLawApplies(l, startUrl, host)))
            results.Add(Evaluator.RecordTransitionNotApplicable(law, startUrl,
                LawPathMatch.HostMatches(law.SiteFilter, host) ? "Path pattern" : "Site filter"));

        var groups = laws
            .Where(l => TransitionLawApplies(l, startUrl, host))
            .GroupBy(TransitionGroupKey)
            .OrderBy(g => GroupOrder(g.First()))
            .ToList();

        Interlocked.Increment(ref _activeTransitionDepth);
        try
        {
            foreach (var group in groups)
            {
                ct.ThrowIfCancellationRequested();
                await ReturnToAsync(startUrl);
                results.AddRange(await RunTransitionGroupAsync(group.ToList(), safetyMode, ct));
            }

            if (groups.Count > 0)
                await ReturnToAsync(startUrl);
        }
        finally
        {
            Interlocked.Decrement(ref _activeTransitionDepth);
        }

        results = results.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
        _lastResults.Clear();
        _lastResults.AddRange(results);
        foreach (var r in results)
            ReportResult(r);
        return new LawCheckSummary { Results = results };
    }

    /// <summary>Runs one transition (shared by every Law in <paramref name="group"/>) and evaluates them all.</summary>
    internal async Task<List<LawCheckResult>> RunTransitionGroupAsync(
        IReadOnlyList<LawDefinition> group,
        SafetyMode safetyMode,
        CancellationToken ct)
    {
        var results = new List<LawCheckResult>();
        var url = await _context!.GetCurrentUrl();
        var title = await _context.GetTitle();
        var first = group[0];

        if (first.Transition?.Mutates == true && !safetyMode.AllowsWriteVerbs())
        {
            foreach (var law in group)
                results.Add(Evaluator.RecordTransitionNotApplicable(law, url,
                    $"{first.TransitionLabel} changes server state; run with safetyMode \"active\""));
            return results;
        }

        var captures = new List<TransitionCapture>();
        foreach (var law in group)
            captures.Add(await Evaluator.CaptureBeforeAsync(law, url, title, this, ct));

        if (captures.All(c => !c.WhenHeld))
        {
            foreach (var c in captures)
                results.Add(Evaluator.RecordTransitionNotApplicable(c.Law, url, c.SkipReason ?? "When guard"));
            return results;
        }

        Func<Task>? restore = null;
        try
        {
            restore = await PerformTransitionAsync(first, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            if (restore != null)
                await SafeRestoreAsync(restore);
            foreach (var c in captures)
                results.Add(Evaluator.RecordTransitionError(c.Law, url, $"{first.TransitionLabel} failed: {ex.Message}"));
            return results;
        }

        try
        {
            var afterUrl = await _context.GetCurrentUrl();
            var afterTitle = await _context.GetTitle();
            foreach (var c in captures)
                results.Add(await Evaluator.EvaluateTransitionAfterAsync(c, afterUrl, afterTitle, this, ct));
        }
        finally
        {
            if (restore != null)
                await SafeRestoreAsync(restore);
        }

        return results;
    }

    /// <summary>Performs the transition or action of <paramref name="law"/>; returns how to undo lasting side effects, if any.</summary>
    private async Task<Func<Task>?> PerformTransitionAsync(LawDefinition law, CancellationToken ct)
    {
        var ctx = _context!;
        Func<Task>? restore = null;
        if (law.Transition is { } t)
        {
            switch (t.Kind)
            {
                case "reload":
                    await ctx.Reload();
                    break;
                case "back-forward":
                    await ctx.GoBack();
                    await ctx.WaitForIdle(quietPeriodMs: 300, timeoutMs: 8000);
                    await ctx.GoForward();
                    break;
                case "viewport":
                    restore = () => ctx.ResetViewport();
                    await ctx.SetViewport(t.Width, t.Height);
                    break;
                case "offline":
                    await ctx.SetNetworkThrottle(0, 0, 0, offline: true);
                    try
                    {
                        await Task.Delay(t.DurationMs, ct);
                    }
                    finally
                    {
                        await ctx.ClearNetworkThrottle();
                    }
                    break;
                case "double-submit":
                    var result = await ctx.ExecuteJs(
                        "(function(){ var el = document.querySelector(" + JsonSerializer.Serialize(t.Selector) + ");"
                        + " if (!el) return 'missing'; el.click(); el.click(); return 'ok'; })()");
                    if (UnwrapJsString(result ?? "") != "ok")
                        throw new InvalidOperationException($"No element matches {t.Selector}");
                    break;
                default:
                    throw new InvalidOperationException($"Unknown transition {t.Kind}");
            }
        }
        else if (law.TransitionAction is { } a)
        {
            switch (a.Kind)
            {
                case "click":
                    await ctx.Click(a.Selector!);
                    break;
                case "fill":
                    await ctx.Type(a.Selector!, a.Value ?? "");
                    break;
                case "press":
                    await ctx.PressKey(a.Key!, a.Selector);
                    break;
                case "select":
                    await ctx.Select(a.Selector!, a.Value ?? "");
                    break;
                default:
                    throw new InvalidOperationException($"Unknown action {a.Kind}");
            }
        }

        await Task.Delay(150, ct);
        await ctx.WaitForIdle(quietPeriodMs: 400, timeoutMs: 8000);
        return restore;
    }

    private static async Task SafeRestoreAsync(Func<Task> restore)
    {
        try { await restore(); }
        catch (Exception ex) { TrowserLog.Warn($"Restoring after a Law transition failed: {ex.Message}"); }
    }

    private async Task ReturnToAsync(string url)
    {
        var current = await _context!.GetCurrentUrl();
        if (string.Equals(current, url, StringComparison.Ordinal))
            return;
        await _context.Navigate(url);
        await _context.WaitForIdle(quietPeriodMs: 400, timeoutMs: 8000);
    }

    internal static bool TransitionLawApplies(LawDefinition law, string pageUrl, string pageHost) =>
        law.Trigger == LawTriggerKind.Transition
        && LawPathMatch.HostMatches(law.SiteFilter, pageHost)
        && LawPathMatch.PagePathMatches(law.TriggerPattern, pageUrl);

    internal static string TransitionGroupKey(LawDefinition law) =>
        law.Transition != null
            ? "t:" + law.Transition.Label
            : $"a:{law.TransitionAction!.Kind}\0{law.TransitionAction.Selector}\0{law.TransitionAction.Key}\0{law.TransitionAction.Value}";

    /// <summary>Non-mutating transitions first, then tester actions (they may navigate), then state-changing transitions.</summary>
    private static int GroupOrder(LawDefinition law) =>
        law.Transition is { Mutates: true } ? 2 : law.Transition != null ? 0 : 1;

    internal static bool TransitionMatchesFilter(LawDefinition law, string? filter)
    {
        if (string.IsNullOrWhiteSpace(filter))
            return true;
        var f = filter.Trim();
        var colon = f.IndexOf(':');
        var kind = colon < 0 ? f : f[..colon];
        return string.Equals(law.Transition?.Kind, kind, StringComparison.OrdinalIgnoreCase)
               || string.Equals(law.TransitionAction?.Kind, kind, StringComparison.OrdinalIgnoreCase)
               || string.Equals(law.TransitionLabel, f, StringComparison.OrdinalIgnoreCase);
    }

    // ---- Passive: the tester performs the action ----

    /// <summary>
    /// After a navigation, installs listeners for every passive <c>After(LawAction...)</c> Law on this site. When the
    /// tester clicks / presses / changes a watched element, the page reads the Law's "before" facts in the event's
    /// capture phase (before the page's own handlers run) and posts them; see <see cref="OnPassiveBeforeAsync"/>.
    /// </summary>
    public async Task ArmPassiveTransitionLawsAsync(CancellationToken ct = default)
    {
        if (_context == null || _shadow == null || !_shadow.Config.LawsEnabled || !_shadow.Config.PassiveTransitionLaws)
            return;

        var url = await _context.GetCurrentUrl();
        if (!IsHttpDocumentUrl(url))
            return;
        var host = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : "";
        var title = await _context.GetTitle();

        // Path patterns are re-checked per message so SPA route changes keep working without re-arming.
        var arms = new List<Dictionary<string, object?>>();
        foreach (var l in PassiveLawsForHost(host))
        {
            arms.Add(new Dictionary<string, object?>
            {
                ["id"] = l.Id,
                ["kind"] = l.TransitionAction!.Kind,
                ["selector"] = l.TransitionAction.Selector,
                ["key"] = l.TransitionAction.Key,
                ["reqs"] = FactRequests(await Evaluator.CollectBeforeKeysAsync(l, url, title))
            });
        }
        ct.ThrowIfCancellationRequested();

        await _context.ExecuteJs(BuildPassiveArmScript(arms, PassiveToken));
    }

    // Laws declared by a running script count too, until the script ends.
    private IEnumerable<LawDefinition> PassiveLawsForHost(string host) =>
        QueryForShadow(LawTriggerKind.Transition)
            .Where(l => l.Passive && l.TransitionAction != null)
            .Where(l => LawPathMatch.HostMatches(l.SiteFilter, host));

    internal static string BuildPassiveArmScript(IReadOnlyList<Dictionary<string, object?>> arms, string token) =>
        "(function(){\n"
        + "var F = " + FactsJsFunction + ";\n"
        + "var arms = " + JsonSerializer.Serialize(arms) + ";\n"
        + "var token = " + JsonSerializer.Serialize(token) + ";\n"
        + """
          var S = Symbol.for('trowser.lawArm');
          if (window[S]) { try { window[S].abort(); } catch (e) {} }
          if (!arms.length || !window.chrome || !window.chrome.webview) { window[S] = null; return 'none'; }
          var ac = new AbortController();
          window[S] = ac;
          var opt = { capture: true, signal: ac.signal };
          function hit(e, sel) {
            var path = e.composedPath ? e.composedPath() : [e.target];
            for (var i = 0; i < path.length; i++) {
              var el = path[i];
              try { if (el && el.nodeType === 1 && el.matches(sel)) return true; } catch (x) { return false; }
            }
            return false;
          }
          function post(a, facts) {
            try {
              window.chrome.webview.postMessage({ type: '__trowser_law_before', token: token, lawId: a.id,
                url: location.href, title: document.title, facts: facts });
            } catch (x) {}
          }
          var early = {};
          document.addEventListener('click', function (e) {
            for (var i = 0; i < arms.length; i++) {
              var a = arms[i];
              if (a.kind === 'click' && hit(e, a.selector)) post(a, F(a.reqs));
            }
          }, opt);
          document.addEventListener('keydown', function (e) {
            for (var i = 0; i < arms.length; i++) {
              var a = arms[i];
              if (a.kind === 'press' && e.key === a.key && (!a.selector || hit(e, a.selector))) post(a, F(a.reqs));
            }
          }, opt);
          document.addEventListener('focusin', function (e) {
            for (var i = 0; i < arms.length; i++) {
              var a = arms[i];
              if ((a.kind === 'fill' || a.kind === 'select') && hit(e, a.selector)) early[i] = F(a.reqs);
            }
          }, opt);
          document.addEventListener('change', function (e) {
            for (var i = 0; i < arms.length; i++) {
              var a = arms[i];
              if ((a.kind === 'fill' || a.kind === 'select') && hit(e, a.selector)) {
                var f = early[i] || F(a.reqs);
                delete early[i];
                post(a, f);
              }
            }
          }, opt);
          return 'armed:' + arms.length;
          })()
          """;

    /// <summary>
    /// Handles a <c>__trowser_law_before</c> message (already token-checked by the caller): the tester just started a
    /// watched action. Waits for the page to settle, reads the "after" facts and reports the verdict like any Law.
    /// The facts come from the page and are untrusted; they only feed Law predicates and evidence text.
    /// </summary>
    public async Task OnPassiveBeforeAsync(JsonElement message, CancellationToken ct = default)
    {
        if (_context == null || _shadow == null || !_shadow.Config.LawsEnabled || !_shadow.Config.PassiveTransitionLaws)
            return;
        if (Volatile.Read(ref _activeTransitionDepth) > 0)
            return;
        if (message.GetRawText().Length > MaxPassiveMessageChars)
            return;

        var lawId = message.TryGetProperty("lawId", out var idProp) && idProp.ValueKind == JsonValueKind.String ? idProp.GetString() : null;
        var url = message.TryGetProperty("url", out var urlProp) && urlProp.ValueKind == JsonValueKind.String ? urlProp.GetString() ?? "" : "";
        var title = message.TryGetProperty("title", out var tProp) && tProp.ValueKind == JsonValueKind.String ? tProp.GetString() ?? "" : "";
        if (lawId == null || !IsHttpDocumentUrl(url))
            return;

        var law = QueryForShadow(LawTriggerKind.Transition).FirstOrDefault(l => l.Id == lawId);
        if (law == null || !law.Passive || law.TransitionAction == null)
            return;
        var host = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : "";
        if (!TransitionLawApplies(law, url, host))
            return;

        var facts = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (message.TryGetProperty("facts", out var factsProp) && factsProp.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in factsProp.EnumerateObject())
                facts[p.Name] = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString() : p.Value.GetRawText();
        }

        var capture = Evaluator.CaptureFromSnapshot(law, url, title, facts);
        try
        {
            await Task.Delay(150, ct);
            await _context.WaitForIdle(quietPeriodMs: 400, timeoutMs: 8000);
            if (Volatile.Read(ref _activeTransitionDepth) > 0)
                return;
            var afterUrl = await _context.GetCurrentUrl();
            var afterTitle = await _context.GetTitle();
            var result = await Evaluator.EvaluateTransitionAfterAsync(capture, afterUrl, afterTitle, this, ct);
            ReportResult(result);
            PassiveTransitionChecked?.Invoke(result);
        }
        catch (OperationCanceledException)
        {
            /* superseded */
        }
        catch (Exception ex)
        {
            TrowserLog.Warn($"Passive transition Law {law.Name} failed: {ex.Message}");
        }
    }

    /// <summary>Raised after a passive transition Law was evaluated (status bar, tests).</summary>
    public event Action<LawCheckResult>? PassiveTransitionChecked;
}
