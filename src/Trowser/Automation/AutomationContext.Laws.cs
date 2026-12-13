using System.IO;
using Trowser.Laws;

namespace Trowser.Automation;

public partial class AutomationContext
{
    public LawService? Laws { get; set; }

    /// <param name="culture">Number format for ambiguous numbers in <c>p.Number</c>/<c>p.Money</c>, e.g. <c>"sv-SE"</c>.</param>
    public void Site(string hostPattern, string? defaultPagePathPattern = null, string? culture = null) =>
        Laws?.Site(hostPattern, defaultPagePathPattern, culture);

    /// <summary>Forget what Laws remembered across pages (<c>p.Session</c>) — start a fresh test session.</summary>
    public void ResetLawMemory()
    {
        if (Laws == null)
            throw new InvalidOperationException("Law service is not available.");
        Laws.ResetMemory();
    }

    public LawBuilder Law(string name)
    {
        if (Laws == null)
            throw new InvalidOperationException("Law service is not available.");
        return Laws.Law(name);
    }

    /// <param name="allLoaded">When true, evaluate every loaded Law (embedded + user files). Default: Laws declared in this Script Console run only.</param>
    /// <param name="includeTraffic">When true, evaluate response/console Laws against the session network and console buffers.</param>
    /// <param name="sourceFile">When set, only Laws from this catalog source (e.g. <c>embedded:GenericWebLaws.csx</c> or a user file path).</param>
    public async Task<LawCheckSummary> CheckLaws(
        string? nameFilter = null,
        bool report = true,
        bool allLoaded = false,
        bool includeTraffic = false,
        string? sourceFile = null)
    {
        if (Laws == null)
            throw new InvalidOperationException("Law service is not available.");
        var scope = allLoaded || !string.IsNullOrWhiteSpace(sourceFile)
            ? LawCheckScope.AllLoaded
            : LawCheckScope.ScriptConsoleDeclared;
        var summary = await Laws.CheckLawsAsync(nameFilter, scope, includeTraffic, sourceFile, ScriptCancellation);
        if (report)
            PrintLawCheckSummary(summary, scope, sourceFile);
        return summary;
    }

    public async Task AssertLaws(string? nameFilter = null, bool allLoaded = false, bool includeTraffic = false)
    {
        if (Laws == null)
            throw new InvalidOperationException("Law service is not available.");
        var summary = await CheckLaws(nameFilter, report: true, allLoaded, includeTraffic);
        LawAssertionException.ThrowIfFailed(summary);
    }

    /// <summary>
    /// Check transition Laws (<c>.Across(Transition...)</c> / <c>.After(LawAction...)</c>) on the current page:
    /// Trowser performs each transition or action, compares before and after, and returns to this page.
    /// </summary>
    /// <param name="transition">Only this transition: <c>reload</c>, <c>back-forward</c>, <c>viewport</c>, <c>offline</c>, <c>double-submit</c>, <c>click</c>, <c>fill</c>, <c>press</c>, <c>select</c>.</param>
    /// <param name="safetyMode"><c>active</c> or <c>aggressive</c> allows transitions that change server state (<c>DoubleSubmit</c>).</param>
    /// <param name="allLoaded">Like <see cref="CheckLaws"/>: false (default) checks Laws declared in this script; true checks every loaded Law.</param>
    public async Task<LawCheckSummary> CheckTransitionLaws(
        string? nameFilter = null,
        string? transition = null,
        string safetyMode = "safe",
        bool report = true,
        bool allLoaded = false)
    {
        if (Laws == null)
            throw new InvalidOperationException("Law service is not available.");
        var scope = allLoaded ? LawCheckScope.AllLoaded : LawCheckScope.ScriptConsoleDeclared;
        var mode = Trowser.Security.Orchestration.SafetyModeExtensions.Parse(safetyMode);
        var summary = await Laws.CheckTransitionLawsAsync(nameFilter, transition, mode, scope, ct: ScriptCancellation);
        if (report)
            PrintLawCheckSummary(summary, scope);
        return summary;
    }

    public async Task AssertTransitionLaws(string? nameFilter = null, string? transition = null, string safetyMode = "safe", bool allLoaded = false)
    {
        var summary = await CheckTransitionLaws(nameFilter, transition, safetyMode, report: true, allLoaded);
        LawAssertionException.ThrowIfFailed(summary);
    }

    /// <summary>The session's Law report: <c>json</c> (default), <c>markdown</c>, <c>html</c> or <c>junit</c>.</summary>
    public string LawsReport(string format = "json")
    {
        if (Laws == null)
            throw new InvalidOperationException("Law service is not available.");
        if (!LawReport.IsKnownFormat(format))
            throw new ArgumentException("format must be json, markdown, html or junit.", nameof(format));
        return Laws.BuildReport().Render(format);
    }

    /// <summary>Writes the session's Law report as JUnit XML (one testsuite per Law, one testcase per page or endpoint).</summary>
    public string WriteLawsJUnit(string path)
    {
        if (Laws == null)
            throw new InvalidOperationException("Law service is not available.");
        if (!Trowser.Api.ExportPathGuard.TryResolve(path, safeMode: false, out var full, out var error))
            throw new ArgumentException(error, nameof(path));
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
        var report = Laws.BuildReport();
        File.WriteAllText(full, report.ToJUnit());
        Log($"{report.SummaryLine} — JUnit written to {full}", report.FailedCount > 0 ? "#F44747" : "#569CD6");
        return full;
    }

    /// <summary>
    /// Explore this page with seeded random actions and every loaded Law as oracle. Stops on the first violation,
    /// shrinks the steps and writes a repro script. Same <paramref name="seed"/> on the same page → same steps.
    /// </summary>
    public async Task<LawExploreReport> ExploreWithLaws(
        int durationSeconds = 60,
        int? seed = null,
        int maxSteps = 40,
        string? nameFilter = null,
        bool shrink = true,
        string safetyMode = "safe",
        string? scope = null)
    {
        if (Laws == null)
            throw new InvalidOperationException("Law service is not available.");
        var report = await Laws.ExploreAsync(new LawExploreOptions
        {
            DurationSeconds = durationSeconds,
            Seed = seed,
            MaxSteps = maxSteps,
            NameFilter = nameFilter,
            Shrink = shrink,
            SafetyMode = Trowser.Security.Orchestration.SafetyModeExtensions.Parse(safetyMode),
            Scope = scope,
            Log = Log
        }, ScriptCancellation);
        Log(report.SummaryLine, report.Passed ? "#4EC9B0" : "#F44747");
        return report;
    }

    public void PrintLawCheckSummary(
        LawCheckSummary summary,
        LawCheckScope scope = LawCheckScope.ScriptConsoleDeclared,
        string? sourceFile = null)
    {
        if (summary.Results.Count == 0)
        {
            var hint = !string.IsNullOrWhiteSpace(sourceFile)
                ? $"Laws: none loaded from {sourceFile} (or none matched the current page/traffic)."
                : scope == LawCheckScope.ScriptConsoleDeclared
                    ? "Laws: none declared in this script (add Law(...) above, or use CheckLaws(allLoaded: true))."
                    : "Laws: no loaded page Laws matched (check name filter or OnPage patterns).";
            Log(hint, "#888888");
            return;
        }

        foreach (var r in summary.Results.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase))
        {
            var color = r.Verdict switch
            {
                LawVerdict.Pass => "#4EC9B0",
                LawVerdict.Fail => "#F44747",
                LawVerdict.Error => "#F44747",
                LawVerdict.NotApplicable => "#888888",
                LawVerdict.SkippedBudget => "#CCA700",
                _ => "#CCCCCC"
            };
            var line = r.Verdict switch
            {
                LawVerdict.Pass => $"[Law PASS] {r.Name}",
                LawVerdict.Fail => $"[Law FAIL] {r.Name}" + (string.IsNullOrEmpty(r.Detail) ? "" : $": {r.Detail}"),
                LawVerdict.NotApplicable => $"[Law N/A] {r.Name}" + (string.IsNullOrEmpty(r.Message) ? "" : $": {r.Message}"),
                LawVerdict.Error => $"[Law ERROR] {r.Name}: {r.Message}",
                LawVerdict.SkippedBudget => $"[Law SKIPPED] {r.Name} (budget)",
                _ => $"[Law] {r.Name}: {r.Verdict}"
            };
            Log(line, color);
        }

        var summaryColor = summary.Failed > 0 || summary.Errors > 0 ? "#F44747" : "#569CD6";
        var scopeText = !string.IsNullOrWhiteSpace(sourceFile)
            ? $"Laws from {sourceFile}"
            : scope == LawCheckScope.ScriptConsoleDeclared ? "Laws declared in this script" : "all loaded Laws";
        Log(
            $"Laws summary ({scopeText}): {summary.Passed} passed, {summary.Failed} failed, {summary.NotApplicable} N/A, {summary.Errors} error(s)",
            summaryColor);
    }

    public Task LoadLaws(string path)
    {
        if (Laws == null)
            throw new InvalidOperationException("Law service is not available.");
        return Laws.LoadLaws(path, ScriptCancellation);
    }

    public IReadOnlyList<LawCheckResult> GetLawResults() =>
        Laws?.LastResults ?? [];

    public Task RunShadowHeavy()
    {
        if (Laws == null)
            throw new InvalidOperationException("Law service is not available.");
        return Laws.RunShadowHeavyAsync(ScriptCancellation);
    }

    /// <summary>After stress tests (monkey / Monkey Trowser), run all loaded Laws and fail on violations.</summary>
    internal async Task AssertLawsAfterStressAsync(string label)
    {
        if (Laws == null)
            return;

        var summary = await Laws.CheckLawsAsync(scope: LawCheckScope.AllLoaded, ct: ScriptCancellation);
        PrintLawCheckSummary(summary, LawCheckScope.AllLoaded);

        LawAssertionException.ThrowIfFailed(summary, label, includeErrors: true);
    }
}
