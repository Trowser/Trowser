using System.Diagnostics;
using System.IO;
using Trowser.Security.Orchestration;
using Trowser.Security.Overview;

namespace Trowser.Automation;

/// <summary>
/// Security overview: the engine behind Quicktest "1 Security Scan", <c>POST /api/security</c> and
/// <c>browser_security</c>. Answers "are there obvious security problems on this site?" with judged
/// FAIL / WARN / INFO findings, per-section NOT TESTED reasons, and per-host memory.
/// </summary>
public partial class AutomationContext
{
    /// <summary>
    /// Run the security overview on the current page. Default safety mode <c>safe</c> sends only GET, HEAD,
    /// OPTIONS and TRACE requests without bodies. The CLI <c>--safe-probes-only</c> / <c>--safe</c> ceilings apply.
    /// </summary>
    public async Task<SecurityOverviewResult> RunSecurityOverview(SecurityOverviewOptions? options = null)
    {
        options ??= new SecurityOverviewOptions();
        if ((App.Api.SafeSecurityProbesOnly || App.Api.SafeMode) && options.SafetyMode > SafetyMode.Safe)
            options.SafetyMode = SafetyMode.Safe;

        var sw = Stopwatch.StartNew();
        var url = await GetCurrentUrl();
        if (string.IsNullOrEmpty(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            throw new InvalidOperationException("Security overview: navigate to the site (http or https) first.");

        var result = new SecurityOverviewResult
        {
            Url = url,
            Host = Security.SecurityHostScope.ResolveScopeHost(null, url)?.ToLowerInvariant() ?? uri.Host.ToLowerInvariant(),
            SafetyMode = options.SafetyMode.ToLabel()
        };
        var run = new OverviewRun
        {
            Options = options,
            Result = result,
            Url = url,
            Uri = uri,
            Deadline = DateTime.UtcNow.AddSeconds(Math.Clamp(options.MaxSeconds, 10, 1800))
        };
        await PrepareSecurityOverviewRun(run);

        // Page sections run one after another (they script the page, and Clickjacking reuses Headers' result);
        // the network-bound sections run beside them, each with its own probes behind the run's gate.
        var planned = OverviewSections.All.Where(options.Runs).ToList();
        var done = new Dictionary<string, SecurityOverviewSection>(StringComparer.OrdinalIgnoreCase);
        async Task PageGroup()
        {
            foreach (var id in planned.Where(id => !OverviewSections.Network.Contains(id)))
                done[id] = await RunSecurityOverviewSectionTimed(id, run);
        }
        var network = planned.Where(OverviewSections.Network.Contains)
            .Select(async id => (Id: id, Section: await RunSecurityOverviewSectionTimed(id, run))).ToList();
        await PageGroup();
        foreach (var (id, sec) in await Task.WhenAll(network)) done[id] = sec;
        result.Sections.AddRange(planned.Select(id => done[id]));

        result.ElapsedMs = (int)sw.ElapsedMilliseconds;
        result.Requests = run.Requests;
        if (run.BudgetSkipped > 0)
            result.Warnings.Add($"Request budget ({options.MaxRequests}) reached: {run.BudgetSkipped} check(s) skipped. Raise maxRequests for full coverage.");
        if (options.UseMemory)
        {
            try
            {
                var tested = result.Sections.Where(s => s.Verdict != OverviewVerdict.NotTested).Select(s => s.Id).ToList();
                var applied = SecurityOverviewMemory.Default.Apply(result.Host, result.AllFindings.ToList(), tested, result.ElapsedMs);
                result.PreviousRuns = applied.PreviousRuns;
                result.FixedSinceLastRun = applied.Fixed;
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
            {
                result.Warnings.Add("Per-host memory not used: " + ex.Message);
            }
        }

        foreach (var f in result.AllFindings.Where(f => f.IsSuppressed && f.Verdict != OverviewVerdict.Info))
        {
            f.OriginalVerdict = f.Verdict;
            f.Verdict = OverviewVerdict.Info;
        }
        foreach (var sec in result.Sections.Where(s => s.Verdict != OverviewVerdict.NotTested))
        {
            sec.Verdict = SecurityOverviewPolicy.SectionVerdict(sec.Findings);
            sec.Reason ??= sec.Findings.Count == 0 ? "nothing found" : null;
        }

        BuildSecurityOverviewGuidance(run);
        return result;
    }

    /// <summary>Grace after the deadline for a section to finish with partial coverage before it is cut off.</summary>
    private const int OverviewSectionGraceMs = 5_000;

    private async Task<SecurityOverviewSection> RunSecurityOverviewSectionTimed(string id, OverviewRun run)
    {
        var options = run.Options;
        SecurityOverviewSection NotTested(string reason, int elapsedMs = 0) => new()
        {
            Id = id, Title = OverviewSections.Title(id), Verdict = OverviewVerdict.NotTested, Reason = reason, ElapsedMs = elapsedMs
        };
        if (run.RemainingMs <= 0)
            return NotTested($"time budget ({options.MaxSeconds} s) ran out before it started; raise maxSeconds");

        var sec = new SecurityOverviewSection { Id = id, Title = OverviewSections.Title(id) };
        var ssw = Stopwatch.StartNew();
        var work = RunSecurityOverviewSectionGuarded(id, run, sec);
        if (await Task.WhenAny(work, Task.Delay(run.RemainingMs + OverviewSectionGraceMs)) != work)
        {
            // The late result is dropped: the returned section is a fresh object the task cannot change.
            _ = work.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
            return NotTested($"still running when the time budget ({options.MaxSeconds} s) ran out; raise maxSeconds",
                (int)ssw.ElapsedMilliseconds);
        }
        var reason = await work;
        sec.ElapsedMs = (int)ssw.ElapsedMilliseconds;
        foreach (var f in sec.Findings)
            SecurityOverviewPolicy.ApplyVerdict(f, options.MinSeverity, options.MinConfidence);
        if (reason != null)
        {
            sec.Verdict = OverviewVerdict.NotTested;
            sec.Reason = reason;
        }
        return sec;
    }

    private async Task<string?> RunSecurityOverviewSectionGuarded(string id, OverviewRun run, SecurityOverviewSection sec)
    {
        try
        {
            return await RunSecurityOverviewSection(id, run, sec);
        }
        catch (OperationCanceledException) when (ScriptCancellation.IsCancellationRequested || OperationCancellation.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return "error: " + ex.Message;
        }
    }

    private static void BuildSecurityOverviewGuidance(OverviewRun run)
    {
        var r = run.Result;
        var next = r.NextQuicktests;
        if (r.LoggedIn)
            next.Add("4 Total Logout Test — does logout really end the session on the server?");
        else
            next.Add("Log in and re-run 1 Security Scan — session, cookie and cache checks need a logged-in user.");
        next.Add("3 Active Scan — injection (SQL, XSS, command) on the forms and APIs you visited.");
        if (r.LoggedIn)
            next.Add("4 Bola Across Sessions — can one user read another user's data?");
        if (run.SeenTraffic.Contains("graphql")) next.Add("3 Graphql Analysis — GraphQL traffic seen.");
        if (run.SeenTraffic.Contains("oauth")) next.Add("3 OAuth OIDC From Network — OAuth/OIDC traffic seen.");
        if (run.SeenTraffic.Contains("saml")) next.Add("3 Saml From Network — SAML traffic seen.");
        if (run.SeenTraffic.Contains("openapi") || r.AllFindings.Any(f => f.Category == "exposed-openapi"))
            next.Add("3 Swaggering — API description found; test every operation.");
        if (r.AuthMechanism.Contains("bearer") || r.AllFindings.Any(f => f.Category.StartsWith("jwt-", StringComparison.Ordinal)))
            next.Add("2 Jwt Testing — JWTs in use; test signature, alg and expiry handling.");
        if (r.AllFindings.Any(f => f.Category.StartsWith("cache-", StringComparison.Ordinal)))
            next.Add("3 Cache Probe — caching of private data.");
        if (r.AllFindings.Any(f => f.Category == "dom-leads"))
            next.Add("3 Dom Flows — check whether input reaches the risky DOM patterns.");

        r.NotCovered.AddRange(
        [
            "Injection (SQL, XSS, command, template) → 3 Active Scan",
            "Access control between users and roles → 4 Bola Across Sessions, A01 Access Control",
            "Logout and session end → 4 Total Logout Test",
            "CSRF on state-changing requests → A01 Access Control",
            "Business logic (prices, workflows, limits) → manual testing"
        ]);
    }

    /// <summary>Run the overview and print it; returns the result (pass it to <see cref="AssertSecurityOverview"/>).</summary>
    public async Task<SecurityOverviewResult> PrintSecurityOverview(SecurityOverviewOptions? options = null, bool includeInfo = false)
    {
        var r = await RunSecurityOverview(options);
        PrintSecurityOverviewResult(r, includeInfo);
        return r;
    }

    /// <summary>Print an overview result: verdict, fix-first list, section table, details, next steps.</summary>
    public void PrintSecurityOverviewResult(SecurityOverviewResult r, bool includeInfo = false)
    {
        const string red = "#F44747", yellow = "#CCA700", green = "#4EC9B0", blue = "#569CD6", grey = "#CCCCCC", dim = "#888888";
        _logColored($"Security overview — {r.Host} — {(r.LoggedIn ? $"logged in ({r.AuthMechanism})" : "not logged in")} — {r.SafetyMode} mode — {r.ElapsedMs / 1000.0:0.0} s, {r.Requests} probe request(s)", blue);
        if (r.TechStack.Count > 0) _logColored("Stack: " + string.Join(", ", r.TechStack), dim);
        foreach (var w in r.Warnings) _logColored("Note: " + w, yellow);

        foreach (var s in r.Sections)
        {
            var shown = s.Findings.Where(f => includeInfo || f.Verdict != OverviewVerdict.Info).ToList();
            if (shown.Count == 0 && s.Notes.Count == 0) continue;
            _log("");
            _logColored($"── {s.Title} ──", blue);
            foreach (var f in shown
                         .OrderByDescending(f => OverviewVerdict.Rank(f.Verdict))
                         .ThenByDescending(f => SecurityOverviewPolicy.SeverityRank(f.Severity)))
            {
                var color = f.Verdict switch { OverviewVerdict.Fail => red, OverviewVerdict.Warn => yellow, _ => grey };
                var tags = (f.IsNew ? " (new)" : "") + (f.IsSuppressed ? $" ({f.Triage})" : "");
                _logColored($"  [{f.Verdict.ToUpperInvariant()}] {f.Title}{tags}", color);
                if (!string.IsNullOrEmpty(f.Endpoint)) _logColored($"      Where: {f.Endpoint}", dim);
                if (!string.IsNullOrEmpty(f.Evidence)) _logColored($"      Seen:  {f.Evidence}", dim);
                if (!string.IsNullOrEmpty(f.Why)) _logColored($"      Why:   {f.Why}", grey);
                if (!string.IsNullOrEmpty(f.Fix)) _logColored($"      Fix:   {f.Fix}", grey);
                if (!string.IsNullOrEmpty(f.Next)) _logColored($"      Next:  {f.Next}", blue);
                _logColored($"      Id:    {f.Fingerprint}  ({f.Severity}, {f.Confidence})", dim);
            }
            var hiddenInfo = s.Findings.Count - shown.Count;
            if (hiddenInfo > 0) _logColored($"  ({hiddenInfo} info item(s) hidden; PrintSecurityOverviewResult(r, includeInfo: true) shows them)", dim);
            foreach (var n in s.Notes) _logColored($"  · {n}", dim);
        }

        if (r.FixedSinceLastRun.Count > 0)
        {
            _log("");
            _logColored("Fixed since last run:", green);
            foreach (var f in r.FixedSinceLastRun) _logColored($"  ✓ {f.Title}", green);
        }

        _log("");
        _logColored("Not covered by this scan:", blue);
        foreach (var n in r.NotCovered) _logColored($"  · {n}", grey);
        _logColored("Next quicktests:", blue);
        foreach (var n in r.NextQuicktests) _logColored($"  → {n}", grey);
        if (r.FailCount + r.WarnCount > 0)
            _logColored("Accept or ignore a finding: SecurityOverviewTriage(\"<Id>\", \"accepted\" | \"ignored\", \"why\").", dim);

        _log("");
        var counts = $"{r.FailCount} FAIL, {r.WarnCount} WARN, {r.InfoCount} info, {r.NotTestedCount} section(s) not tested";
        if (r.PreviousRuns > 0) counts += $", {r.NewCount} new since last run";
        if (r.SuppressedCount > 0) counts += $", {r.SuppressedCount} accepted/ignored";
        _logColored(counts, r.FailCount > 0 ? red : r.WarnCount > 0 ? yellow : green);

        var top = r.TopFindings(5);
        if (top.Count > 0)
        {
            _log("");
            _logColored("Fix first:", r.FailCount > 0 ? red : yellow);
            var i = 0;
            foreach (var f in top)
                _logColored($"  {++i}. [{f.Verdict.ToUpperInvariant()}] {f.Title}{(f.IsNew ? " (new)" : "")}", f.Verdict == OverviewVerdict.Fail ? red : yellow);
        }

        _log("");
        _logColored("Sections:", blue);
        foreach (var s in r.Sections)
        {
            var label = s.Verdict switch
            {
                OverviewVerdict.Fail => "FAIL",
                OverviewVerdict.Warn => "WARN",
                OverviewVerdict.NotTested => "NOT TESTED",
                _ => "PASS"
            };
            var color = s.Verdict switch
            {
                OverviewVerdict.Fail => red,
                OverviewVerdict.Warn => yellow,
                OverviewVerdict.NotTested => dim,
                _ => green
            };
            var detail = s.Verdict == OverviewVerdict.NotTested
                ? s.Reason + (s.Findings.Any(f => f.Verdict is OverviewVerdict.Fail or OverviewVerdict.Warn)
                    ? $" — but {s.Findings.Count(f => f.Verdict is OverviewVerdict.Fail or OverviewVerdict.Warn)} issue(s) found, see above"
                    : "")
                : $"{s.Findings.Count(f => f.Verdict == OverviewVerdict.Fail)} fail, {s.Findings.Count(f => f.Verdict == OverviewVerdict.Warn)} warn, {s.Findings.Count(f => f.Verdict == OverviewVerdict.Info)} info";
            var time = s.ElapsedMs > 0 ? $"{s.ElapsedMs / 1000.0,5:0.0} s" : "       ";
            _logColored($"  {label,-10} {s.Title,-38} {time}  {detail}", color);
        }
    }

    /// <summary>
    /// Record the overview in the test results: one section per overview section, <c>Assert.Fail</c> per FAIL,
    /// <c>Assert.Warn</c> per WARN and per NOT TESTED section, <c>Assert.Pass</c> for clean sections.
    /// </summary>
    /// <param name="logResults">When false, only updates the test summary (use after <see cref="PrintSecurityOverviewResult"/>).</param>
    public void AssertSecurityOverview(SecurityOverviewResult r, bool logResults = true)
    {
        foreach (var s in r.Sections)
        {
            if (logResults) Assert.Section(s.Title);
            foreach (var f in s.Findings.Where(f => f.Verdict == OverviewVerdict.Fail))
            {
                var details = $"{f.Evidence} — {f.Fix} [{f.Fingerprint}]";
                if (logResults) Assert.Fail(f.Title, details);
                else Assert.FailQuiet(f.Title, details);
            }
            foreach (var f in s.Findings.Where(f => f.Verdict == OverviewVerdict.Warn))
            {
                var details = $"{f.Evidence} — {f.Fix} [{f.Fingerprint}]";
                if (logResults) Assert.Warn(f.Title, details);
                else Assert.WarnQuiet(f.Title, details);
            }
            if (s.Verdict == OverviewVerdict.NotTested)
            {
                if (logResults) Assert.Warn($"Not tested: {s.Reason}");
                else Assert.WarnQuiet($"Not tested: {s.Reason}");
            }
            else if (s.Verdict is not (OverviewVerdict.Fail or OverviewVerdict.Warn))
            {
                var msg = s.Findings.Count == 0 ? "No issues found" : $"No issues ({s.Findings.Count} info item(s))";
                if (logResults) Assert.Pass(msg);
                else Assert.PassQuiet(msg);
            }
        }
    }

    /// <summary>
    /// Set the triage state of an overview finding in local per-host memory (no request to the target).
    /// <c>accepted</c> or <c>ignored</c> turns the finding into info on later runs; <c>open</c> undoes it.
    /// </summary>
    public async Task<SecurityOverviewMemory.Entry> SecurityOverviewTriage(
        string fingerprint, string state, string? note = null, string? host = null)
    {
        var h = await ResolveSecretsHarvestHost(host);
        var entry = SecurityOverviewMemory.Default.Triage(h, fingerprint, state, note);
        _log($"Security overview triage: {entry.Fingerprint} -> {entry.State} ({h})");
        return entry;
    }

    /// <summary>Per-host security overview memory (fingerprints, titles, triage states).</summary>
    public async Task<SecurityOverviewMemory.HostMemory> GetSecurityOverviewMemory(string? host = null) =>
        SecurityOverviewMemory.Default.Load(await ResolveSecretsHarvestHost(host));

    /// <summary>Delete the per-host security overview memory. Returns false when there was none.</summary>
    public async Task<bool> ClearSecurityOverviewMemory(string? host = null) =>
        SecurityOverviewMemory.Default.Clear(await ResolveSecretsHarvestHost(host));
}
