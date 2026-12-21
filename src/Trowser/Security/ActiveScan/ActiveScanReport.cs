using System.Text;
using Result = Trowser.Security.AutoScanPipeline.AutoScanResult;
using Finding = Trowser.Security.AutoScanPipeline.AutoScanFinding;

namespace Trowser.Security.ActiveScan;

/// <summary>Line kinds for <see cref="ActiveScanReport.Build"/>; the script host maps them to colours.</summary>
public enum ActiveScanLineKind { Text, Dim, Heading, Fail, Lead, Pass, Info }

/// <summary>
/// The tester-facing report for an active scan: verdict, what to fix first, leads to check by hand,
/// what was covered and left out, and how to go deeper. Plain data so it can be unit-tested and reused.
/// </summary>
public static class ActiveScanReport
{
    public sealed record Line(string Text, ActiveScanLineKind Kind = ActiveScanLineKind.Text);

    /// <summary>One-line verdict: FAIL / WARN / PASS with counts.</summary>
    public static string Verdict(Result r)
    {
        if (NothingTested(r))
            return "NOT TESTED — no endpoints were scanned, so this says nothing about the target. Browse the target (or retest with the browser on it) and run again";
        var fails = r.FailCount;
        var leads = r.LeadCount;
        var status = fails > 0 ? "FAIL" : leads > 0 ? "WARN" : "PASS";
        var parts = new List<string>();
        if (fails > 0) parts.Add($"{fails} confirmed vulnerabilit{(fails == 1 ? "y" : "ies")}");
        if (leads > 0) parts.Add($"{leads} lead{(leads == 1 ? "" : "s")} to check");
        if (parts.Count == 0) parts.Add("nothing found in what was tested");
        return $"{status} — {string.Join(", ", parts)}";
    }

    /// <summary>True when the run had no findings and never reached an endpoint: a clean result would be a false PASS.</summary>
    public static bool NothingTested(Result r) =>
        r.Findings.Count == 0 && r.EndpointsScanned == 0
        && !r.EndpointPlan.Any(e => e.Selected) && (r.Gate == null || r.Gate.Requests == 0);

    public static List<Line> Build(Result r, bool details = true)
    {
        var lines = new List<Line>();
        var fails = r.Findings.Where(f => f.Verdict == ActiveScanPolicy.VerdictFail).ToList();
        var leads = r.Findings.Where(f => f.Verdict == ActiveScanPolicy.VerdictLead).ToList();
        var infos = r.Findings.Where(f => f.Verdict is not (ActiveScanPolicy.VerdictFail or ActiveScanPolicy.VerdictLead)).ToList();

        lines.Add(new($"=== Active Scan ({r.ScanDepth}, {r.ElapsedMs / 1000.0:F0}s) ===", ActiveScanLineKind.Heading));
        lines.Add(new(Verdict(r), fails.Count > 0 ? ActiveScanLineKind.Fail
            : leads.Count > 0 || NothingTested(r) ? ActiveScanLineKind.Lead : ActiveScanLineKind.Pass));
        var selected = r.EndpointPlan.Count(e => e.Selected);
        var endpoints = r.EndpointPlan.Count > 0
            ? $"{selected} of {r.EndpointPlan.Count} endpoints"
            : r.Gate is { EndpointsTested: > 0 } tg ? $"{tg.EndpointsTested} endpoints" : $"{r.EndpointsScanned} probe targets";
        var requests = r.Gate is { } g
            ? g.MaxRequests > 0 ? $", {g.Requests}/{g.MaxRequests} requests" : $", {g.Requests} requests"
            : "";
        lines.Add(new($"Tested {endpoints} with {r.ScannersRun.Count} checks{requests}.", ActiveScanLineKind.Dim));
        if (!string.IsNullOrEmpty(r.Fingerprint))
            lines.Add(new($"Fingerprint: {r.Fingerprint}", ActiveScanLineKind.Dim));
        if (details && r.ScannerCosts.Count > 0)
        {
            lines.Add(new($"  {"check",-22} {"requests",8} {"ms",8} {"findings",8}  typical/worst", ActiveScanLineKind.Dim));
            foreach (var c in ActiveScanCheckCosts.PerCheck(r))
            {
                var req = c.Requests is { } rq ? rq.ToString() : "-";
                var declared = c.Declared is { } d ? $"{d.Typical}/{d.Worst}" + (c.OverWorst ? "  over worst case" : "") : "";
                lines.Add(new($"  {c.Check,-22} {req,8} {c.ElapsedMs,8} {c.Findings,8}  {declared}".TrimEnd(),
                    c.OverWorst ? ActiveScanLineKind.Lead : ActiveScanLineKind.Dim));
            }
        }
        if (r.BudgetExhausted || r.Partial)
            lines.Add(new("Partial: the budget ran out before every check finished (see NOT TESTED under Coverage).", ActiveScanLineKind.Lead));
        foreach (var note in r.AgentNotes.Where(n => n.StartsWith("Retest:", StringComparison.Ordinal)))
            lines.Add(new(note, ActiveScanLineKind.Lead));
        if (r.Since is { PreviousRuns: > 0 } since)
        {
            lines.Add(new($"Since last run: {since.NewIds.Count} new, {since.Fixed.Count} fixed, {since.AcceptedIds.Count} accepted.", ActiveScanLineKind.Info));
            foreach (var e in since.Fixed)
                lines.Add(new($"  FIXED  {e.Title} — {e.Method} {e.Endpoint}  ({e.Scanner}, {e.Id})", ActiveScanLineKind.Pass));
            if (since.NewIds.Count > 0)
                lines.Add(new($"  NEW    {string.Join(", ", since.NewIds)}", ActiveScanLineKind.Dim));
        }
        if (fails.Count > 0)
        {
            lines.Add(new(""));
            lines.Add(new("--- Fix first ---", ActiveScanLineKind.Heading));
            foreach (var f in fails) AddFinding(lines, f, ActiveScanLineKind.Fail, details);
        }

        if (leads.Count > 0)
        {
            lines.Add(new(""));
            lines.Add(new("--- Leads (not proven — check by hand) ---", ActiveScanLineKind.Heading));
            foreach (var f in leads) AddFinding(lines, f, ActiveScanLineKind.Lead, details);
        }

        if (infos.Count > 0 && details)
        {
            lines.Add(new(""));
            lines.Add(new("--- Notes ---", ActiveScanLineKind.Heading));
            foreach (var f in infos)
                lines.Add(new($"  [{f.Scanner}] {f.Title} — {f.Method} {f.Endpoint}", ActiveScanLineKind.Info));
        }

        lines.Add(new(""));
        lines.Add(new("--- Coverage ---", ActiveScanLineKind.Heading));
        if (r.EndpointPlan.Count > 0)
        {
            foreach (var e in r.EndpointPlan.Where(e => e.Selected))
                lines.Add(new($"  tested   {e.Methods} {e.Endpoint}" + (e.Reasons.Count > 0 ? $"  ({string.Join(", ", e.Reasons)})" : ""), ActiveScanLineKind.Dim));
            var left = r.EndpointPlan.Where(e => !e.Selected).ToList();
            foreach (var group in left.GroupBy(e => e.SkipReason ?? "not selected"))
            {
                var sample = string.Join(", ", group.Take(3).Select(e => e.Endpoint));
                var more = group.Count() > 3 ? $" (+{group.Count() - 3} more)" : "";
                lines.Add(new($"  left out {group.Count()} — {group.Key}: {sample}{more}", ActiveScanLineKind.Dim));
            }
        }
        lines.Add(new($"  checks run: {(r.ScannersRun.Count > 0 ? string.Join(", ", r.ScannersRun) : "none")}", ActiveScanLineKind.Dim));
        var budgetMissed = r.ScannersSkipped
            .Where(s => s.EndsWith(" (budget)", StringComparison.Ordinal) || s.EndsWith(" (cut short by budget)", StringComparison.Ordinal))
            .ToList();
        if (budgetMissed.Count > 0)
            lines.Add(new($"  NOT TESTED (budget ran out): {string.Join(", ", budgetMissed.Select(s => s.Replace(" (budget)", "").Replace(" (cut short by budget)", " (partly)")))}", ActiveScanLineKind.Lead));
        var otherSkipped = r.ScannersSkipped.Except(budgetMissed).ToList();
        if (otherSkipped.Count > 0 && details)
            lines.Add(new($"  checks not run: {string.Join(", ", otherSkipped)}", ActiveScanLineKind.Dim));
        var unfired = r.Triggers.Where(t => !t.Fired).ToList();
        if (unfired.Count > 0)
            lines.Add(new($"  no trigger in traffic: {string.Join("; ", unfired.Select(t => $"{t.Check} (needs {t.Signal})"))}", ActiveScanLineKind.Dim));
        if (details)
            lines.Add(new($"  not attempted by design: {string.Join("; ", ActiveScanIntakeChecks.NotAttempted.Select(n => $"{n.Check} ({n.Instead})"))}", ActiveScanLineKind.Dim));
        if (r.Gate is { } gs)
        {
            var sb = new StringBuilder($"  traffic: {gs.Requests} probe requests");
            if (gs.P95LatencyMs is { } p95) sb.Append($", p95 {p95} ms");
            if (gs.Timeouts > 0) sb.Append($", {gs.Timeouts} timeouts");
            if (gs.RateLimited > 0) sb.Append($", {gs.RateLimited}× rate-limited (backed off {gs.BackoffMs / 1000.0:F0}s)");
            if (gs.WafBlocks > 0) sb.Append($", {gs.WafBlocks} WAF blocks");
            lines.Add(new(sb.ToString(), ActiveScanLineKind.Dim));
            if (gs.GentleMode)
                lines.Add(new($"  slowed down: {gs.GentleReason}", ActiveScanLineKind.Lead));
            foreach (var (ep, why) in gs.SkippedEndpoints)
                lines.Add(new($"  stopped probing {ep}: {why}", ActiveScanLineKind.Lead));
        }
        foreach (var e in r.Errors)
            lines.Add(new($"  ! {e}", ActiveScanLineKind.Lead));

        lines.Add(new(""));
        lines.Add(new("--- Go deeper ---", ActiveScanLineKind.Heading));
        if (r.BudgetExhausted || r.Partial)
            lines.Add(new("  Raise MaxSeconds / MaxRequests, or set Depth = \"thorough\", for more coverage.", ActiveScanLineKind.Dim));
        if (r.EndpointPlan.Any(e => !e.Selected))
            lines.Add(new("  Narrow Scope (e.g. \"/api/*\") or raise MaxEndpoints to test what was left out.", ActiveScanLineKind.Dim));
        lines.Add(new("  Writes were " + (r.ScannersRun.Any(s => ActiveScanDefaults.WriteChecks.Keys.Any(k => s.StartsWith(k, StringComparison.OrdinalIgnoreCase))) ? "on." : "off: AllowWrites = true adds stored XSS/SSTI, mass assignment and admin-function checks (test systems only)."), ActiveScanLineKind.Dim));
        lines.Add(new("  Specialized quicktests go deep on one class (Security > Specialized).", ActiveScanLineKind.Dim));
        return lines;
    }

    private static void AddFinding(List<Line> lines, Finding f, ActiveScanLineKind kind, bool details)
    {
        lines.Add(new($"  [{f.Severity.ToUpperInvariant()}] {f.Title}", kind));
        lines.Add(new($"      {f.Method} {f.Endpoint}  ({f.Scanner}, {f.Confidence}{(string.IsNullOrEmpty(f.Id) ? "" : ", " + f.Id)})", ActiveScanLineKind.Dim));
        if (!string.IsNullOrWhiteSpace(f.Why)) lines.Add(new($"      Why: {f.Why}"));
        if (details && !string.IsNullOrWhiteSpace(f.Evidence)) lines.Add(new($"      Evidence: {Truncate(f.Evidence, 300)}", ActiveScanLineKind.Dim));
        if (!string.IsNullOrWhiteSpace(f.Fix)) lines.Add(new($"      Fix: {f.Fix}"));
        if (!string.IsNullOrWhiteSpace(f.Next)) lines.Add(new($"      Check: {f.Next}"));
        if (details && !string.IsNullOrWhiteSpace(f.Repro)) lines.Add(new($"      Repro: {f.Repro}", ActiveScanLineKind.Dim));
    }

    private static string Truncate(string s, int max)
    {
        s = s.Replace("\r", " ").Replace("\n", " ");
        return s.Length <= max ? s : s[..max] + "…";
    }
}
