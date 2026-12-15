using Trowser.Security.ActiveScan;
using AutoScanResult = Trowser.Security.AutoScanPipeline.AutoScanResult;

namespace Trowser.Automation;

/// <summary>
/// Active scan: the engine behind Quicktest "3 Active Scan". A bounded (time + request budget) injection and
/// access-control pass over the best endpoints seen in traffic, with findings split into confirmed
/// vulnerabilities (FAIL) and leads (WARN).
/// </summary>
public partial class AutomationContext
{
    /// <summary>
    /// Run an active scan over endpoints captured in the network log. Sends real attack payloads; checks that
    /// write data run only with <see cref="ActiveScanOptions.AllowWrites"/>. <c>--safe-probes-only</c> forces writes off.
    /// </summary>
    public async Task<AutoScanResult> RunActiveScan(ActiveScanOptions? options = null)
    {
        options ??= new ActiveScanOptions();
        if (App.Api.SafeSecurityProbesOnly || App.Api.SafeMode)
            options.AllowWrites = false;
        var engine = ActiveScanDefaults.ToAutoScanOptions(options);
        return await Security.AutoScanPipeline.RunAsync(this, engine);
    }

    /// <summary>
    /// Accept a finding id from an earlier active scan of this host as a known risk: later scans report it as
    /// info ("accepted") instead of FAIL/WARN. Returns false when the id was never seen on the host.
    /// </summary>
    public async Task<bool> AcceptActiveScanFinding(string id, string? note = null, string? host = null)
    {
        if (string.IsNullOrWhiteSpace(host) && Uri.TryCreate(await GetCurrentUrl(), UriKind.Absolute, out var cur))
            host = cur.Authority;
        return !string.IsNullOrWhiteSpace(host) && ActiveScanMemory.Default.Accept(host, id, note);
    }

    /// <summary>Run an active scan and print the report. Returns the result for <see cref="AssertActiveScan"/>.</summary>
    public async Task<AutoScanResult> PrintActiveScan(ActiveScanOptions? options = null, bool includeDetails = true)
    {
        if (Network.Entries.Count == 0)
        {
            _logColored("No network traffic in the log — browse the app (log in, search, open a few records) first, then re-run.", "#CCA700");
            return new AutoScanResult();
        }

        var result = await RunActiveScan(options);
        PrintActiveScanResult(result, includeDetails);
        return result;
    }

    /// <summary>Print the active-scan report for an existing result.</summary>
    public void PrintActiveScanResult(AutoScanResult result, bool includeDetails = true)
    {
        foreach (var line in ActiveScanReport.Build(result, includeDetails))
        {
            var color = line.Kind switch
            {
                ActiveScanLineKind.Fail => "#F44747",
                ActiveScanLineKind.Lead => "#CCA700",
                ActiveScanLineKind.Pass => "#4EC9B0",
                ActiveScanLineKind.Heading => "#4EC9B0",
                ActiveScanLineKind.Info => "#569CD6",
                ActiveScanLineKind.Dim => "#888888",
                _ => "#CCCCCC"
            };
            _logColored(line.Text, color);
        }
    }

    /// <summary>
    /// FAIL for each confirmed vulnerability (verdict <c>fail</c>), WARN for each lead, PASS when neither.
    /// Informational findings never fail.
    /// </summary>
    public void AssertActiveScan(AutoScanResult result, bool logResults = true)
    {
        var fails = result.Findings.Where(f => f.Verdict == ActiveScanPolicy.VerdictFail).ToList();
        var leads = result.Findings.Where(f => f.Verdict == ActiveScanPolicy.VerdictLead).ToList();

        foreach (var f in fails)
        {
            var msg = $"{f.Title} — {f.Method} {f.Endpoint}";
            if (logResults) Assert.Fail(msg); else Assert.FailQuiet(msg);
        }
        foreach (var f in leads)
        {
            var msg = $"Lead: {f.Title} — {f.Method} {f.Endpoint}";
            if (logResults) Assert.Warn(msg); else Assert.WarnQuiet(msg);
        }
        if (fails.Count == 0 && leads.Count == 0)
        {
            var msg = $"Active scan found nothing ({result.EndpointsScanned} endpoints, {result.ScannersRun.Count} checks"
                + (result.Partial || result.BudgetExhausted ? ", partial" : "") + ")";
            if (logResults) Assert.Pass(msg); else Assert.PassQuiet(msg);
        }
    }
}
