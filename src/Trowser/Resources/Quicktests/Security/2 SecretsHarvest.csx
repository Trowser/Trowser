// @title 2 Secrets Harvest
// @shadow never
// @effects mutates
// Secrets harvest: unified credential/secret scan across JS bundles, cookies, storage,
// network responses, request URLs (JWTs, including OIDC id_token_hint), inline scripts and SSR state,
// visible page text, and source maps. Per-host memory flags new findings and honours triage.
// NOTE: This test fetches external JS scripts for analysis.

var url = await GetCurrentUrl();
var title = await GetTitle();
Log($"Secrets harvest: {title}");
Log($"URL: {url}");
Log("");

Assert.Section("Secrets & Credential Exposure");
var harvest = await RunSecretsHarvest();
var cov = harvest.Coverage;
Log($"Coverage: scripts {cov.ScriptsScanned}/{cov.ScriptsDiscovered} (first-party {cov.FirstPartyScriptsScanned}/{cov.FirstPartyScriptsDiscovered}), " +
    $"inline {cov.InlineScripts}, SSR {cov.SsrBlobs}, responses {cov.ResponsesScanned}, rules {cov.RulesLoaded}");
// WARN lines don't fail the test; they say when a clean result means little.
foreach (var w in cov.Warnings())
    Log($"WARN: {w}");

// Accepted / ignored fingerprints (per-host memory) are listed but not asserted.
var leaks = harvest.GetLeaksByMinSeverity("medium");
if (harvest.MemoryHost != null)
{
    var newLeaks = leaks.Where(f => f.IsNew).ToList();
    Log($"Memory ({harvest.MemoryHost}): {harvest.NewCount} new since last run, {harvest.TriagedCount} accepted/ignored");
    foreach (var f in newLeaks)
        Log($"    NEW [{f.Severity.ToUpper()}] {f.Description} — {f.Location}");
}

if (leaks.Count == 0)
    Assert.Pass($"Secrets harvest: no credential leaks at medium+ ({harvest.LeakCount} leaks, {harvest.ContextCount} context)");
else
{
    Assert.Fail($"Secrets harvest: {leaks.Count} credential leak(s) at medium or above");
    foreach (var f in leaks)
        Log($"    [{f.Severity.ToUpper()}] [{f.Source}] {f.Description} — {f.Location}  fp={f.Fingerprint}");
    Log("    Triage a false positive or known-public key: await SecretsHarvestTriage(\"<fp>\", \"ignored\");");
}
await PrintSecretsHarvestReport(includeDetails: true, result: harvest);
