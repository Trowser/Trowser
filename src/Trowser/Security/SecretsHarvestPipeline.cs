using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Trowser.Automation;

// ReSharper disable MemberCanBePrivate.Global

namespace Trowser.Security;

/// <summary>
/// Unified secret/credential harvesting across all browser sources:
/// JS bundles, cookies, storage, network responses, request URLs, page text, and source maps.
/// </summary>
public static class SecretsHarvestPipeline
{
    public sealed class HarvestOptions
    {
        public bool IncludeJsBundles { get; set; } = true;
        public bool IncludeCookiesAndStorage { get; set; } = true;
        public bool IncludeNetworkResponses { get; set; } = true;
        public bool IncludePageText { get; set; } = true;
        public bool IncludeSourceMaps { get; set; } = true;
        /// <summary>Max external scripts scanned (first-party first). Inline scripts and SSR blobs are not counted.</summary>
        public int MaxJsScripts { get; set; } = 150;
        public int MaxNetworkResponses { get; set; } = 100;
        /// <summary>Max bytes read per JS bundle (default 1MB; js-audit alone defaults to 512KB).</summary>
        public int MaxBytesPerFile { get; set; } = 1_048_576;
        public int TimeoutMs { get; set; } = 30000;
        public bool IncludeHtmlComments { get; set; } = true;

        /// <summary>When set, network scans only include entries for this host (see <see cref="SecurityHostScope.MatchesHostFilter"/>).</summary>
        public string? ScopeHost { get; set; }

        /// <summary>When true (default), network response/header scans skip hosts outside <see cref="ScopeHost"/>.</summary>
        public bool LimitNetworkToScopeHost { get; set; } = true;

        /// <summary>
        /// When true, scan known library/analytics scripts and report generic and public-key hits from third-party
        /// sources. Anchored secret rules run on every source either way.
        /// </summary>
        public bool IncludeThirdParty { get; set; }

        /// <summary>Hosts (and their subdomains) whose scripts are never fetched or scanned.</summary>
        public List<string>? SkipHosts { get; set; }

        /// <summary>Script fetching stops at this budget; the result reports <c>coverage.budgetExhausted</c>.</summary>
        public int TimeBudgetMs { get; set; } = 15000;

        /// <summary><c>session</c> (default): scripts from the whole network log plus the DOM. <c>page</c>: DOM only.</summary>
        public string Scope { get; set; } = "session";

        /// <summary>Read and update per-host memory (triage states, new-since-last-run). Default true.</summary>
        public bool UseMemory { get; set; } = true;
    }

    public sealed class SecretFinding
    {
        public string Source { get; set; } = "";
        public string Category { get; set; } = "";
        /// <summary><c>leak</c> = credential exposure; <c>context</c> = expected session/debug surface (still reported).</summary>
        public string Role { get; set; } = "leak";
        public string Severity { get; set; } = "info";
        public string Location { get; set; } = "";
        public string Description { get; set; } = "";
        public string? Snippet { get; set; }

        /// <summary>Rule-pack id (<c>stripe-secret-key</c>, <c>generic-api-key</c>, …) when a rule produced the finding.</summary>
        public string? RuleId { get; set; }

        /// <summary>What to do with this kind of value (rotate, check restrictions, …).</summary>
        public string? Hint { get; set; }

        /// <summary>JSON path or nearest key / assignment target of the value.</summary>
        public string? KeyPath { get; set; }

        /// <summary>Stable id for triage: hash of the value, or of category + location + description when there is no value.</summary>
        public string Fingerprint =>
            ValueFingerprint ?? SecretsHarvestValueGates.FingerprintValue($"{Category}|{Location}|{Description}") ?? "";

        /// <summary>Not seen on this host in an earlier run (requires memory).</summary>
        public bool IsNew { get; set; }

        /// <summary>Triage state from per-host memory: <c>open</c>, <c>accepted</c>, or <c>ignored</c>.</summary>
        public string? Triage { get; set; }

        [JsonIgnore]
        internal string? ValueFingerprint { get; set; }

        internal SecretFinding Clone() => (SecretFinding)MemberwiseClone();

        internal bool IsSuppressedByTriage =>
            Triage is SecretsHarvestMemory.StateAccepted or SecretsHarvestMemory.StateIgnored;
    }

    public sealed class HarvestCoverage
    {
        public int ScriptsDiscovered { get; set; }
        public int ScriptsScanned { get; set; }
        public int FirstPartyScriptsDiscovered { get; set; }
        public int FirstPartyScriptsScanned { get; set; }
        public int ScriptsSkippedThirdParty { get; set; }
        public int ScriptsSkippedHosts { get; set; }
        public int ScriptsSkippedCap { get; set; }
        public int ScriptsFromCapture { get; set; }
        public int ScriptsRefetched { get; set; }
        public int ScriptsFromCache { get; set; }
        public int ScriptsFetchFailed { get; set; }
        public int InlineScripts { get; set; }
        public int SsrBlobs { get; set; }
        public int ResponsesScanned { get; set; }
        public int ResponsesTruncated { get; set; }
        public int BudgetMs { get; set; }
        public bool BudgetExhausted { get; set; }
        public int? PageStatus { get; set; }
        public bool PageLooksLikeError { get; set; }
        public string? PageErrorReason { get; set; }
        public int RulesLoaded { get; set; }
        public int UserRulesLoaded { get; set; }
        public List<string> UserRuleErrors { get; set; } = [];
        public string? RulesVersion { get; set; }

        /// <summary>Human-readable warnings for an honest "clean" result (error page, budget, low coverage).</summary>
        public List<string> Warnings()
        {
            var w = new List<string>();
            if (PageLooksLikeError)
                w.Add($"Page looks like an error page ({PageErrorReason ?? "error"}); a clean result means little.");
            if (BudgetExhausted)
                w.Add($"Time budget ({BudgetMs} ms) ran out before every script was fetched.");
            if (FirstPartyScriptsDiscovered > 0 && FirstPartyScriptsScanned * 2 < FirstPartyScriptsDiscovered)
                w.Add($"Only {FirstPartyScriptsScanned} of {FirstPartyScriptsDiscovered} first-party scripts were scanned.");
            if (UserRuleErrors.Count > 0)
                w.Add($"{UserRuleErrors.Count} user rule error(s): {string.Join("; ", UserRuleErrors.Take(3))}");
            return w;
        }
    }

    public sealed class HarvestResult
    {
        public DateTime Timestamp { get; set; } = DateTime.UtcNow;
        public string Url { get; set; } = "";
        public int TotalFindings { get; set; }
        public List<SecretFinding> Findings { get; set; } = [];
        public HarvestSummary Summary { get; set; } = new();
        public List<string> SourcesScanned { get; set; } = [];
        public List<string> Errors { get; set; } = [];
        public List<string> Warnings { get; set; } = [];
        public int ElapsedMs { get; set; }

        public HarvestCoverage Coverage { get; set; } = new();

        /// <summary>Findings whose fingerprint is <c>accepted</c> or <c>ignored</c> in host memory (still listed, not asserted).</summary>
        public int TriagedCount { get; set; }

        /// <summary>Findings not seen on this host in an earlier run.</summary>
        public int NewCount { get; set; }

        /// <summary>Host whose memory was read and updated, when memory was used.</summary>
        public string? MemoryHost { get; set; }

        /// <summary>Findings removed by hard suppress, per-URL comment caps, and similar noise filters.</summary>
        public int FilteredNoise { get; set; }

        public bool IsClean => TotalFindings == 0;

        public int LeakCount { get; set; }

        public int ContextCount { get; set; }

        public bool IsLeakFree(string? minSeverity = null) =>
            GetLeaksByMinSeverity(minSeverity ?? "info").Count == 0;

        public List<SecretFinding> GetByMinSeverity(string minSeverity)
        {
            var minRank = SeverityRankStatic(minSeverity);
            return Findings.Where(f => SeverityRankStatic(f.Severity) >= minRank).ToList();
        }

        public List<SecretFinding> GetLeaksByMinSeverity(string minSeverity)
        {
            var minRank = SeverityRankStatic(minSeverity);
            return Findings.Where(f => f.Role == "leak" && !f.IsSuppressedByTriage
                                       && SeverityRankStatic(f.Severity) >= minRank).ToList();
        }

        private static int SeverityRankStatic(string s) => s switch
        {
            "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => 0
        };

        public string Format(bool includeDetails = true)
        {
            var sb = new StringBuilder();
            sb.AppendLine("=== Secrets Harvest Results ===");
            sb.AppendLine($"URL: {Url}");
            sb.AppendLine($"Time: {Timestamp:yyyy-MM-dd HH:mm:ss} UTC");
            sb.AppendLine($"Sources scanned: {string.Join(", ", SourcesScanned)}");
            sb.AppendLine($"Total findings: {TotalFindings}");

            if (TotalFindings > 0)
            {
                sb.Append($"  Critical: {Summary.Critical}, High: {Summary.High}, ");
                sb.AppendLine($"Medium: {Summary.Medium}, Low: {Summary.Low}, Info: {Summary.Info}");

                if (Summary.BySource.Count > 0)
                    sb.AppendLine($"  By source: {string.Join(", ", Summary.BySource.Select(kv => $"{kv.Key}: {kv.Value}"))}");
                if (Summary.ByCategory.Count > 0)
                    sb.AppendLine($"  By category: {string.Join(", ", Summary.ByCategory.Select(kv => $"{kv.Key}: {kv.Value}"))}");
            }

            sb.AppendLine($"Elapsed: {ElapsedMs}ms");
            var c = Coverage;
            sb.AppendLine($"Coverage: scripts {c.ScriptsScanned}/{c.ScriptsDiscovered} " +
                          $"(first-party {c.FirstPartyScriptsScanned}/{c.FirstPartyScriptsDiscovered}, " +
                          $"skipped third-party {c.ScriptsSkippedThirdParty}, from capture {c.ScriptsFromCapture}, refetched {c.ScriptsRefetched}), " +
                          $"inline {c.InlineScripts}, SSR blobs {c.SsrBlobs}, responses {c.ResponsesScanned}, " +
                          $"rules {c.RulesLoaded} ({c.UserRulesLoaded} user)");
            if (MemoryHost != null)
                sb.AppendLine($"Memory ({MemoryHost}): {NewCount} new since last run, {TriagedCount} accepted/ignored");
            foreach (var w in c.Warnings())
                sb.AppendLine($"WARN: {w}");

            if (Errors.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("--- Errors ---");
                foreach (var err in Errors)
                    sb.AppendLine($"  ! {err}");
            }

            if (includeDetails && Findings.Count > 0)
            {
                sb.AppendLine();
                AppendFindingSection(sb, Findings.Where(f => f.Role == "leak"), "Credential leaks");
                var context = Findings.Where(f => f.Role == "context").ToList();
                if (context.Count > 0)
                    AppendFindingSection(sb, context, "Exposure context");
            }
            else if (Findings.Count == 0)
            {
                sb.AppendLine();
                sb.AppendLine("No secrets or credentials found — all sources clean.");
            }

            return sb.ToString().TrimEnd();
        }

        private static void AppendFindingSection(StringBuilder sb, IEnumerable<SecretFinding> findings, string title)
        {
            var list = findings.ToList();
            if (list.Count == 0) return;
            sb.AppendLine(new string('─', 80));
            sb.AppendLine($"--- {title} ({list.Count}) ---");
            foreach (var f in list)
            {
                sb.AppendLine();
                var flags = (f.IsNew ? " [NEW]" : "") + (f.IsSuppressedByTriage ? $" [{f.Triage!.ToUpper()}]" : "");
                sb.AppendLine($"[{f.Severity.ToUpper()}] [{f.Source}] {f.Description}{flags}");
                sb.AppendLine($"  Category: {f.Category}" + (f.RuleId != null ? $"  Rule: {f.RuleId}" : ""));
                sb.AppendLine($"  Location: {f.Location}");
                if (!string.IsNullOrEmpty(f.KeyPath))
                    sb.AppendLine($"  Key: {f.KeyPath}");
                if (!string.IsNullOrEmpty(f.Snippet))
                    sb.AppendLine($"  Snippet: {f.Snippet}");
                if (!string.IsNullOrEmpty(f.Hint))
                    sb.AppendLine($"  Hint: {f.Hint}");
                sb.AppendLine($"  Fingerprint: {f.Fingerprint}");
            }
        }
    }

    public sealed class HarvestSummary
    {
        public int Critical { get; set; }
        public int High { get; set; }
        public int Medium { get; set; }
        public int Low { get; set; }
        public int Info { get; set; }
        public Dictionary<string, int> BySource { get; set; } = new();
        public Dictionary<string, int> ByCategory { get; set; } = new();
    }

    private static readonly Regex JwtPattern = new(
        @"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*",
        RegexOptions.Compiled, TimeSpan.FromSeconds(2));

    private static readonly Regex BearerPattern = new(
        @"(?i)bearer\s+([A-Za-z0-9_\-.+/=]{20,})",
        RegexOptions.Compiled, TimeSpan.FromSeconds(2));

    private static readonly Regex PrivateKeyPattern = new(
        @"-----BEGIN\s+(RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex EmailPasswordCombo = new(
        @"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[""',\s:]+[""']?(?:password|passwd|pwd|pass)[""']?\s*[=:]\s*[""']([^""']{2,100})[""']",
        RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(2));

    private static readonly Regex EmailAddress = new(
        @"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(2));

    private static readonly Regex CreditCardCandidate = new(
        @"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
        RegexOptions.Compiled, TimeSpan.FromSeconds(2));

    private static readonly Regex HtmlComment = new(
        @"<!--([\s\S]*?)-->",
        RegexOptions.Compiled, TimeSpan.FromSeconds(3));

    /// <summary>Retina filenames like <c>hero@2x.png</c> match the email regex (@2x as faux domain).</summary>
    internal static bool IsRetinaAssetEmailFalsePositive(string match) =>
        SecretsHarvestHeuristics.IsRetinaAssetEmailFalsePositive(match);

    internal enum TextScanMode
    {
        Full,
        /// <summary>JS bundles: assignments from js-audit; generic regex only on anchored formats.</summary>
        AnchoredOnly,
        /// <summary>Network bodies: skip password combos covered by DetectCredentialExposure.</summary>
        NetworkBody,
        /// <summary>JavaScript: candidates are quoted string literals only (identifiers and concatenations are never values).</summary>
        Script,
        /// <summary>SSR state / JSON config blobs: candidates are JSON leaves with their key path.</summary>
        Json
    }

    public static string NormalizeScope(string? scope) =>
        string.Equals(scope?.Trim(), "page", StringComparison.OrdinalIgnoreCase) ? "page" : "session";

    /// <summary>JSON shape shared by REST, MCP, and audit consumers.</summary>
    public static object ToApiPayload(HarvestResult result, bool passiveOnly) => new
    {
        timestamp = result.Timestamp,
        url = result.Url,
        totalFindings = result.TotalFindings,
        leakCount = result.LeakCount,
        contextCount = result.ContextCount,
        isLeakFree = result.IsLeakFree(),
        newCount = result.NewCount,
        triagedCount = result.TriagedCount,
        memoryHost = result.MemoryHost,
        filteredNoise = result.FilteredNoise,
        warnings = result.Warnings,
        coverage = result.Coverage,
        findings = result.Findings.Select(f => new
        {
            f.Source,
            f.Category,
            f.Role,
            f.Severity,
            f.Location,
            f.Description,
            f.Snippet,
            f.RuleId,
            f.KeyPath,
            f.Hint,
            f.Fingerprint,
            f.IsNew,
            f.Triage
        }).ToList(),
        summary = new
        {
            result.Summary.Critical,
            result.Summary.High,
            result.Summary.Medium,
            result.Summary.Low,
            result.Summary.Info,
            bySource = result.Summary.BySource,
            byCategory = result.Summary.ByCategory
        },
        sourcesScanned = result.SourcesScanned,
        passiveOnly,
        errors = result.Errors,
        elapsedMs = result.ElapsedMs
    };

    public static async Task<HarvestResult> RunAsync(
        AutomationContext ctx,
        HarvestOptions options,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var result = new HarvestResult();
        var budgetMs = Math.Clamp(options.TimeBudgetMs, 1_000, 600_000);
        var deadline = DateTime.UtcNow.AddMilliseconds(budgetMs);
        result.Coverage.BudgetMs = budgetMs;

        var pack = SecretsRulePack.Current;
        result.Coverage.RulesLoaded = pack.Rules.Count;
        result.Coverage.UserRulesLoaded = pack.UserCount;
        result.Coverage.UserRuleErrors = pack.Errors.ToList();
        result.Coverage.RulesVersion = pack.Version;

        try { result.Url = await ctx.GetCurrentUrl(); } catch { }
        var scopeHost = SecurityHostScope.ResolveScopeHost(options.ScopeHost, result.Url);

        if (IsErrorInterstitialUrl(result.Url))
        {
            result.Coverage.PageLooksLikeError = true;
            result.Coverage.PageErrorReason = "browser error interstitial";
            result.Errors.Add(
                "The current document is a browser error page (navigation failed). Secrets harvest was not run.");
            result.ElapsedMs = (int)sw.ElapsedMilliseconds;
            return result;
        }

        SecretsHarvestScriptCollector.PageProbe? probe = null;
        try { probe = await SecretsHarvestScriptCollector.ProbePageAsync(ctx); }
        catch (Exception ex) { result.Errors.Add($"page-probe: {ex.Message}"); }
        AssessPageHealth(ctx, result, probe);

        if (options.IncludeJsBundles)
        {
            ct.ThrowIfCancellationRequested();
            await ScanJsBundles(ctx, options, result, probe, scopeHost, deadline, ct);
        }

        if (options.IncludeCookiesAndStorage)
        {
            ct.ThrowIfCancellationRequested();
            await ScanCookiesAndStorage(ctx, result, ct);
        }

        if (options.IncludeNetworkResponses)
        {
            ct.ThrowIfCancellationRequested();
            ScanNetworkResponses(ctx, options, result, scopeHost);
        }

        if (options.IncludePageText)
        {
            ct.ThrowIfCancellationRequested();
            await ScanPageText(ctx, result, ct);
        }

        if (options.IncludeHtmlComments)
        {
            ct.ThrowIfCancellationRequested();
            await ScanHtmlComments(ctx, result, ct);
        }

        if (options.IncludeSourceMaps)
        {
            ct.ThrowIfCancellationRequested();
            await ScanSourceMaps(ctx, result, options, ct);
        }

        CalibrateFindings(result, scopeHost);
        CapCommentBlockFindings(result, maxPerLocation: 3);
        DeduplicateFindings(result);

        if (options.UseMemory && SecretsHarvestMemory.IsValidHost(scopeHost))
        {
            try
            {
                result.TriagedCount = SecretsHarvestMemory.Default.Apply(scopeHost!, result.Findings);
                result.NewCount = result.Findings.Count(f => f.IsNew);
                result.MemoryHost = scopeHost!.ToLowerInvariant();
            }
            catch (Exception ex)
            {
                result.Errors.Add($"memory: {ex.Message}");
            }
        }

        result.Findings = result.Findings
            .OrderByDescending(f => f.Role == "leak" ? 1 : 0)
            .ThenByDescending(f => SeverityRank(f.Severity))
            .ThenBy(f => f.Source)
            .ToList();

        result.TotalFindings = result.Findings.Count;
        result.LeakCount = result.Findings.Count(f => f.Role == "leak");
        result.ContextCount = result.Findings.Count(f => f.Role == "context");
        result.Summary = BuildSummary(result.Findings);
        result.ElapsedMs = (int)sw.ElapsedMilliseconds;
        foreach (var w in result.Coverage.Warnings())
            if (!result.Warnings.Contains(w)) result.Warnings.Add(w);

        return result;
    }

    private static readonly Regex ErrorTitle = new(
        @"(?i)\b(?:application error|internal server error|bad gateway|service unavailable|gateway time-?out|not found|page not found|access denied|forbidden|error\s*[45]\d\d|[45]\d\d\b)",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static void AssessPageHealth(AutomationContext ctx, HarvestResult result, SecretsHarvestScriptCollector.PageProbe? probe)
    {
        var cov = result.Coverage;
        try
        {
            var page = StripUrlFragment(result.Url);
            var doc = ctx.Network.Entries
                .Where(e => e.ResourceType.Equals("Document", StringComparison.OrdinalIgnoreCase)
                            && StripUrlFragment(e.Url).Equals(page, StringComparison.Ordinal))
                .OrderByDescending(e => e.Timestamp)
                .FirstOrDefault();
            if (doc != null && doc.StatusCode > 0) cov.PageStatus = doc.StatusCode;
        }
        catch { /* network log is best-effort */ }

        var (looksLikeError, reason) = LooksLikeErrorPage(cov.PageStatus, probe?.Title, probe?.TextLength ?? -1);
        cov.PageLooksLikeError = looksLikeError;
        cov.PageErrorReason = reason;
    }

    /// <summary>Main document status ≥ 400, or very little text under an error-like title.</summary>
    internal static (bool LooksLikeError, string? Reason) LooksLikeErrorPage(int? status, string? title, int textLength)
    {
        if (status is >= 400)
            return (true, $"document status {status}");
        if (!string.IsNullOrWhiteSpace(title) && textLength is >= 0 and < 600 && ErrorTitle.IsMatch(title))
            return (true, $"error-like title \"{TruncateForDisplay(title.Trim(), 60)}\"");
        return (false, null);
    }

    private static string StripUrlFragment(string? url)
    {
        if (string.IsNullOrEmpty(url)) return "";
        var i = url.IndexOf('#');
        return i >= 0 ? url[..i] : url;
    }

    private const int MaxScanCacheEntries = 600;
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, List<SecretFinding>> ScriptScanCache =
        new(StringComparer.Ordinal);

    internal static void ClearScanCaches()
    {
        ScriptScanCache.Clear();
        SecretsHarvestScriptCollector.ClearCaches();
    }

    private static async Task ScanJsBundles(
        AutomationContext ctx, HarvestOptions options, HarvestResult result,
        SecretsHarvestScriptCollector.PageProbe? probe, string? scopeHost, DateTime deadline, CancellationToken ct)
    {
        try
        {
            probe ??= new SecretsHarvestScriptCollector.PageProbe();
            var collected = await SecretsHarvestScriptCollector.CollectAsync(
                ctx, options, probe, result.Url, scopeHost, deadline, ct);

            var cov = result.Coverage;
            cov.ScriptsDiscovered = collected.Discovered;
            cov.FirstPartyScriptsDiscovered = collected.FirstPartyDiscovered;
            cov.FirstPartyScriptsScanned = collected.FirstPartyScanned;
            cov.ScriptsSkippedThirdParty = collected.SkippedThirdParty;
            cov.ScriptsSkippedHosts = collected.SkippedHosts;
            cov.ScriptsSkippedCap = collected.SkippedCap;
            cov.ScriptsFromCapture = collected.FromCapture;
            cov.ScriptsRefetched = collected.Refetched;
            cov.ScriptsFromCache = collected.FromCache;
            cov.ScriptsFetchFailed = collected.FetchFailed;
            cov.BudgetExhausted |= collected.BudgetExhausted;
            cov.ScriptsScanned = collected.Sources.Count(x => x.Kind == "js-bundle");
            cov.InlineScripts = collected.Sources.Count(x => x.Kind == "inline-script");
            cov.SsrBlobs = collected.Sources.Count(x => x.Kind == "ssr-blob");
            result.Warnings.AddRange(collected.Warnings.Take(10));

            result.SourcesScanned.Add(
                $"js-bundles ({cov.ScriptsScanned} of {cov.ScriptsDiscovered} scripts, {cov.InlineScripts} inline, {cov.SsrBlobs} SSR blobs)");

            foreach (var src in collected.Sources)
            {
                ct.ThrowIfCancellationRequested();
                var mode = src.Kind == "ssr-blob" ? TextScanMode.Json : TextScanMode.Script;
                var cacheKey = $"{src.Location}|{SecretsHarvestScriptCollector.ContentHash(src.Text)}|{scopeHost}|{options.IncludeThirdParty}|{SecretsRulePack.Current.Version}";
                if (!ScriptScanCache.TryGetValue(cacheKey, out var cached))
                {
                    var scratch = new HarvestResult { Url = result.Url };
                    ScanTextForSecrets(src.Text, src.Location, src.Kind, scratch,
                        mode: mode, scopeHost: scopeHost, includeThirdParty: options.IncludeThirdParty);
                    cached = scratch.Findings;
                    if (ScriptScanCache.Count >= MaxScanCacheEntries) ScriptScanCache.Clear();
                    ScriptScanCache[cacheKey] = cached;
                }
                foreach (var f in cached)
                    result.Findings.Add(f.Clone());
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            result.Errors.Add($"js-bundles: {ex.Message}");
        }
    }

    private static async Task ScanCookiesAndStorage(
        AutomationContext ctx, HarvestResult result, CancellationToken ct)
    {
        try
        {
            var jwtResult = await HttpSecurityProbes.RunJwtAnalyzeAsync(ctx, null, ct);
            result.SourcesScanned.Add($"jwt-analyze ({jwtResult.Tokens.Count} tokens)");

            foreach (var token in jwtResult.Tokens)
            {
                var severity = token.Issues.Count > 0 ? "medium" : "low";
                var jwtDesc = token.Issues.Count > 0
                    ? $"JWT ({token.HeaderAlg}): {string.Join("; ", token.Issues.Take(3))}"
                    : $"JWT in client storage ({token.HeaderAlg}) — review HttpOnly/SameSite if session token";
                result.Findings.Add(new SecretFinding
                {
                    Source = "cookies-storage",
                    Category = "jwt-token",
                    Severity = severity,
                    Location = token.Source,
                    Description = jwtDesc,
                    Snippet = SecretsHarvestValueGates.MaskValue(token.Raw)
                });

                foreach (var claim in token.SensitiveClaims)
                {
                    var claimSeverity = claim.Contains("md5-password-hash", StringComparison.OrdinalIgnoreCase)
                        ? "critical"
                        : claim.Contains("sha1-password-hash", StringComparison.OrdinalIgnoreCase)
                            ? "high"
                            : "medium";
                    result.Findings.Add(new SecretFinding
                    {
                        Source = "cookies-storage",
                        Category = claim.Contains("md5-password-hash", StringComparison.OrdinalIgnoreCase)
                            ? "md5-password-hash-in-jwt"
                            : "jwt-sensitive-claim",
                        Severity = claimSeverity,
                        Location = token.Source,
                        Description = claim.Contains("md5-password-hash", StringComparison.OrdinalIgnoreCase)
                            ? $"MD5 password hash in JWT claim: {claim}"
                            : $"Sensitive claim in JWT: {claim}",
                        Snippet = null
                    });
                }
            }
        }
        catch (Exception ex)
        {
            result.Errors.Add($"jwt-analyze: {ex.Message}");
        }

        try
        {
            var storageResult = await ctx.CheckStorageSecurity();
            result.SourcesScanned.Add($"storage ({storageResult.LocalStorageCount + storageResult.SessionStorageCount} keys)");

            foreach (var finding in storageResult.Findings)
            {
                result.Findings.Add(new SecretFinding
                {
                    Source = "web-storage",
                    Category = finding.Category.ToLowerInvariant(),
                    Severity = finding.Severity.ToString().ToLowerInvariant(),
                    Location = $"{finding.StorageType}.{finding.Key}",
                    Description = finding.Description,
                    Snippet = finding.ValueSnippet
                });
            }
        }
        catch (Exception ex)
        {
            result.Errors.Add($"storage-audit: {ex.Message}");
        }
    }

    private static List<NetworkEntry> FilterNetworkEntriesForScope(
        IReadOnlyList<NetworkEntry> entries, HarvestOptions options, string? pageUrl)
    {
        if (!options.LimitNetworkToScopeHost)
            return entries.Count == 0 ? [] : entries.ToList();

        var scopeHost = options.ScopeHost;
        if (string.IsNullOrWhiteSpace(scopeHost))
            scopeHost = SecurityHostScope.ResolveScopeHost(null, pageUrl);

        if (string.IsNullOrWhiteSpace(scopeHost))
            return entries.Count == 0 ? [] : entries.ToList();

        return entries.Where(e => SecurityHostScope.MatchesHostFilter(e.Host, scopeHost)).ToList();
    }

    /// <summary>
    /// Entries whose request URLs are scanned: the scope host, the current page, and requests on other hosts
    /// whose Referer or Origin is the scope host. Without a scope host the whole log is used.
    /// </summary>
    internal static List<NetworkEntry> EntriesForRequestUrlScan(
        IReadOnlyList<NetworkEntry> all, IReadOnlyList<NetworkEntry> page, string? scopeHost)
    {
        if (string.IsNullOrWhiteSpace(scopeHost)) return all.ToList();
        var pageIds = page.Select(e => e.Id).ToHashSet();
        return all.Where(e => pageIds.Contains(e.Id)
                              || SecurityHostScope.MatchesHostFilter(e.Host, scopeHost)
                              || SentFromScope(e, scopeHost)).ToList();
    }

    /// <summary>True when the request's Referer or Origin is on <paramref name="scope"/> (the site loaded it).</summary>
    internal static bool SentFromScope(NetworkEntry e, string scope)
    {
        foreach (var name in new[] { "Referer", "Origin" })
        {
            var v = e.RequestHeaders.FirstOrDefault(h => h.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;
            if (!string.IsNullOrEmpty(v) && Uri.TryCreate(v, UriKind.Absolute, out var u)
                && SecurityHostScope.MatchesHostFilter(u.Host, scope))
                return true;
        }
        return false;
    }

    private static void ScanNetworkResponses(
        AutomationContext ctx, HarvestOptions options, HarvestResult result, string? scopeHost)
    {
        try
        {
            var allEntries = FilterNetworkEntriesForScope(ctx.Network.Entries, options, result.Url);

            // Scan request headers for Bearer tokens / API keys
            ScanRequestHeaders(allEntries, options, result);
            ScanRequestBodies(allEntries, options, result);
            // Other hosts are kept when this site sent the request (OIDC logout often hops to the IdP),
            // but not leftovers from sites visited earlier in the session.
            try
            {
                var urlEntries = EntriesForRequestUrlScan(ctx.Network.Entries, ctx.Network.PageEntries, scopeHost);
                SecretsHarvestRequestUrlScanner.CollectJwtInUrlFindings(
                    urlEntries, result.Url, result, options.MaxNetworkResponses);
                SecretsHarvestRequestUrlScanner.CollectSensitiveQueryParamFindings(
                    urlEntries, result.Url, result, options.MaxNetworkResponses);
            }
            catch (Exception ex)
            {
                result.Errors.Add($"network-request-urls: {ex.Message}");
            }

            var entries = allEntries
                .Where(e => !string.IsNullOrEmpty(e.ResponseBody))
                .Where(e => e.StatusCode is >= 200 and < 400)
                .Where(e => !IsStaticContentType(e.ContentType))
                .OrderByDescending(e => IsAuthRelatedUrl(e.Url) ? 1 : 0)
                .ThenByDescending(e => e.StatusCode == 200 ? 1 : 0)
                .Take(options.MaxNetworkResponses)
                .ToList();

            result.SourcesScanned.Add($"network-responses ({entries.Count} bodies)");
            result.Coverage.ResponsesScanned = entries.Count;
            result.Coverage.ResponsesTruncated = entries.Count(e => NetworkCaptureLimits.IsResponseBodyTruncated(e) == true);
            ScanHeadersForRuleHits(ctx.Network.Entries, allEntries, options, result, scopeHost);

            foreach (var entry in entries)
            {
                var body = ResponseBodySecurityHeuristics.ClampBody(entry.ResponseBody, 131072);
                var scanBody = ResponseBodySecurityHeuristics.StripFrameworkNoiseForSecurityEvidence(body, 131072);
                var isApiDocs = LooksLikeOpenApiOrSwagger(entry.Url, scanBody);
                ScanTextForSecrets(scanBody, $"response:{entry.Url}", "network-response", result,
                    suppressCreditCards: isApiDocs, mode: TextScanMode.NetworkBody, scopeHost: scopeHost);

                var credHits = ResponseBodySecurityHeuristics.DetectCredentialExposure(scanBody,
                    ResponseBodySecurityHeuristics.DefaultMaxScanChars,
                    suppressStandaloneHexFingerprints: true);
                foreach (var hit in credHits)
                {
                    var severity = CredentialExposureSeverity(hit.Kind);
                    result.Findings.Add(new SecretFinding
                    {
                        Source = "network-response",
                        Category = hit.Kind,
                        Severity = severity,
                        Location = Truncate(entry.Url, 120),
                        Description = DescribeCredentialHit(hit.Kind),
                        Snippet = hit.Snippet,
                        ValueFingerprint = SecretsHarvestValueGates.FingerprintValue(hit.Snippet)
                    });
                }
            }
        }
        catch (Exception ex)
        {
            result.Errors.Add($"network-responses: {ex.Message}");
        }
    }

    private static readonly HashSet<string> HeaderScanSkip = new(StringComparer.OrdinalIgnoreCase)
    {
        "cookie", "set-cookie", "cookie2", "referer", "user-agent", "accept", "accept-language", "accept-encoding",
        "content-type", "content-length", "date", "etag", "last-modified", "cache-control", "content-security-policy",
        "content-security-policy-report-only", "link", "server-timing", "report-to", "nel", "traceparent", "tracestate"
    };

    /// <summary>
    /// Rule-pack scan of in-scope response headers (an <c>x-api-key</c> echo) and of request headers the app sends to
    /// third parties (a server key proxied through the browser). Generic gates do not run on headers.
    /// </summary>
    private static void ScanHeadersForRuleHits(
        IReadOnlyList<NetworkEntry> all, List<NetworkEntry> inScope, HarvestOptions options, HarvestResult result, string? scopeHost)
    {
        var scanned = 0;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        void Scan(NetworkEntry e, Dictionary<string, string> headers, string label, string source)
        {
            var sb = new StringBuilder();
            foreach (var (name, value) in headers)
            {
                if (HeaderScanSkip.Contains(name) || string.IsNullOrEmpty(value) || value.Length < 12) continue;
                sb.Append(name).Append(": ").Append(value).Append('\n');
            }
            if (sb.Length == 0 || !seen.Add(source + "|" + sb)) return;
            scanned++;
            AddRuleHits(sb.ToString(), $"{label}:{Truncate(e.Url, 120)}", source, result,
                SecretsHarvestValueGates.DefaultAnchoredKinds, IsThirdPartyLocation(e.Url, scopeHost),
                options.IncludeThirdParty, [], keyPath: null, decodedFrom: null, maxHits: 4);
        }

        foreach (var e in inScope.Take(options.MaxNetworkResponses * 4))
            Scan(e, e.ResponseHeaders, "response-headers", "network-response-header");

        foreach (var e in all)
        {
            if (e.IsTrowserGenerated || !IsThirdPartyLocation(e.Url, scopeHost)) continue;
            if (scanned >= options.MaxNetworkResponses * 8) break;
            Scan(e, e.RequestHeaders, "request-headers", "network-request-header");
        }

        if (scanned > 0)
            result.SourcesScanned.Add($"network-headers ({scanned} header sets)");
    }

    private static void ScanRequestHeaders(
        List<NetworkEntry> entries, HarvestOptions options, HarvestResult result)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hits = 0;

        foreach (var entry in entries)
        {
            if (hits >= options.MaxNetworkResponses) break;

            foreach (var (header, value) in entry.RequestHeaders)
            {
                if (!header.Equals("Authorization", StringComparison.OrdinalIgnoreCase)
                    && !header.Equals("X-Api-Key", StringComparison.OrdinalIgnoreCase)
                    && !header.Equals("X-Auth-Token", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (string.IsNullOrEmpty(value) || value.Length < 12)
                    continue;

                var dedupKey = $"{header}|{value[..Math.Min(value.Length, 20)]}";
                if (!seen.Add(dedupKey))
                    continue;

                hits++;
                var isBearer = value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase);
                var tokenValue = isBearer ? value[7..] : value;
                var isJwt = tokenValue.StartsWith("eyJ", StringComparison.Ordinal)
                            && tokenValue.Count(c => c == '.') == 2;

                result.Findings.Add(new SecretFinding
                {
                    Source = "network-request",
                    Category = "api-key-in-request",
                    Severity = "info",
                    Location = Truncate(entry.Url, 120),
                    Description = $"Client-side {header} header in network request ({(isJwt ? "JWT" : isBearer ? "Bearer token" : "API key")} — expected for authenticated API calls; review if also hardcoded in JS)",
                    Snippet = isJwt
                        ? $"{header}: Bearer {SecretsHarvestValueGates.MaskValue(tokenValue)}"
                        : $"{header}: {SecretsHarvestValueGates.MaskValue(value)}"
                });
            }
        }

        if (hits > 0)
            result.SourcesScanned.Add($"network-request-headers ({hits} tokens)");
    }

    private static void ScanRequestBodies(
        List<NetworkEntry> entries, HarvestOptions options, HarvestResult result)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hits = 0;

        foreach (var entry in entries)
        {
            if (hits >= options.MaxNetworkResponses) break;
            if (string.IsNullOrWhiteSpace(entry.RequestBody)) continue;

            var credHits = NetworkRequestCredentialHeuristics.DetectPlaintextCredentials(
                entry.Url, entry.Method, entry.RequestBody, entry.ContentType);
            foreach (var hit in credHits.Where(h => !h.IsHashed))
            {
                var dedupKey = $"{entry.Url}|{hit.FieldName}|{hit.Kind}";
                if (!seen.Add(dedupKey)) continue;
                hits++;
                var bodySeverity = hit.IsAuthEndpoint ? "info" : "medium";
                result.Findings.Add(new SecretFinding
                {
                    Source = "network-request-body",
                    Category = "plaintext-password-in-transit",
                    Severity = bodySeverity,
                    Location = Truncate(entry.Url, 120),
                    Description = hit.IsAuthEndpoint
                        ? $"Password field '{hit.FieldName}' in {entry.Method} auth request (expected over TLS; not client-side hashed)."
                        : $"Sensitive password field '{hit.FieldName}' sent in {entry.Method} request body.",
                    Snippet = hit.Snippet
                });
            }
        }

        if (hits > 0)
            result.SourcesScanned.Add($"network-request-bodies ({hits} plaintext password field(s))");
    }

    /// <inheritdoc cref="SecretsHarvestRequestUrlScanner.CollectJwtInUrlFindings"/>
    public static void CollectJwtInUrlFindings(
        IReadOnlyList<NetworkEntry> entries,
        string? pageUrl,
        HarvestResult result,
        int maxHits = 20) =>
        SecretsHarvestRequestUrlScanner.CollectJwtInUrlFindings(entries, pageUrl, result, maxHits);

    /// <inheritdoc cref="SecretsHarvestRequestUrlScanner.CollectSensitiveQueryParamFindings"/>
    public static void CollectSensitiveQueryParamFindings(
        IReadOnlyList<NetworkEntry> entries,
        string? pageUrl,
        HarvestResult result,
        int maxHits = 20) =>
        SecretsHarvestRequestUrlScanner.CollectSensitiveQueryParamFindings(entries, pageUrl, result, maxHits);

    private static async Task ScanPageText(
        AutomationContext ctx, HarvestResult result, CancellationToken ct)
    {
        try
        {
            var pageText = await ctx.GetPageText();
            result.SourcesScanned.Add("page-text");

            if (!string.IsNullOrEmpty(pageText) && pageText.Length > 10)
            {
                ScanTextForSecrets(pageText, "visible-page-text", "page-text", result);
            }
        }
        catch (Exception ex)
        {
            result.Errors.Add($"page-text: {ex.Message}");
        }
    }

    private static async Task ScanSourceMaps(
        AutomationContext ctx, HarvestResult result, HarvestOptions options, CancellationToken ct)
    {
        try
        {
            var scanMapSecrets = options.IncludeSourceMaps && options.IncludeJsBundles;
            var smResult = await ctx.CheckSourceMaps(scanMapSourcesForSecrets: scanMapSecrets);
            result.SourcesScanned.Add("source-maps");

            foreach (var finding in smResult.Findings)
            {
                var rawCat = finding.Category;
                var category = rawCat.Contains("map", StringComparison.OrdinalIgnoreCase)
                               && !rawCat.Equals("MapSourceSecret", StringComparison.OrdinalIgnoreCase)
                    ? "source-map-exposed"
                    : rawCat.Contains("debug", StringComparison.OrdinalIgnoreCase)
                        ? "debug-mode-active"
                        : rawCat.Equals("MapSourceSecret", StringComparison.OrdinalIgnoreCase)
                            ? "format-anchored-secret"
                            : rawCat;

                result.Findings.Add(new SecretFinding
                {
                    Source = "source-maps",
                    Category = category,
                    Severity = finding.Severity.ToString().ToLowerInvariant(),
                    Location = finding.Url ?? "page",
                    Description = finding.Description,
                    Snippet = finding.Detail,
                    Role = rawCat.Equals("MapSourceSecret", StringComparison.OrdinalIgnoreCase) ? "leak" : ""
                });
            }
        }
        catch (Exception ex)
        {
            result.Errors.Add($"source-maps: {ex.Message}");
        }
    }

    private static async Task ScanHtmlComments(
        AutomationContext ctx, HarvestResult result, CancellationToken ct)
    {
        try
        {
            var html = await ctx.GetPageSource();
            result.SourcesScanned.Add("html-comments");
            if (string.IsNullOrEmpty(html)) return;

            var capped = html.Length > 500_000 ? html[..500_000] : html;
            var hits = 0;
            foreach (Match m in HtmlComment.Matches(capped))
            {
                if (++hits > 20) break;
                var inner = m.Groups[1].Value.Trim();
                if (inner.Length < 4) continue;
                ScanTextForSecrets(inner, "html-comment", "html-comment", result);
            }

            // Only comment text: running the miner on the whole document reads inline-script code as comments.
            var commentText = string.Join("\n", HtmlComment.Matches(capped).Take(40)
                .Select(m => "<!--" + m.Groups[1].Value + "-->"));
            foreach (var hit in AssetSecretsCommentMiner.ScanText(commentText, "page-html"))
            {
                if (hit.Category is "comment-block" or "comment-hygiene")
                {
                    if (hit.Category == "comment-hygiene")
                    {
                        result.Findings.Add(new SecretFinding
                        {
                            Source = "html-comments",
                            Category = hit.Category,
                            Severity = "info",
                            Location = hit.Source,
                            Description = $"Comment hygiene: {hit.Category}",
                            Snippet = hit.Snippet
                        });
                    }
                    continue;
                }

                result.Findings.Add(new SecretFinding
                {
                    Source = "html-comments",
                    Category = hit.Category,
                    Severity = hit.Category.Contains("secret", StringComparison.OrdinalIgnoreCase) ? "low" : "info",
                    Location = hit.Source,
                    Description = $"Comment/base64 mining: {hit.Category}",
                    Snippet = hit.Snippet
                });
            }
        }
        catch (Exception ex)
        {
            result.Errors.Add($"html-comments: {ex.Message}");
        }
    }

    internal static void ScanTextForSecrets(
        string text, string location, string source, HarvestResult result,
        bool suppressCreditCards = false,
        TextScanMode mode = TextScanMode.Full,
        string? scopeHost = null,
        bool includeThirdParty = false)
    {
        if (string.IsNullOrEmpty(text)) return;
        var capped = text.Length > 500_000 ? text[..500_000] : text;
        var thirdParty = IsThirdPartyLocation(location, scopeHost);

        // Values already claimed by a rule or a JWT; the generic gate must not report them again.
        var claimed = new List<string>();

        AddRuleHits(capped, location, source, result, SecretsHarvestValueGates.DefaultAnchoredKinds,
            thirdParty, includeThirdParty, claimed, keyPath: null, decodedFrom: null, maxHits: 40);

        if (mode is TextScanMode.Full or TextScanMode.NetworkBody)
            CheckPattern(capped, EmailAddress, "email-address", "info", "Email address", location, source, result, maxHits: 8, scopeHost: scopeHost);
        if (!suppressCreditCards)
            CheckCreditCards(capped, location, source, result, scopeHost);

        AddJwtHits(capped, location, source, result, claimed);

        if (!result.Findings.Any(f => f.Category == "private-key" && f.Location == location))
            CheckPattern(capped, PrivateKeyPattern, "private-key", "critical", "Private key header", location, source, result, maxHits: 2, scopeHost: scopeHost);

        if (mode == TextScanMode.AnchoredOnly) return;

        var candidates = mode switch
        {
            TextScanMode.Script => SecretsHarvestCandidates.ExtractJsLiterals(capped),
            TextScanMode.NetworkBody or TextScanMode.Json when SecretsHarvestCandidates.LooksLikeJson(capped) =>
                SecretsHarvestCandidates.ExtractJsonLeaves(capped),
            _ => SecretsHarvestCandidates.ExtractKeyValueText(capped)
        };
        foreach (Match m in BearerPattern.Matches(capped))
        {
            if (candidates.Count > 20_000) break;
            candidates.Add(new SecretCandidate { Container = "bearer", Key = "bearer", Value = m.Groups[1].Value });
        }

        AddCandidateHits(candidates, location, source, result, claimed, thirdParty, includeThirdParty,
            allowPasswords: mode != TextScanMode.NetworkBody);

        if (mode == TextScanMode.Full)
            CheckPattern(capped, EmailPasswordCombo, "email-password-combo", "critical", "Email + password combination", location, source, result, maxHits: 3, scopeHost: scopeHost);
    }

    private const int MaxGenericHitsPerText = 10;
    private const int MaxBase64RescansPerText = 300;

    private static void AddCandidateHits(
        List<SecretCandidate> candidates, string location, string source, HarvestResult result,
        List<string> claimed, bool thirdParty, bool includeThirdParty, bool allowPasswords)
    {
        var generic = 0;
        var rescans = 0;
        foreach (var c in candidates)
        {
            var v = c.Value;
            if (string.IsNullOrEmpty(v) || IsClaimed(claimed, v)) continue;

            if (rescans < MaxBase64RescansPerText && v.Length >= 20
                && SecretsHarvestCandidates.TryDecodeBase64Printable(v, out var decoded))
            {
                rescans++;
                var before = result.Findings.Count;
                AddRuleHits(decoded, location, source, result, SecretsRuleKinds.Anchored | SecretsRuleKinds.Public,
                    thirdParty, includeThirdParty, claimed, c.KeyPath ?? c.Key, decodedFrom: v, maxHits: 4);
                if (result.Findings.Count > before) continue;
            }

            if (generic >= MaxGenericHitsPerText) continue;
            var verdict = SecretsHarvestGenericGate.Evaluate(c, thirdParty, includeThirdParty, allowPasswords);
            if (verdict == null) continue;
            generic++;
            claimed.Add(v);
            var key = c.KeyPath ?? c.Key ?? "";
            result.Findings.Add(new SecretFinding
            {
                Source = source,
                Category = verdict.Category,
                Severity = verdict.Severity,
                Role = "leak",
                Location = location,
                RuleId = "generic-" + verdict.Category,
                KeyPath = string.IsNullOrEmpty(key) ? null : TruncateForDisplay(key, 120),
                Description = verdict.Description,
                Hint = "Generic key/value match: confirm the value works against its service before reporting.",
                Snippet = string.IsNullOrEmpty(key)
                    ? SecretsHarvestValueGates.MaskValue(v)
                    : $"{TruncateForDisplay(key, 60)}: {SecretsHarvestValueGates.MaskValue(v)}",
                ValueFingerprint = SecretsHarvestValueGates.FingerprintValue(v)
            });
        }
    }

    private static bool IsClaimed(List<string> claimed, string value)
    {
        foreach (var c in claimed)
        {
            if (c.Length == 0) continue;
            if (value.Contains(c, StringComparison.Ordinal) || c.Contains(value, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private const string PublicKeyDefaultHint =
        "Public-by-design client key: check the provider console for domain/API restrictions and what the key can read.";

    private static void AddRuleHits(string text, string location, string source, HarvestResult result,
        SecretsRuleKinds kinds, bool thirdParty, bool includeThirdParty, List<string> claimed,
        string? keyPath, string? decodedFrom, int maxHits)
    {
        foreach (var hit in SecretsHarvestValueGates.ScanAnchoredRules(text, maxHits, kinds))
        {
            if (hit.RawValue != null) claimed.Add(hit.RawValue);
            if (hit.PairedRawValue != null) claimed.Add(hit.PairedRawValue);
            if (hit.PublicByDesign && thirdParty && !includeThirdParty)
                continue;

            var raw = hit.RawValue ?? hit.Snippet;
            result.Findings.Add(new SecretFinding
            {
                Source = source,
                Category = hit.Category,
                Severity = hit.Severity,
                Role = hit.Role,
                Location = location,
                RuleId = hit.RuleId,
                Hint = hit.Hint ?? (hit.PublicByDesign ? PublicKeyDefaultHint : null),
                KeyPath = keyPath,
                Description = decodedFrom == null ? hit.Description : hit.Description + " (base64-encoded)",
                Snippet = hit.Snippet,
                ValueFingerprint = SecretsHarvestValueGates.FingerprintValue(raw)
            });
            if (decodedFrom != null) claimed.Add(decodedFrom);
        }
    }

    private static void AddJwtHits(string text, string location, string source, HarvestResult result, List<string> claimed)
    {
        var hits = 0;
        foreach (Match m in JwtPattern.Matches(text))
        {
            var jwt = m.Value;
            if (IsClaimed(claimed, jwt)) continue;
            claimed.Add(jwt);
            if (++hits > 5) break;

            var cls = SecretsHarvestValueGates.ClassifyJwtText(jwt);
            var privileged = cls == SecretsHarvestValueGates.JwtHarvestClass.Leak
                             && SecretsHarvestValueGates.IsPrivilegedJwt(jwt);
            var context = cls == SecretsHarvestValueGates.JwtHarvestClass.Context;
            result.Findings.Add(new SecretFinding
            {
                Source = source,
                Category = "jwt-token",
                Severity = context ? "info" : privileged ? "critical" : "high",
                Role = context ? "context" : "leak",
                Location = location,
                Description = context
                    ? "JWT in page/script (public or expired — exposure context)"
                    : privileged
                        ? "JWT with a privileged role or scope (service_role/admin)"
                        : "JWT token found",
                Snippet = SecretsHarvestValueGates.MaskValue(jwt),
                ValueFingerprint = SecretsHarvestValueGates.FingerprintValue(jwt)
            });
        }
    }

    internal static bool IsThirdPartyLocation(string location, string? scopeHost)
    {
        var host = TryGetUrlHostStatic(location);
        if (SecretsHarvestHeuristics.IsVendorBundleUrl(location)) return true;
        if (!string.IsNullOrEmpty(host) && !string.IsNullOrEmpty(scopeHost)
            && SecretsHarvestScriptCollector.Classify(host, scopeHost) != SecretsHarvestScriptCollector.Party.ThirdParty)
            return false;
        return SecurityHostScope.IsOutsideApplicationScope(host, scopeHost);
    }

    private static string? TryGetUrlHostStatic(string location)
    {
        if (Uri.TryCreate(location, UriKind.Absolute, out var uri))
            return uri.Host;
        const string marker = "://";
        var idx = location.IndexOf(marker, StringComparison.Ordinal);
        if (idx < 0) return null;
        var rest = location[(idx + marker.Length)..];
        var slash = rest.IndexOf('/');
        return slash > 0 ? rest[..slash] : rest;
    }

    private static void CheckCreditCards(string text, string location, string source, HarvestResult result, string? scopeHost = null)
    {
        var hits = 0;
        foreach (Match m in CreditCardCandidate.Matches(text))
        {
            if (++hits > 5) break;
            var digits = new string(m.Value.Where(char.IsDigit).ToArray());
            if (digits.Length < 13 || !PassesLuhn(digits)) continue;
            if (SecretsHarvestValueGates.IsWellKnownExample(digits)) continue;
            if (SecretsHarvestHeuristics.IsCurrencyOrExchangeRateUrl(location)
                || SecretsHarvestHeuristics.LooksLikeCurrencyRateContext(text, m.Index))
                continue;
            if (LooksLikeOpenApiExampleContext(text, m.Index))
                continue;
            var hasContext = SecretsHarvestValueGates.HasCreditCardContext(text, m.Index);
            var masked = digits.Length > 4 ? new string('*', digits.Length - 4) + digits[^4..] : "****";
            result.Findings.Add(new SecretFinding
            {
                Source = source,
                Category = "credit-card",
                Severity = hasContext ? "high" : "info",
                Location = location,
                Description = hasContext
                    ? "Credit card number pattern (Luhn-valid) with payment context"
                    : "Luhn-valid number without payment context (likely not a PAN)",
                Snippet = masked,
                ValueFingerprint = SecretsHarvestValueGates.FingerprintValue(digits),
                Role = hasContext ? "leak" : "context"
            });
        }
    }

    /// <summary>True for swagger/openapi URLs or bodies that look like OpenAPI documents.</summary>
    internal static bool LooksLikeOpenApiOrSwagger(string? url, string? body)
    {
        if (!string.IsNullOrEmpty(url))
        {
            var u = url;
            if (u.Contains("swagger", StringComparison.OrdinalIgnoreCase)
                || u.Contains("openapi", StringComparison.OrdinalIgnoreCase)
                || u.Contains("/api-docs", StringComparison.OrdinalIgnoreCase)
                || u.Contains("swagger-resources", StringComparison.OrdinalIgnoreCase))
                return true;
        }

        if (string.IsNullOrEmpty(body)) return false;
        var trim = body.TrimStart();
        if (trim.Length > 0 && trim[0] == '{')
        {
            return trim.Contains("\"openapi\"", StringComparison.OrdinalIgnoreCase)
                   || trim.Contains("\"swagger\":", StringComparison.OrdinalIgnoreCase);
        }

        return trim.StartsWith("openapi:", StringComparison.OrdinalIgnoreCase)
               || trim.StartsWith("swagger:", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Heuristic: PAN sits near OpenAPI example / schema keywords.</summary>
    private static bool LooksLikeOpenApiExampleContext(string text, int matchIndex)
    {
        var start = Math.Max(0, matchIndex - 120);
        var len = Math.Min(text.Length - start, 240);
        if (len <= 0) return false;
        var window = text.AsSpan(start, len);
        return window.Contains("\"example\"", StringComparison.OrdinalIgnoreCase)
               || window.Contains("\"examples\"", StringComparison.OrdinalIgnoreCase)
               || window.Contains("\"exampleSetFlag\"", StringComparison.OrdinalIgnoreCase)
               || window.Contains("format\": \"credit", StringComparison.OrdinalIgnoreCase)
               || window.Contains("format\": \"credit-card", StringComparison.OrdinalIgnoreCase)
               || window.Contains("\"schema\"", StringComparison.OrdinalIgnoreCase)
                  && window.Contains("\"type\"", StringComparison.OrdinalIgnoreCase);
    }

    private static bool PassesLuhn(string digits)
    {
        var sum = 0;
        var alt = false;
        for (var i = digits.Length - 1; i >= 0; i--)
        {
            if (!char.IsDigit(digits[i])) return false;
            var n = digits[i] - '0';
            if (alt)
            {
                n *= 2;
                if (n > 9) n -= 9;
            }
            sum += n;
            alt = !alt;
        }
        return sum % 10 == 0;
    }

    /// <summary>`scheme://user:pass@host` — the "email" is really a password and host.</summary>
    private static bool IsUrlUserInfo(string text, int index)
    {
        for (var i = index - 1; i >= 2 && i >= index - 200; i--)
        {
            var ch = text[i];
            if (char.IsWhiteSpace(ch) || ch is '"' or '\'' or '`' or '<' or '>') return false;
            if (ch == '/' && text[i - 1] == '/' && text[i - 2] == ':') return true;
        }
        return false;
    }

    /// <summary>Emails, private-key headers, and email+password combos. Values are masked in the snippet.</summary>
    private static void CheckPattern(
        string text, Regex pattern, string category, string severity,
        string description, string location, string source,
        HarvestResult result, int maxHits = 5, string? scopeHost = null)
    {
        var hits = 0;
        foreach (Match m in pattern.Matches(text))
        {
            if (++hits > maxHits) break;
            if (category == "email-address" && (IsRetinaAssetEmailFalsePositive(m.Value) || IsUrlUserInfo(text, m.Index)))
                continue;

            var captured = m.Groups.Count > 1 && m.Groups[1].Success ? m.Groups[1].Value : null;
            if (captured != null
                && (SecretsHarvestHeuristics.IsPlaceholderSecretValue(captured)
                    || SecretsHarvestValueGates.IsWellKnownExample(captured)
                    || SecretsHarvestGenericGate.IsPlaceholderOrRedaction(captured)
                    || captured.Length < 4))
                continue;

            var snippet = category switch
            {
                "private-key" => m.Value,
                "email-password-combo" when captured != null =>
                    Truncate(m.Value.Replace(captured, SecretsHarvestValueGates.MaskValue(captured), StringComparison.Ordinal),
                        SecretsHarvestValueGates.MaxMaskedSnippetChars),
                _ => Truncate(m.Value, SecretsHarvestValueGates.MaxMaskedSnippetChars)
            };

            result.Findings.Add(new SecretFinding
            {
                Source = source,
                Category = category,
                Severity = severity,
                Location = location,
                Description = description,
                Snippet = snippet,
                ValueFingerprint = SecretsHarvestValueGates.FingerprintValue(captured ?? m.Value)
            });
        }
    }

    internal static void DeduplicateFindings(HarvestResult result)
    {
        var merged = new List<SecretFinding>();
        var noFingerprint = new List<SecretFinding>();

        foreach (var f in result.Findings)
        {
            if (string.IsNullOrEmpty(f.ValueFingerprint))
                noFingerprint.Add(f);
            else
                merged.Add(f);
        }

        var grouped = merged
            .GroupBy(f => f.ValueFingerprint!, StringComparer.Ordinal)
            .Select(PickPreferredFinding)
            .Concat(
                noFingerprint.GroupBy(f => $"{f.Source}|{f.Category}|{DedupSnippet(f)}")
                    .Select(g => g.OrderByDescending(x => SeverityRank(x.Severity)).First()))
            .ToList();

        var emailByHost = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var jwtStorageKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in grouped)
        {
            if (f.Category.Equals("jwt-token", StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(f.Location))
                jwtStorageKeys.Add(NormalizeStorageKey(f.Location));
        }

        var deduped = new List<SecretFinding>();
        foreach (var f in grouped)
        {
            if (f.Category.Equals("email-address", StringComparison.OrdinalIgnoreCase))
            {
                var host = TryGetUrlHost(f.Location) ?? f.Location;
                if (!emailByHost.Add(host))
                    continue;
                f.Severity = "info";
            }

            if (f.Source.Equals("web-storage", StringComparison.OrdinalIgnoreCase)
                && (f.Category.Contains("jwt", StringComparison.OrdinalIgnoreCase)
                    || f.Category.Contains("authtoken", StringComparison.OrdinalIgnoreCase))
                && jwtStorageKeys.Contains(NormalizeStorageKey(f.Location)))
                continue;

            if (f.Source.Equals("source-maps", StringComparison.OrdinalIgnoreCase)
                && f.Category.Equals("debug-mode-active", StringComparison.OrdinalIgnoreCase)
                && deduped.Any(d => d.Source.Equals("source-maps", StringComparison.OrdinalIgnoreCase)
                                    && d.Category.Equals("debug-mode-active", StringComparison.OrdinalIgnoreCase)
                                    && string.Equals(d.Description, f.Description, StringComparison.Ordinal)))
                continue;

            deduped.Add(f);
        }

        result.Findings = deduped;
    }

    private static SecretFinding PickPreferredFinding(IEnumerable<SecretFinding> group)
    {
        var list = group.ToList();
        if (list.Count == 1) return list[0];

        static int KindRank(SecretFinding f)
        {
            var cat = f.Category.ToLowerInvariant();
            if (cat == "public-client-key") return 100;
            if (cat is "format-anchored-secret" or "aws-key-pair") return 90;
            if (cat is "sensitive-query-param" or "password" or "email-password-combo"
                or "plaintext-password-in-json") return 80;
            if (f.Role == "context") return 10;
            return 50;
        }

        return list
            .OrderByDescending(f => KindRank(f))
            .ThenByDescending(f => SeverityRank(f.Severity))
            .ThenByDescending(f => f.Role == "leak" ? 1 : 0)
            .First();
    }

    private static bool IsErrorInterstitialUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return false;
        return url.StartsWith("chrome-error://", StringComparison.OrdinalIgnoreCase)
               || url.Contains("chromewebdata", StringComparison.OrdinalIgnoreCase)
               || url.StartsWith("edge-error://", StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeStorageKey(string location)
    {
        var t = location.Trim();
        var dot = t.LastIndexOf('.');
        return dot >= 0 ? t[(dot + 1)..] : t;
    }

    private static string? TryGetUrlHost(string location)
    {
        if (Uri.TryCreate(location, UriKind.Absolute, out var uri))
            return uri.Host;
        var idx = location.IndexOf("://", StringComparison.Ordinal);
        if (idx < 0) return null;
        var rest = location[(idx + 3)..];
        var slash = rest.IndexOf('/');
        return slash > 0 ? rest[..slash] : rest;
    }

    private static bool IsAuthRelatedUrl(string url)
    {
        return SecretsHarvestHeuristics.IsAuthRelatedHarvestUrl(url);
    }

    private static string DedupSnippet(SecretFinding finding)
    {
        // URL JWTs share a header prefix (eyJhbGciOiJSUzI1…). Key off the signature tail
        // so distinct tokens stay separate while the snippet remains the full JWT.
        if (finding.Category.Equals("jwt-in-url", StringComparison.OrdinalIgnoreCase))
        {
            var tail = finding.Snippet ?? "";
            if (tail.Length <= 8) return tail;
            return tail[^8..];
        }

        if (finding.Category.Equals("sensitive-query-param", StringComparison.OrdinalIgnoreCase))
        {
            var v = finding.Snippet ?? "";
            return v.Length <= 16 ? v : v[..8] + v[^8..];
        }
        return NormalizeForDedup(finding.Snippet);
    }

    private static string NormalizeForDedup(string? snippet)
    {
        if (string.IsNullOrEmpty(snippet)) return "";
        if (snippet.Length < 16) return snippet;
        return snippet[..16];
    }

    private static HarvestSummary BuildSummary(List<SecretFinding> findings)
    {
        var summary = new HarvestSummary
        {
            Critical = findings.Count(f => f.Severity == "critical"),
            High = findings.Count(f => f.Severity == "high"),
            Medium = findings.Count(f => f.Severity == "medium"),
            Low = findings.Count(f => f.Severity == "low"),
            Info = findings.Count(f => f.Severity == "info"),
        };

        foreach (var g in findings.GroupBy(f => f.Source))
            summary.BySource[g.Key] = g.Count();

        foreach (var g in findings.GroupBy(f => f.Category))
            summary.ByCategory[g.Key] = g.Count();

        return summary;
    }

    private static string CredentialExposureSeverity(string kind)
    {
        // Docs: plaintext password / email+password combos in API responses → CRITICAL.
        if (kind.Contains("email-password-combo", StringComparison.OrdinalIgnoreCase)
            || kind.Contains("plaintext-password", StringComparison.OrdinalIgnoreCase))
            return "critical";
        if (kind.Contains("password-hash", StringComparison.OrdinalIgnoreCase))
            return "medium";
        if (kind.Contains("bearer", StringComparison.OrdinalIgnoreCase))
            return "medium";
        if (kind.Contains("email", StringComparison.OrdinalIgnoreCase))
            return "info";
        if (kind.Contains("md5", StringComparison.OrdinalIgnoreCase)
            || kind.Contains("sha1", StringComparison.OrdinalIgnoreCase)
            || kind.Contains("sha256", StringComparison.OrdinalIgnoreCase))
            return "low";
        return "medium";
    }

    private static string DescribeCredentialHit(string kind) =>
        kind.Contains("email-password-combo", StringComparison.OrdinalIgnoreCase)
            ? "Email + password combination in API response"
            : kind.Contains("plaintext-password", StringComparison.OrdinalIgnoreCase)
                ? "Plaintext password field in API response"
                : kind.Contains("email", StringComparison.OrdinalIgnoreCase)
                    ? "Email address in response"
                    : $"Possible credential material in response: {kind}";

    private static void CalibrateFindings(HarvestResult result, string? scopeHost)
    {
        var kept = new List<SecretFinding>(result.Findings.Count);
        var filtered = 0;
        foreach (var f in result.Findings)
        {
            if (SecretsHarvestHeuristics.ShouldHardSuppress(f))
            {
                filtered++;
                continue;
            }
            SecretsHarvestHeuristics.CalibrateFinding(f, scopeHost);
            kept.Add(f);
        }
        result.FilteredNoise = filtered;
        result.Findings = kept;
    }

    /// <summary>Ad/GTM bundles can produce dozens of identical comment-block hits per script URL.</summary>
    private static void CapCommentBlockFindings(HarvestResult result, int maxPerLocation)
    {
        if (maxPerLocation <= 0) return;

        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var kept = new List<SecretFinding>(result.Findings.Count);
        var filtered = 0;

        foreach (var f in result.Findings)
        {
            if (f.Category is not ("comment-block" or "comment-hygiene"))
            {
                kept.Add(f);
                continue;
            }

            var loc = f.Location ?? "";
            counts.TryGetValue(loc, out var c);
            if (c >= maxPerLocation)
            {
                filtered++;
                continue;
            }

            counts[loc] = c + 1;
            kept.Add(f);
        }

        result.FilteredNoise += filtered;
        result.Findings = kept;
    }

    /// <summary>
    /// Plain md5/sha1/sha256 hex digests in JS are usually chunk hashes / build IDs — not leaked credentials.
    /// </summary>
    private static bool OmitStandaloneHexFingerprintsForLikelyJavascript(NetworkEntry entry)
    {
        var ct = entry.ContentType ?? "";
        if (ct.Contains("javascript", StringComparison.OrdinalIgnoreCase)
            || ct.Contains("ecmascript", StringComparison.OrdinalIgnoreCase))
            return true;

        if (!string.IsNullOrEmpty(entry.Url) && Uri.TryCreate(entry.Url, UriKind.Absolute, out var uri))
        {
            var ext = Path.GetExtension(uri.AbsolutePath);
            return ext.Equals(".js", StringComparison.OrdinalIgnoreCase)
                || ext.Equals(".mjs", StringComparison.OrdinalIgnoreCase)
                || ext.Equals(".cjs", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static bool IsStaticContentType(string ct) =>
        string.IsNullOrEmpty(ct) ||
        ct.Contains("image/", StringComparison.OrdinalIgnoreCase) ||
        ct.Contains("font/", StringComparison.OrdinalIgnoreCase) ||
        ct.Contains("audio/", StringComparison.OrdinalIgnoreCase) ||
        ct.Contains("video/", StringComparison.OrdinalIgnoreCase) ||
        ct.Contains("/css", StringComparison.OrdinalIgnoreCase) ||
        ct.Contains("/woff", StringComparison.OrdinalIgnoreCase);

    private static int SeverityRank(string s) => s switch
    {
        "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => 0
    };

    private static string Truncate(string s, int max)
    {
        if (s.Length <= max) return s;
        return s[..(max - 3)] + "...";
    }

    private static string Snippet(string text, int index, int maxLen)
    {
        var start = Math.Max(0, index - 30);
        var end = Math.Min(text.Length, start + maxLen);
        start = Math.Max(0, end - maxLen);
        var slice = text[start..end].Replace('\r', ' ').Replace('\n', ' ');
        if (start > 0) slice = "…" + slice;
        if (end < text.Length) slice += "…";
        return slice;
    }

    internal static string TruncateForDisplay(string s, int max) => Truncate(s, max);

    internal static string SnippetAround(string text, int index, int maxLen)
    {
        var start = Math.Max(0, index - maxLen / 2);
        var end = Math.Min(text.Length, start + maxLen);
        return text[start..end];
    }

}
