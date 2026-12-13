using System.IO;
using System.Reflection;
using System.Text.Json;
using Trowser.Automation;
using Trowser.Chat;
using Trowser.Security;

namespace Trowser.Laws;

public enum ShadowLawMode
{
    Light,
    Heavy
}

public sealed partial class LawService : IPageFactsFetcher
{
    public const string ScriptConsoleSource = "(script-console)";

    public LawRegistry Registry { get; } = new();
    public LawLoader Loader { get; }
    public LawEvaluator Evaluator { get; } = new();
    public LawProposalStore Proposals { get; } = new();
    public LawMiner Miner { get; }

    private readonly List<LawCheckResult> _lastResults = [];
    private FileSystemWatcher? _watcher;
    private AutomationContext? _context;
    private SecurityShadowManager? _shadow;
    private int _reentrancyDepth;
    private CancellationTokenSource? _serendipityCts;

    /// <summary>Optional factory for <see cref="LlmLawAuthor"/> (wired from MainWindow when Chat/API starts).</summary>
    public Func<LlmClient?>? CreateLlmClientForAuthoring { get; set; }

    public LlmLawAuthor CreateAuthor() => new(Loader, CreateLlmClientForAuthoring);

    public LawService()
    {
        Loader = new LawLoader(Registry);
        Miner = new LawMiner(Proposals);
        // Proposals near something Shadow already flagged rank higher (Law findings themselves excluded).
        Miner.FindingUrls = () => _shadow?.GetFindings().Where(f => f.Audit != "laws").Select(f => f.Url).ToList() ?? [];
        Loader.SourceReloaded += (source, oldNames) =>
        {
            // The Laws changed: earlier violations and remembered values no longer describe them.
            Evaluator.Memory.ResetSource(source);
            _shadow?.ClearLawFindings(oldNames);
        };
    }

    /// <summary>Forget what Laws remembered across pages (<c>p.Session</c>), e.g. when starting a new test session.</summary>
    public void ResetMemory() => Evaluator.Memory.Reset();

    public void Wire(AutomationContext context, SecurityShadowManager shadow)
    {
        _context = context;
        _shadow = shadow;
        Evaluator.NetworkSnapshot = () => context.Network.Entries;
    }

    public IReadOnlyList<LawCheckResult> LastResults => _lastResults;

    /// <summary>Laws Shadow would run: in an active file, not muted, not snoozed, not declared by the Script Console.</summary>
    public IReadOnlyList<LawDefinition> ActiveLaws() =>
        QueryForShadow().Where(l => !IsEphemeralScriptSource(l.SourceFile)).ToList();

    public IReadOnlyList<string> GetLoadedLawSources() =>
        Registry.All
            .Select(l => l.SourceFile)
            .Where(s => !string.IsNullOrWhiteSpace(s) && !IsEphemeralScriptSource(s))
            .Select(s => ShadowConfig.NormalizeLawSourceKey(s!) ?? s!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToList();

    private IEnumerable<LawDefinition> QueryForShadow(
        LawTriggerKind? trigger = null,
        LawCostClass? maxCost = null)
    {
        if (_shadow == null)
            return Registry.Query(trigger, maxCost).Where(l => !IsSnoozed(l.Id));

        return Registry.Query(trigger, maxCost, _shadow.Config.DisabledLaws)
            .Where(l => _shadow.Config.IsLawSourceActive(l.SourceFile))
            .Where(l => !IsSnoozed(l.Id));
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte> _snoozed = new(StringComparer.Ordinal);

    /// <summary>Mute a Law (by id) until Trowser restarts. Unlike <see cref="ShadowConfig.DisabledLaws"/>, not persisted.</summary>
    public void SetSnoozed(string lawId, bool snoozed)
    {
        if (snoozed)
            _snoozed[lawId] = 0;
        else
            _snoozed.TryRemove(lawId, out _);
        ResultsChanged?.Invoke();
    }

    public bool IsSnoozed(string lawId) => _snoozed.ContainsKey(lawId);

    /// <summary>Raised after any Law result was reported (checks, Shadow, passive transitions, explore) or a Law was snoozed.</summary>
    public event Action? ResultsChanged;

    /// <summary>
    /// Declares <paramref name="code"/> into a throwaway registry and evaluates its page Laws on the current page.
    /// Nothing is registered, remembered or reported. Transition, response and console Laws are skipped.
    /// </summary>
    public async Task<(IReadOnlyList<LawCheckResult> results, IReadOnlyList<string> errors)> DryRunPageLawsAsync(
        string code,
        CancellationToken ct = default)
    {
        if (_context == null)
            throw new InvalidOperationException("LawService is not wired to a browser context.");

        var (ok, errors, laws) = await Loader.DeclareDetachedAsync(LawCodeGenerator.StripConsoleRunnerLines(code), ct);
        if (!ok)
            return ([], errors);

        var url = await _context.GetCurrentUrl();
        var title = await _context.GetTitle();
        var host = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : "";
        var evaluator = new LawEvaluator { NetworkSnapshot = Evaluator.NetworkSnapshot };
        var results = new List<LawCheckResult>();
        foreach (var law in laws.Where(l => l.UsesPageFacts))
            results.Add(await evaluator.EvaluatePageLawAsync(law, url, host, title, this, ct));
        return (results, []);
    }

    private string? _scriptSiteFilter;
    private string? _scriptSiteDefaultPagePattern;
    private string? _scriptSiteCulture;
    private readonly HashSet<string> _scriptLawNames = new(StringComparer.OrdinalIgnoreCase);

    public void Site(string hostPattern, string? defaultPagePathPattern = null, string? culture = null)
    {
        _scriptSiteFilter = hostPattern;
        _scriptSiteDefaultPagePattern = defaultPagePathPattern;
        _scriptSiteCulture = culture;
    }

    public LawBuilder Law(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Law name must not be empty.", nameof(name));
        if (!_scriptLawNames.Add(name.Trim()))
            throw new InvalidOperationException(
                $"Duplicate Law name '{name.Trim()}' (already declared in {ScriptConsoleSource}).");

        return new LawBuilder(Registry, name, _scriptSiteFilter, sourceFile: ScriptConsoleSource,
            defaultPagePattern: _scriptSiteDefaultPagePattern, culture: _scriptSiteCulture);
    }

    public void ResetScriptDeclarationScope()
    {
        _scriptSiteFilter = null;
        _scriptSiteDefaultPagePattern = null;
        _scriptSiteCulture = null;
    }

    /// <summary>Clears Laws from the previous Script Console run before executing a new script.</summary>
    public void BeginScriptLawSession()
    {
        Registry.RemoveSource(ScriptConsoleSource);
        Evaluator.Memory.ResetSource(ScriptConsoleSource);
        _scriptSiteFilter = null;
        _scriptSiteDefaultPagePattern = null;
        _scriptSiteCulture = null;
        _scriptLawNames.Clear();
        _lastResults.Clear();
    }

    /// <summary>Drop ephemeral script-console Laws so Shadow does not re-run them on navigation.</summary>
    public void EndScriptLawSession()
    {
        Registry.RemoveSource(ScriptConsoleSource);
        _scriptSiteFilter = null;
        _scriptSiteDefaultPagePattern = null;
        _scriptSiteCulture = null;
    }

    public static bool IsEphemeralScriptSource(string? sourceFile) =>
        string.Equals(sourceFile, ScriptConsoleSource, StringComparison.OrdinalIgnoreCase);

    public async Task ReloadAllAsync(CancellationToken ct = default)
    {
        await LoadEmbeddedLawsAsync(ct);
        await LoadUserLawsAsync(ct);
    }

    private static string[]? _embeddedLawResourceNames;

    public async Task LoadEmbeddedLawsAsync(CancellationToken ct = default)
    {
        const string prefix = "Trowser.Resources.Quicktests.Laws.";
        _embeddedLawResourceNames ??= Assembly.GetExecutingAssembly()
            .GetManifestResourceNames()
            .Where(n => n.StartsWith(prefix, StringComparison.Ordinal) && n.EndsWith(".csx"))
            .ToArray();

        var assembly = Assembly.GetExecutingAssembly();
        foreach (var name in _embeddedLawResourceNames)
        {
            await using var stream = assembly.GetManifestResourceStream(name);
            if (stream == null) continue;
            using var reader = new StreamReader(stream);
            var code = await reader.ReadToEndAsync(ct);
            var virtualPath = name[prefix.Length..^4].Replace('.', Path.DirectorySeparatorChar) + ".csx";
            await Loader.LoadSourceAsync("embedded:" + virtualPath, code, ct);
        }
    }

    public static string UserLawsFolder =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "Trowser Quicktests", "Laws");

    public static void EnsureUserLawsFolder()
    {
        var dir = UserLawsFolder;
        var fresh = !Directory.Exists(dir);
        Directory.CreateDirectory(dir);
        if (fresh)
            SeedUserLawsFolder(dir);
    }

    private static string SanitizeLawFileHost(string host)
    {
        foreach (var c in Path.GetInvalidFileNameChars())
            host = host.Replace(c, '_');
        return string.IsNullOrWhiteSpace(host) ? "custom" : host;
    }

    private static void SeedUserLawsFolder(string dir)
    {
        try
        {
            var assembly = Assembly.GetExecutingAssembly();
            var dest = Path.Combine(dir, "ExampleLaw.csx");
            if (File.Exists(dest)) return;
            using var stream = assembly.GetManifestResourceStream("Trowser.Resources.UserQuicktests.Laws.ExampleLaw.csx");
            if (stream == null) return;
            using var reader = new StreamReader(stream);
            File.WriteAllText(dest, reader.ReadToEnd());
        }
        catch
        {
            /* seed best-effort */
        }
    }

    public async Task LoadUserLawsAsync(CancellationToken ct = default)
    {
        EnsureUserLawsFolder();
        foreach (var file in Directory.EnumerateFiles(UserLawsFolder, "*.csx", SearchOption.AllDirectories))
        {
            if (!IsExploreRepro(file))
                await Loader.LoadFileAsync(file, ct);
        }
    }

    /// <summary>Explore repros (<c>Laws\repro\*.csx</c>) are scripts that navigate and click, not Law files.</summary>
    internal static bool IsExploreRepro(string path)
    {
        var repro = Path.Combine(UserLawsFolder, ReproFolderName) + Path.DirectorySeparatorChar;
        return Path.GetFullPath(path).StartsWith(Path.GetFullPath(repro), StringComparison.OrdinalIgnoreCase);
    }

    internal const string ReproFolderName = "repro";

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, CancellationTokenSource> _watchDebounce =
        new(StringComparer.OrdinalIgnoreCase);

    public void StartWatchingUserLaws()
    {
        EnsureUserLawsFolder();
        _watcher?.Dispose();
        _watcher = new FileSystemWatcher(UserLawsFolder, "*.csx")
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
            EnableRaisingEvents = true
        };
        _watcher.Changed += (_, e) => ScheduleReload(e.FullPath);
        _watcher.Created += (_, e) => ScheduleReload(e.FullPath);
        _watcher.Deleted += (_, e) => UnloadUserFile(e.FullPath);
        _watcher.Renamed += (_, e) =>
        {
            UnloadUserFile(e.OldFullPath);
            if (e.FullPath.EndsWith(".csx", StringComparison.OrdinalIgnoreCase))
                ScheduleReload(e.FullPath);
        };
    }

    private void UnloadUserFile(string path)
    {
        if (_watchDebounce.TryRemove(path, out var pending))
            pending.Cancel();
        Registry.RemoveSource(path);
        Loader.ForgetFile(path);
    }

    /// <summary>Editors fire several Changed events per save; reload once after the burst settles.</summary>
    private void ScheduleReload(string path)
    {
        if (IsExploreRepro(path))
            return;
        var cts = new CancellationTokenSource();
        CancellationTokenSource? previous = null;
        _watchDebounce.AddOrUpdate(path, cts, (_, existing) => { previous = existing; return cts; });
        previous?.Cancel();

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(250, cts.Token);
                _watchDebounce.TryRemove(new KeyValuePair<string, CancellationTokenSource>(path, cts));
                if (File.Exists(path))
                    await Loader.LoadFileAsync(path, cts.Token);
            }
            catch (OperationCanceledException)
            {
                /* superseded by a newer event */
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Law reload failed for {path}: {ex.Message}");
            }
        });
    }

    public async Task<LawCheckSummary> CheckLawsAsync(
        string? nameFilter = null,
        LawCheckScope scope = LawCheckScope.AllLoaded,
        bool includeTraffic = false,
        string? sourceFile = null,
        CancellationToken ct = default)
    {
        if (_context == null)
            throw new InvalidOperationException("LawService is not wired to a browser context.");

        var url = await _context.GetCurrentUrl();
        var title = await _context.GetTitle();
        var host = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : "";

        var pageLaws = SelectLawsForCheck(scope, sourceFile, nameFilter).Where(l => l.UsesPageFacts);

        var pageLawList = pageLaws.ToList();
        var prefetched = await Evaluator.PrefetchAsync(
            pageLawList.Where(l => PageLawApplies(l, url, host)), url, title, this, ct);

        var byId = new Dictionary<string, LawCheckResult>(StringComparer.Ordinal);
        foreach (var law in pageLawList)
        {
            var r = await Evaluator.EvaluatePageLawAsync(law, url, host, title, this, ct, prefetched);
            byId[r.LawId] = r;
        }

        var responseEntriesChecked = 0;
        var consoleEntriesChecked = 0;
        if (includeTraffic)
        {
            var trafficBase = SelectLawsForCheck(scope, sourceFile, nameFilter);

            var responseLaws = trafficBase.Where(l => l.Trigger == LawTriggerKind.Response).ToList();
            var consoleLaws = trafficBase.Where(l => l.Trigger == LawTriggerKind.Console).ToList();

            foreach (var entry in _context.Network.Entries)
            {
                responseEntriesChecked++;
                foreach (var law in responseLaws)
                {
                    var r = Evaluator.EvaluateResponseLaw(law, url, host, entry);
                    if (byId.TryGetValue(r.LawId, out var prev))
                        byId[r.LawId] = LawResultDetail.Merge(prev, r);
                    else if (r.Verdict != LawVerdict.NotApplicable)
                        byId[r.LawId] = r;
                }
            }

            foreach (var entry in _context.Console.Entries)
            {
                consoleEntriesChecked++;
                foreach (var law in consoleLaws)
                {
                    var r = Evaluator.EvaluateConsoleLaw(law, url, host, entry);
                    if (byId.TryGetValue(r.LawId, out var prev))
                        byId[r.LawId] = LawResultDetail.Merge(prev, r);
                    else if (r.Verdict != LawVerdict.NotApplicable)
                        byId[r.LawId] = r;
                }
            }
        }

        var results = byId.Values.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();

        _lastResults.Clear();
        _lastResults.AddRange(results);
        foreach (var r in results)
            ReportResult(r);
        return new LawCheckSummary
        {
            Results = results,
            ResponseEntriesChecked = responseEntriesChecked,
            ConsoleEntriesChecked = consoleEntriesChecked
        };
    }

    private IEnumerable<LawDefinition> SelectLawsForCheck(
        LawCheckScope scope,
        string? sourceFile,
        string? nameFilter)
    {
        IEnumerable<LawDefinition> laws = _shadow != null ? QueryForShadow() : Registry.All;

        if (!string.IsNullOrWhiteSpace(sourceFile))
        {
            laws = laws.Where(l => LawCatalogScript.SourceFileMatches(l.SourceFile, sourceFile));
            laws = laws.Where(l => !IsEphemeralScriptSource(l.SourceFile));
        }
        else if (scope == LawCheckScope.ScriptConsoleDeclared)
            laws = laws.Where(l => IsEphemeralScriptSource(l.SourceFile));
        else
            laws = laws.Where(l => !IsEphemeralScriptSource(l.SourceFile));

        if (!string.IsNullOrWhiteSpace(nameFilter))
            laws = laws.Where(l => l.Name.Contains(nameFilter, StringComparison.OrdinalIgnoreCase));

        return laws;
    }

    public async Task AssertLawsAsync(string? nameFilter = null, CancellationToken ct = default)
    {
        var summary = await CheckLawsAsync(nameFilter, LawCheckScope.AllLoaded, ct: ct);
        LawAssertionException.ThrowIfFailed(summary);
    }

    /// <summary>
    /// The session's Law report: every active Law (plus Laws declared by the running script, and any Law that
    /// recorded a verdict this session) with where it held, broke, or why it never ran.
    /// </summary>
    public LawReport BuildReport()
    {
        var laws = QueryForShadow()
            .Concat(Registry.All.Where(l => IsEphemeralScriptSource(l.SourceFile)))
            .ToList();
        return LawReport.Build(laws, Evaluator.Ledger.Snapshot(), Evaluator.Ledger.Dropped);
    }

    /// <summary>The report, or null when no Law recorded a verdict this session (journal reports stay unchanged then).</summary>
    public LawReport? BuildReportIfAnyRan() =>
        Evaluator.Ledger.IsEmpty ? null : BuildReport();

    public async Task LoadLaws(string path, CancellationToken ct = default)
    {
        await Loader.LoadFileAsync(path, ct);
        // Loading a file by name means "use these Laws", so tick it in Shadow → Laws.
        _shadow?.Config.EnsureLawSourceActive(path);
    }

    public event Action<ShadowHeavyRunReport>? ShadowHeavyCompleted;

    public async Task<ShadowHeavyRunReport> RunShadowHeavyAsync(CancellationToken ct = default)
    {
        var report = await RunShadowAsync(ShadowLawMode.Heavy, ct);
        ShadowHeavyCompleted?.Invoke(report);
        return report;
    }

    public async Task<string> SaveUserLawSourceAsync(string code, string? fileName = null, CancellationToken ct = default)
    {
        EnsureUserLawsFolder();
        var name = string.IsNullOrWhiteSpace(fileName)
            ? $"Declared-{DateTime.Now:yyyyMMdd-HHmmss}.csx"
            : fileName.Trim();
        if (!name.EndsWith(".csx", StringComparison.OrdinalIgnoreCase))
            name += ".csx";
        foreach (var c in Path.GetInvalidFileNameChars())
            name = name.Replace(c, '_');

        var path = Path.Combine(UserLawsFolder, name);
        await File.WriteAllTextAsync(path, code.TrimEnd() + Environment.NewLine, ct);
        await Loader.LoadFileAsync(path, ct);
        _shadow?.Config.EnsureLawSourceActive(path);
        return path;
    }

    private CancellationTokenSource? _navigationCts;

    /// <summary>Shadow Light after a navigation. A newer navigation cancels an older, still-pending run.</summary>
    public async Task RunAfterNavigationAsync(CancellationToken ct = default)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var previous = Interlocked.Exchange(ref _navigationCts, cts);
        try { previous?.Cancel(); }
        catch (ObjectDisposedException) { /* already finished */ }
        try
        {
            if (_context != null)
                await _context.WaitForIdle(quietPeriodMs: 400, timeoutMs: 8000);
            cts.Token.ThrowIfCancellationRequested();
            _ = await RunShadowAsync(ShadowLawMode.Light, cts.Token);
            cts.Token.ThrowIfCancellationRequested();
            try
            {
                await ArmPassiveTransitionLawsAsync(cts.Token);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                TrowserLog.Warn($"Arming passive transition Laws failed: {ex.Message}");
            }
        }
        catch (OperationCanceledException)
        {
            /* navigation cancelled */
        }
        finally
        {
            Interlocked.CompareExchange(ref _navigationCts, null, cts);
            cts.Dispose();
        }
    }

    private async Task<ShadowHeavyRunReport> RunShadowAsync(ShadowLawMode mode, CancellationToken ct = default)
    {
        if (_context == null || _shadow == null)
            return ShadowHeavyRunReport.Skipped("Shadow not initialized.");
        if (!_shadow.Config.LawsEnabled)
            return ShadowHeavyRunReport.Skipped("Laws are off — enable “Laws” in Shadow Settings (Experimental).");

        if (Interlocked.Increment(ref _reentrancyDepth) > 1)
        {
            Interlocked.Decrement(ref _reentrancyDepth);
            return ShadowHeavyRunReport.Skipped("Shadow Law run already in progress.");
        }

        var lawsEvaluated = 0;
        var lawPasses = 0;
        var lawFailures = 0;
        var lawNotApplicable = 0;
        var lawErrors = 0;
        var heavyQuicktests = 0;
        string? pageUrl = null;
        var results = new List<LawCheckResult>();

        try
        {
            pageUrl = await _context.GetCurrentUrl();
            var title = await _context.GetTitle();
            var host = Uri.TryCreate(pageUrl, UriKind.Absolute, out var uri) ? uri.Host : "";

            var budgetMs = mode == ShadowLawMode.Light ? _shadow.Config.LightLawBudgetMs : int.MaxValue;
            var sw = System.Diagnostics.Stopwatch.StartNew();
            Evaluator.SetPredicateTimeoutMs(mode == ShadowLawMode.Heavy
                ? LawRuntimeLimits.HeavyPredicateTimeoutMs
                : LawRuntimeLimits.DefaultPredicateTimeoutMs);

            // Light: Page Laws only. Heavy: Page + Action (after quicktest runs) + Timer (serendipity / explicit check).
            var laws = QueryForShadow()
                .Where(l => !IsEphemeralScriptSource(l.SourceFile))
                .Where(l => mode == ShadowLawMode.Heavy ? l.UsesPageFacts : l.Trigger == LawTriggerKind.Page)
                .Where(l => PageLawApplies(l, pageUrl, host))
                .OrderBy(l => l.Cost)
                .ThenBy(l => l.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var prefetched = laws.Count > 0
                ? await Evaluator.PrefetchAsync(laws, pageUrl, title, this, ct)
                : null;

            var skipped = new List<string>();
            var toConfirm = new List<LawDefinition>();
            foreach (var law in laws)
            {
                if (sw.ElapsedMilliseconds > budgetMs)
                {
                    skipped.Add(law.Name);
                    continue;
                }

                var result = await Evaluator.EvaluatePageLawDeferringConfirmAsync(law, pageUrl, host, title, this, ct, prefetched);
                if (result == null)
                    toConfirm.Add(law);
                else
                    Tally(result);
            }

            // Confirmation re-reads run after every Law had its turn and do not count against the budget:
            // one failing Law must not push the rest of the page out of the time slot.
            if (toConfirm.Count > 0)
            {
                await Task.Delay(Evaluator.ConfirmDelayMs, ct);
                var fresh = await Evaluator.PrefetchAsync(toConfirm, pageUrl, title, this, ct);
                foreach (var law in toConfirm)
                    Tally(await Evaluator.ConfirmPageLawAsync(law, pageUrl, host, title, this, ct, fresh));
            }

            void Tally(LawCheckResult result)
            {
                results.Add(result);
                lawsEvaluated++;
                if (result.Verdict == LawVerdict.Pass)
                    lawPasses++;
                else if (result.Verdict == LawVerdict.Fail)
                    lawFailures++;
                else if (result.Verdict == LawVerdict.NotApplicable)
                    lawNotApplicable++;
                else if (result.Verdict == LawVerdict.Error)
                    lawErrors++;
                ReportResult(result);
            }

            if (skipped.Count > 0)
                ReportSkipped(skipped, pageUrl);

            if (mode == ShadowLawMode.Light && IsHttpDocumentUrl(pageUrl))
            {
                await RunLightQuicktestsAsync(ct);
                await SampleForMiningAsync(ct);
            }
            else if (mode == ShadowLawMode.Heavy && IsHttpDocumentUrl(pageUrl))
                heavyQuicktests = await RunHeavyQuicktestsAsync(ct);
        }
        finally
        {
            Interlocked.Decrement(ref _reentrancyDepth);
        }

        _lastResults.Clear();
        _lastResults.AddRange(results);

        if (mode != ShadowLawMode.Heavy)
            return new ShadowHeavyRunReport
            {
                Ran = true,
                PageUrl = pageUrl,
                LawsEvaluated = lawsEvaluated,
                LawPasses = lawPasses,
                LawFailures = lawFailures,
                LawNotApplicable = lawNotApplicable,
                LawErrors = lawErrors
            };

        return new ShadowHeavyRunReport
        {
            Ran = true,
            PageUrl = pageUrl,
            LawsEvaluated = lawsEvaluated,
            LawPasses = lawPasses,
            LawFailures = lawFailures,
            LawNotApplicable = lawNotApplicable,
            LawErrors = lawErrors,
            HeavyQuicktestsRun = heavyQuicktests
        };
    }

    public void OnNetworkEntry(NetworkEntry entry, string pageUrl)
    {
        if (_shadow == null || !_shadow.Enabled || !_shadow.Config.LawsEnabled)
            return;

        var host = Uri.TryCreate(pageUrl, UriKind.Absolute, out var uri) ? uri.Host : "";
        if (_shadow.Config.LawsMiningEnabled)
        {
            Miner.ObserveResponse(entry, host, pageUrl);
            if (entry.Id % 25 == 0)
                Miner.RankAndPropose();
        }

        foreach (var law in QueryForShadow(trigger: LawTriggerKind.Response)
                     .Where(l => !IsEphemeralScriptSource(l.SourceFile)))
        {
            var result = Evaluator.EvaluateResponseLaw(law, pageUrl, host, entry);
            ReportResult(result);
        }
    }

    public void OnConsoleEntry(ConsoleEntry entry, string pageUrl)
    {
        if (_shadow == null || !_shadow.Enabled || !_shadow.Config.LawsEnabled)
            return;

        var host = Uri.TryCreate(pageUrl, UriKind.Absolute, out var uri) ? uri.Host : "";
        foreach (var law in QueryForShadow(trigger: LawTriggerKind.Console)
                     .Where(l => !IsEphemeralScriptSource(l.SourceFile)))
        {
            var result = Evaluator.EvaluateConsoleLaw(law, pageUrl, host, entry);
            ReportResult(result);
        }
    }

    public void ConfigureSerendipityTimer(bool enabled, int? intervalSeconds, bool randomize)
    {
        _serendipityCts?.Cancel();
        _serendipityCts?.Dispose();
        _serendipityCts = null;
        if (!enabled)
            return;

        _serendipityCts = new CancellationTokenSource();
        var ct = _serendipityCts.Token;
        _ = RunSerendipityLoopAsync(intervalSeconds ?? 300, randomize, ct);
    }

    private async Task RunSerendipityLoopAsync(int baseSeconds, bool randomize, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await RunShadowHeavyAsync(ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            var delay = randomize
                ? TimeSpan.FromSeconds(Random.Shared.Next(Math.Max(60, baseSeconds / 2), baseSeconds * 2))
                : TimeSpan.FromSeconds(baseSeconds);
            try
            {
                await Task.Delay(delay, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public async Task<string?> AppendProposalToUserLawsAsync(LawProposal proposal, CancellationToken ct = default)
    {
        var fileName = string.Equals(proposal.Source, "mining", StringComparison.OrdinalIgnoreCase)
            ? $"mined-{SanitizeLawFileHost(proposal.Host ?? "site")}.csx"
            : $"{SanitizeLawFileHost(proposal.Host ?? "custom")}.csx";
        var (ok, error) = await AppendUserLawSourceAsync(fileName, proposal.Code, ct);
        if (!ok)
            throw new InvalidOperationException(error ?? "Could not append mined Law.");
        return ResolveUserLawPath(fileName);
    }

    async Task<Dictionary<string, object?>> IPageFactsFetcher.FetchAsync(IReadOnlyList<string> keys, CancellationToken ct)
    {
        if (_context == null)
            throw new InvalidOperationException("LawService is not wired.");

        return await FetchPageFactsAsync(keys, ct);
    }

    /// <summary>JS function(reqs) → {key: value} reading page facts; shared by active fetches and the passive arm script.</summary>
    internal const string FactsJsFunction = """
      function(reqs){
      var out = {};
      function queryDeepFirst(root, sel) {
        try {
          var el = root.querySelector(sel);
          if (el) return el;
        } catch (e) { return null; }
        var nodes = root.querySelectorAll('*');
        for (var i = 0; i < nodes.length; i++) {
          var sr = nodes[i].shadowRoot;
          if (!sr) continue;
          var found = queryDeepFirst(sr, sel);
          if (found) return found;
        }
        return null;
      }
      function queryDeepAll(root, sel, acc) {
        try {
          var list = root.querySelectorAll(sel);
          for (var i = 0; i < list.length; i++) acc.push(list[i]);
        } catch (e) { }
        var nodes = root.querySelectorAll('*');
        for (var j = 0; j < nodes.length; j++) {
          var sr = nodes[j].shadowRoot;
          if (sr) queryDeepAll(sr, sel, acc);
        }
      }
      // Row-scoped keys ("in:<kind>") carry "rowSelector\u001eindex\u001einnerSelector";
      // an empty inner selector means the row element itself.
      var rowCache = {};
      function rowsFor(rowSel) {
        if (!rowCache.hasOwnProperty(rowSel)) {
          var acc = [];
          queryDeepAll(document, rowSel, acc);
          rowCache[rowSel] = acc;
        }
        return rowCache[rowSel];
      }
      function firstIn(root, sel) {
        if (!root) return null;
        if (sel === '' && root !== document) return root;
        return queryDeepFirst(root, sel);
      }
      function allIn(root, sel) {
        if (!root) return [];
        if (sel === '' && root !== document) return [root];
        var acc = [];
        queryDeepAll(root, sel, acc);
        return acc;
      }
      function textOf(el) { return el ? (el.innerText || el.textContent || '') : ''; }
      function visible(el) {
        if (!el) return false;
        var st = getComputedStyle(el);
        return st.display !== 'none' && st.visibility !== 'hidden' && el.offsetParent !== null;
      }
      for (var i = 0; i < reqs.length; i++) {
        var r = reqs[i];
        var key = r.key;
        var kind = r.kind;
        var sel = r.selector;
        var root = document;
        try {
          if (kind.indexOf('in:') === 0) {
            kind = kind.substring(3);
            var parts = sel.split('\u001e');
            var rows = rowsFor(parts[0]);
            root = rows[parseInt(parts[1], 10)] || null;
            sel = parts.length > 2 ? parts[2] : '';
          }
          if (kind === 'text') {
            out[key] = textOf(firstIn(root, sel));
          } else if (kind === 'exists') {
            out[key] = String(!!firstIn(root, sel));
          } else if (kind === 'visible') {
            out[key] = String(visible(firstIn(root, sel)));
          } else if (kind === 'count') {
            out[key] = String(allIn(root, sel).length);
          } else if (kind === 'attr') {
            var el3 = firstIn(root, sel);
            out[key] = el3 ? (el3.getAttribute(r.extra) || '') : '';
          } else if (kind === 'value') {
            var el4 = firstIn(root, sel);
            out[key] = el4 && el4.value != null ? String(el4.value) : '';
          } else if (kind === 'texts' || kind === 'numbers') {
            var all = allIn(root, sel);
            var texts = [];
            for (var k = 0; k < all.length; k++) {
              var tt = textOf(all[k]).trim();
              if (tt) texts.push(tt);
            }
            out[key] = texts.join('\u001f');
          }
        } catch (e) { out[key] = ''; }
      }
      return out;
      }
      """;

    /// <summary>Fact keys as the request objects <see cref="FactsJsFunction"/> expects.</summary>
    internal static List<Dictionary<string, string?>> FactRequests(IEnumerable<string> keys) =>
        keys.Select(k =>
        {
            var (key, kind, selector, extra) = ParseKey(k);
            return new Dictionary<string, string?>
            {
                ["key"] = key,
                ["kind"] = kind,
                ["selector"] = selector,
                ["extra"] = extra
            };
        }).ToList();

    private async Task<Dictionary<string, object?>> FetchPageFactsAsync(IReadOnlyList<string> keys, CancellationToken ct)
    {
        var payload = JsonSerializer.Serialize(FactRequests(keys));
        var raw = await _context!.ExecuteJs(
            "(function(){ var F = " + FactsJsFunction + "; return JSON.stringify(F(" + payload + ")); })()");

        var result = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(raw))
            return result;

        var json = UnwrapJsString(raw);
        using var doc = JsonDocument.Parse(json);
        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            result[prop.Name] = prop.Value.ValueKind switch
            {
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                JsonValueKind.Number => prop.Value.GetRawText(),
                _ => prop.Value.GetString()
            };
        }

        return result;
    }

    private static string UnwrapJsString(string raw)
    {
        var t = raw.Trim();
        if (t.Length >= 2 && t.StartsWith('"') && t.EndsWith('"'))
        {
            try { return JsonSerializer.Deserialize<string>(t) ?? t; }
            catch { return t.Trim('"'); }
        }
        return t;
    }

    private static (string key, string kind, string selector, string? extra) ParseKey(string key)
    {
        var parts = key.Split('\0');
        var kind = parts[0];
        var selector = parts.Length > 1 ? parts[1] : "";
        var extra = parts.Length > 2 ? parts[2] : null;
        return (key, kind, selector, extra);
    }

    private void ReportResult(LawCheckResult result)
    {
        try
        {
            ReportResultToShadow(result);
        }
        finally
        {
            ResultsChanged?.Invoke();
        }
    }

    private void ReportResultToShadow(LawCheckResult result)
    {
        if (_shadow == null)
            return;

        switch (result.Verdict)
        {
            case LawVerdict.Fail:
            {
                var desc = result.Message ?? "Violation";
                if (!string.IsNullOrWhiteSpace(result.Evidence))
                    desc += " Evidence: " + result.Evidence;
                _shadow.AddCustomFinding(
                    result.Severity,
                    $"Law: {result.Name}",
                    desc,
                    recommendation: "Fix the invariant or mute the Law in Shadow settings.",
                    audit: "laws",
                    url: result.ContextUrl);
                break;
            }
            case LawVerdict.Error:
                _shadow.AddCustomFinding(
                    Severity.Info,
                    $"Law error: {result.Name}",
                    result.Message ?? "The Law threw or could not complete.",
                    recommendation: "Fix the Law source or mute it in Shadow settings — this is not a site defect.",
                    audit: "law-runtime",
                    url: result.ContextUrl);
                break;
            case LawVerdict.Pass:
                _shadow.NoteLawHeld(result.Name, result.ContextUrl);
                break;
        }
    }

    /// <summary>Skipped Laws were not checked at all, so a violation they guard can go unseen: Low, not Info.</summary>
    private void ReportSkipped(IReadOnlyList<string> lawNames, string url)
    {
        _shadow?.AddCustomFinding(
            Severity.Low,
            "Laws not checked (Shadow Light budget)",
            $"Shadow Light ran out of time ({_shadow.Config.LightLawBudgetMs} ms) before {lawNames.Count} Law(s) could run on this page, "
            + "so violations of these Laws would not be reported: "
            + string.Join(", ", lawNames.Take(25)) + (lawNames.Count > 25 ? $", and {lawNames.Count - 25} more" : "") + ".",
            recommendation: "Raise the budget (lightLawBudgetMs in POST /api/security/shadow, or Settings), mark slow Laws "
                            + ".Cost(LawCostClass.Heavy) so they run last, or check this page with POST /api/shadow/check.",
            audit: "law-budget",
            url: url);
    }

    internal static bool PageLawApplies(LawDefinition law, string pageUrl, string pageHost)
    {
        if (!law.UsesPageFacts)
            return false;
        if (!LawPathMatch.HostMatches(law.SiteFilter, pageHost))
            return false;
        if (law.Trigger == LawTriggerKind.Page
            && !LawPathMatch.PagePathMatches(law.TriggerPattern, pageUrl))
            return false;
        return true;
    }

    private async Task<int> RunHeavyQuicktestsAsync(CancellationToken ct)
    {
        if (_context?.NestedQuicktestRunner == null)
            return 0;

        var count = 0;
        foreach (var meta in QuicktestCatalog.Embedded.Where(q =>
                     q.IsReadOnlyEffects && _shadow!.Config.HeavyQuicktests.Contains(q.Leaf)))
        {
            if (LawCatalogScript.TryGetQuicktestResourceLawSourceKey(meta.ResourceName, out var lawSource))
            {
                await RunLawCatalogAsShadowFindingAsync(meta.Leaf, lawSource, ct);
                count++;
                continue;
            }

            var code = await LoadQuicktestCodeAsync(meta.ResourceName, ct);
            if (code == null) continue;
            await RunQuicktestAsShadowFindingAsync(meta.Leaf, code, ct);
            count++;
        }

        return count;
    }

    private static bool IsHttpDocumentUrl(string url) =>
        url.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
        || url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

    private async Task RunLightQuicktestsAsync(CancellationToken ct)
    {
        if (_context?.NestedQuicktestRunner == null)
            return;
        if (_shadow!.Config.LightQuicktests.Count == 0)
            return;

        foreach (var meta in QuicktestCatalog.ResolveLightRunList(_shadow.Config.LightQuicktests))
        {
            if (LawCatalogScript.TryGetQuicktestResourceLawSourceKey(meta.ResourceName, out var lawSource))
            {
                await RunLawCatalogAsShadowFindingAsync(meta.Leaf, lawSource, ct);
                continue;
            }

            var code = await LoadQuicktestCodeAsync(meta.ResourceName, ct);
            if (code == null) continue;
            await RunQuicktestAsShadowFindingAsync(meta.Leaf, code, ct);
        }
    }

    private async Task RunLawCatalogAsShadowFindingAsync(string leaf, string sourceKey, CancellationToken ct)
    {
        if (_context == null)
            return;

        try
        {
            var summary = await CheckLawsAsync(
                scope: LawCheckScope.AllLoaded,
                includeTraffic: true,
                sourceFile: sourceKey,
                ct: ct);
            var problems = summary.Results
                .Where(r => r.Verdict is LawVerdict.Fail or LawVerdict.Error)
                .ToList();
            if (problems.Count == 0)
                return;

            _shadow?.AddCustomFinding(
                Severity.Medium,
                $"Law catalog check: {leaf}",
                $"{problems.Count} Law(s) failed from {sourceKey}.",
                audit: $"quicktest:{leaf}",
                url: await _context.GetCurrentUrl());
        }
        catch (Exception ex)
        {
            _shadow?.AddCustomFinding(
                Severity.Medium,
                $"Law catalog check failed: {leaf}",
                ex.Message,
                audit: $"quicktest:{leaf}",
                url: await _context.GetCurrentUrl());
        }
    }

    private async Task RunQuicktestAsShadowFindingAsync(string leaf, string code, CancellationToken ct)
    {
        if (_context?.NestedQuicktestRunner == null)
            return;

        var passBefore = _context.Assert.PassCount;
        var failBefore = _context.Assert.FailCount;
        try
        {
            await _context.NestedQuicktestRunner(code, ct);
        }
        catch (Exception ex)
        {
            _shadow?.AddCustomFinding(
                Severity.Medium,
                $"Quicktest failed: {leaf}",
                ex.Message,
                audit: $"quicktest:{leaf}",
                url: await _context.GetCurrentUrl());
            return;
        }

        var newFails = _context.Assert.FailCount - failBefore;
        if (newFails > 0)
        {
            _shadow?.AddCustomFinding(
                Severity.Medium,
                $"Quicktest assertions failed: {leaf}",
                $"{newFails} assertion(s) failed during Shadow quicktest run.",
                audit: $"quicktest:{leaf}",
                url: await _context.GetCurrentUrl());
        }
    }

    public static bool IsUserLawSource(string? sourceFile)
    {
        if (string.IsNullOrWhiteSpace(sourceFile))
            return false;
        if (sourceFile.StartsWith("embedded:", StringComparison.OrdinalIgnoreCase))
            return false;
        if (sourceFile.Equals("(script-console)", StringComparison.OrdinalIgnoreCase))
            return false;
        if (sourceFile.Equals("(validate)", StringComparison.OrdinalIgnoreCase))
            return false;

        try
        {
            var full = Path.GetFullPath(sourceFile);
            var folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(UserLawsFolder)) + Path.DirectorySeparatorChar;
            return full.StartsWith(folder, StringComparison.OrdinalIgnoreCase) && File.Exists(full);
        }
        catch
        {
            return false;
        }
    }

    public static string ResolveUserLawPath(string fileName)
    {
        EnsureUserLawsFolder();
        var name = fileName.Trim();
        foreach (var c in Path.GetInvalidFileNameChars())
            name = name.Replace(c, '_');
        if (!name.EndsWith(".csx", StringComparison.OrdinalIgnoreCase))
            name += ".csx";
        return Path.Combine(UserLawsFolder, name);
    }

    public async Task<(bool ok, IReadOnlyList<string> errors, string? path)> ReplaceUserLawFileAsync(
        string fileName,
        string code,
        CancellationToken ct = default)
    {
        code = LawCodeGenerator.StripConsoleRunnerLines(code);
        if (string.IsNullOrWhiteSpace(code))
            return (false, new[] { "Law code is empty." }, null);

        var path = ResolveUserLawPath(fileName);
        var (valid, errors) = await Loader.ValidateAgainstRegistryAsync(code, Registry, path, ct);
        if (!valid)
            return (false, errors, path);

        await File.WriteAllTextAsync(path, code.TrimEnd() + Environment.NewLine, ct);
        await Loader.LoadFileAsync(path, ct);
        _shadow?.Config.EnsureLawSourceActive(path);
        return (true, Array.Empty<string>(), path);
    }

    public async Task<(bool ok, string? error)> AppendUserLawSourceAsync(
        string fileName,
        string code,
        CancellationToken ct = default)
    {
        code = LawCodeGenerator.StripConsoleRunnerLines(code);
        if (string.IsNullOrWhiteSpace(code))
            return (false, "Law code is empty.");

        var path = ResolveUserLawPath(fileName);
        var merged = File.Exists(path)
            ? await File.ReadAllTextAsync(path, ct) + Environment.NewLine + code.Trim() + Environment.NewLine
            : code.TrimEnd() + Environment.NewLine;

        var (valid, errors) = await Loader.ValidateAgainstRegistryAsync(merged, Registry, path, ct);
        if (!valid)
            return (false, string.Join("; ", errors));

        if (File.Exists(path))
            await File.AppendAllTextAsync(path, Environment.NewLine + code.Trim() + Environment.NewLine, ct);
        else
            await File.WriteAllTextAsync(path, merged, ct);

        await Loader.LoadFileAsync(path, ct);
        _shadow?.Config.EnsureLawSourceActive(path);
        return (true, null);
    }

    public async Task<bool> DeleteUserLawByFileNameAsync(string fileName, CancellationToken ct = default)
    {
        var path = ResolveUserLawPath(fileName);
        return await DeleteUserLawFileAsync(path, ct);
    }

    /// <summary>Removes a user Law file and unloads its definitions from the registry.</summary>
    public async Task<bool> DeleteUserLawFileAsync(string sourceFilePath, CancellationToken ct = default)
    {
        if (!IsUserLawSource(sourceFilePath))
            return false;

        Registry.RemoveSource(sourceFilePath);
        Loader.ForgetFile(sourceFilePath);
        _shadow?.Config.RemoveLawSourceKey(sourceFilePath);
        if (File.Exists(sourceFilePath))
            File.Delete(sourceFilePath);

        await Task.CompletedTask;
        return true;
    }

    public async Task<(string? path, bool createdNew)> CopyEmbeddedLawToUserAsync(string sourceFileKey, CancellationToken ct = default)
    {
        const string prefix = "embedded:";
        if (!sourceFileKey.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return (null, false);

        var virtualName = sourceFileKey[prefix.Length..];
        var resourceName = Assembly.GetExecutingAssembly().GetManifestResourceNames()
            .FirstOrDefault(n => n.Contains(virtualName.Replace('\\', '.').Replace(".csx", ""), StringComparison.OrdinalIgnoreCase)
                                 && n.EndsWith(".csx") && n.Contains(".Laws.", StringComparison.Ordinal));
        if (resourceName == null)
            return (null, false);

        await using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName);
        if (stream == null) return (null, false);
        using var reader = new StreamReader(stream);
        var code = await reader.ReadToEndAsync(ct);

        EnsureUserLawsFolder();
        var fileName = Path.GetFileName(virtualName);
        if (!fileName.EndsWith(".csx", StringComparison.OrdinalIgnoreCase))
            fileName += ".csx";
        var dest = Path.Combine(UserLawsFolder, fileName);
        var createdNew = !File.Exists(dest);
        if (createdNew)
            await File.WriteAllTextAsync(dest, code, ct);
        else
            await File.AppendAllTextAsync(dest, Environment.NewLine + Environment.NewLine + code.Trim() + Environment.NewLine, ct);

        await Loader.LoadFileAsync(dest, ct);
        if (createdNew)
            _shadow?.Config.EnsureLawSourceActive(dest);
        return (dest, createdNew);
    }

    private static async Task<string?> LoadQuicktestCodeAsync(string resourceName, CancellationToken ct)
    {
        await using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName);
        if (stream == null) return null;
        using var reader = new StreamReader(stream);
        return await reader.ReadToEndAsync(ct);
    }
}
