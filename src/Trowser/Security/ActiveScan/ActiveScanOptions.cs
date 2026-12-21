using Options = Trowser.Security.AutoScanPipeline.AutoScanOptions;

namespace Trowser.Security.ActiveScan;

/// <summary>
/// Options for <c>RunActiveScan</c> / Quicktest "3 Active Scan": the few knobs a tester needs. Anything left at
/// 0 or empty takes the depth default. Converted to <see cref="AutoScanPipeline.AutoScanOptions"/> by
/// <see cref="ActiveScanDefaults.ToAutoScanOptions"/>.
/// </summary>
public sealed class ActiveScanOptions
{
    /// <summary>quick (~1.5 min), standard (~3 min, default) or thorough (~15 min, all checks). Budgets are estimates: a check in flight finishes its current request, so a run can end a little late.</summary>
    public string Depth { get; set; } = AutoScanDepthProfile.Standard;

    /// <summary>Wall-clock limit in seconds. 0 = depth default (90 / 180 / 900).</summary>
    public int MaxSeconds { get; set; }

    /// <summary>Probe request limit. 0 = depth default (400 / 1000 / 4000).</summary>
    public int MaxRequests { get; set; }

    /// <summary>How many endpoints to test, best first. 0 = depth default (12, thorough 30).</summary>
    public int MaxEndpoints { get; set; }

    /// <summary>Only test paths matching these globs, e.g. "/api/*". Empty = everything seen in traffic.</summary>
    public List<string> Scope { get; set; } = [];

    /// <summary>Never test paths matching these globs, e.g. "/admin/*". Logout URLs are always skipped.</summary>
    public List<string> SkipPaths { get; set; } = [];

    /// <summary>Path globs of resources that are public by design (e.g. "/api/products/*"). IDOR findings there are not reported.</summary>
    public List<string> KnownPublicIds { get; set; } = [];

    /// <summary>Re-test only what the last scan of this host found and still open (same checks and endpoints) to confirm a fix.</summary>
    public bool Retest { get; set; }

    /// <summary>Out-of-band domain you control for SSRF callback probes. Default: Trowser's built-in detector domain.</summary>
    public string? CallbackDomain { get; set; }

    /// <summary>
    /// Allow checks that write data (stored XSS/SSTI, mass assignment, admin-function and prototype-pollution
    /// probes, file upload, JSON CSRF replays). Off by default: use it only on a test system.
    /// </summary>
    public bool AllowWrites { get; set; }

    /// <summary>Run only these checks (names in <see cref="ActiveScanDefaults.CheckNames"/>). Empty = depth default set.</summary>
    public List<string> OnlyChecks { get; set; } = [];

    /// <summary>Leave out these checks.</summary>
    public List<string> SkipChecks { get; set; } = [];

    /// <summary>Lowest confidence that FAILs: confirmed (default), likely or tentative.</summary>
    public string MinConfidence { get; set; } = SecurityConfidence.Confirmed;

    /// <summary>Test just this one URL (must be in the network log), optionally with <see cref="TargetMethod"/>.</summary>
    public string? TargetUrl { get; set; }

    public string? TargetMethod { get; set; }

    /// <summary>Host to scan; default is the current page's host.</summary>
    public string? Host { get; set; }
}

/// <summary>Depth defaults and the check table shared by the script API and <c>POST /api/security/active-scan</c>.</summary>
public static class ActiveScanDefaults
{
    private sealed record Check(string Name, string? RestFlag, Action<Options, bool> Set, string Writes = "");

    /// <summary>Check name, REST include flag, setter. <c>Writes</c> non-empty = sends state-changing requests.</summary>
    private static readonly Check[] Checks =
    [
        new("sqli", "includeSqli", (o, v) => o.IncludeSqli = v),
        new("sqli-login", "includeSqliLoginSweep", (o, v) => o.IncludeSqliLoginSweep = v),
        new("xss", "includeXss", (o, v) => o.IncludeXss = v),
        new("xss-dom", "includeXssDom", (o, v) => o.IncludeXssDom = v),
        new("xss-stored", "includeXssStored", (o, v) => o.IncludeXssStored = v, "posts comments/messages"),
        new("cmd", "includeCmdCanary", (o, v) => o.IncludeCmdCanary = v),
        new("ssti", "includeSsti", (o, v) => { o.IncludeSsti = v; o.IncludeSstiPolyglot = v; }),
        new("ssti-stored", "includeSstiStored", (o, v) => o.IncludeSstiStored = v, "updates a profile field"),
        new("path-traversal", "includePathTraversal", (o, v) => o.IncludePathTraversal = v),
        new("ssrf", "includeSsrf", (o, v) => o.IncludeSsrf = v),
        new("open-redirect", "includeOpenRedirect", (o, v) => o.IncludeOpenRedirect = v),
        new("idor", "includeIdor", (o, v) => o.IncludeIdor = v),
        new("csrf", "includeCsrf", (o, v) => o.IncludeCsrf = v),
        new("nosql", "includeNosql", (o, v) => o.IncludeNosql = v),
        new("ldap", "includeLdap", (o, v) => o.IncludeLdap = v),
        new("cache", "includeCacheMap", (o, v) => o.IncludeCacheMap = v),
        new("passive", null, (o, v) => o.IncludePassiveNetworkRecall = v),
        new("csti", "includeCsti", (o, v) => o.IncludeCsti = v ? null : false),
        new("parser-probe", "includeParserProbe", (o, v) => o.IncludeParserProbe = v ? null : false),
        new("nextjs-rsc", "includeNextJsRscScan", (o, v) => o.IncludeNextJsRscScan = v ? null : false),
        new("jwt", "includeJwtAcceptanceSweep", (o, v) => o.IncludeJwtAcceptanceSweep = v),
        new("auth-enforcement", "includeAuthEnforcement", (o, v) => o.IncludeAuthEnforcement = v),
        new("host-header", "includeHostHeader", (o, v) => o.IncludeHostHeader = v),
        new("crlf", "includeCrlf", (o, v) => o.IncludeCrlf = v),
        new("mass-assignment", "includeMassAssignment", (o, v) => o.IncludeMassAssignment = v, "sends extra fields on writes"),
        new("bfla", "includeBflaAdminProbe", (o, v) => o.IncludeBflaAdminProbe = v, "calls admin functions"),
        new("prototype-pollution", "includePrototypePollution", (o, v) => o.IncludePrototypePollution = v, "posts __proto__ payloads"),
        new("cache-deception", "includeCacheDeception", (o, v) => o.IncludeCacheDeception = v),
        new("deserialization", "includeDeserializationScan", (o, v) => o.IncludeDeserializationScan = v),
        new("file-upload", "includeFileUploadScan", (o, v) => o.IncludeFileUploadScan = v, "uploads files"),
        new("rest-scaffold", "includeRestScaffold", (o, v) => o.IncludeRestScaffold = v),
        new("path-filter-bypass", "includePathFilterBypass", (o, v) => o.IncludePathFilterBypass = v),
        new("auth-bypass-pivot", "includeAuthBypassPivot", (o, v) => o.IncludeAuthBypassPivot = v),
        .. ActiveScanIntakeChecks.Names.Select(n => new Check(n, null, (o, v) => o.SetIntakeCheck(n, v),
            ActiveScanIntakeChecks.WriteDescriptions.GetValueOrDefault(n, ""))),
    ];

    private static readonly HashSet<string> QuickSet = new(StringComparer.OrdinalIgnoreCase)
    {
        "sqli", "sqli-login", "xss", "xss-dom", "cmd", "ssti", "path-traversal", "ssrf", "open-redirect", "idor",
        "nosql", "passive", "csti", "jwt", "auth-enforcement"
    };

    private static readonly HashSet<string> StandardExtra = new(StringComparer.OrdinalIgnoreCase)
    {
        "csrf", "cache", "parser-probe", "nextjs-rsc", "host-header", "crlf",
        "trusted-header-bypass", "cookie-prefix-bypass", "forced-error", "xssi", "cors", "graphql", "websocket", "sse"
    };

    private static readonly HashSet<string> ThoroughExtra = new(StringComparer.OrdinalIgnoreCase)
    {
        "ldap", "cache-deception", "deserialization", "rest-scaffold", "path-filter-bypass", "auth-bypass-pivot",
        "http-methods", "missing-parameter", "swaggering"
    };

    /// <summary>Check name for a scanner or finding name (e.g. cmd-canary and command-injection are both "cmd"). Null when unknown.</summary>
    public static string? CheckForScanner(string? scanner)
    {
        if (string.IsNullOrEmpty(scanner)) return null;
        var name = scanner.ToLowerInvariant() switch
        {
            "sqli-login-sweep" => "sqli-login",
            "cmd-canary" or "command-injection" or "rce-indicator" or "callback-reflection" or "callback-browser-hit" => "cmd",
            "ssti-polyglot" or "ssti-confirmed" => "ssti",
            "csti-confirmed" => "csti",
            "cache-map" => "cache",
            "jwt-acceptance-sweep" or "jwt-header-abuse" => "jwt",
            "mass-assignment-patch" or "mass-assignment-register" => "mass-assignment",
            "bfla-admin" => "bfla",
            "deserialization-scan" or "deserialization-suspected" or "rce-deserialization" or "deserialization-dos" => "deserialization",
            "file-upload-scan" or "file-upload-oversize" or "file-upload-wrong-type" or "file-upload-polyglot"
                or "file-upload-spa-shell" or "xxe-upload" => "file-upload",
            "nextjs-rsc-scan" or "nextjs-rsc-rce" => "nextjs-rsc",
            "parser-differential" or "content-type-confusion" => "parser-probe",
            "passive-network-recall" => "passive",
            var s => s
        };
        return CheckNames.Contains(name, StringComparer.OrdinalIgnoreCase) ? name : null;
    }

    /// <summary>All check names accepted by <see cref="ActiveScanOptions.OnlyChecks"/> / <see cref="ActiveScanOptions.SkipChecks"/>.</summary>
    public static IReadOnlyList<string> CheckNames { get; } = Checks.Select(c => c.Name).ToList();

    /// <summary>Checks that send state-changing requests, with what they do (off unless AllowWrites).</summary>
    public static IReadOnlyDictionary<string, string> WriteChecks { get; } =
        Checks.Where(c => c.Writes != "").ToDictionary(c => c.Name, c => c.Writes, StringComparer.OrdinalIgnoreCase);

    public static int DefaultSeconds(string? depth) => AutoScanDepthProfile.Normalize(depth) switch
    {
        AutoScanDepthProfile.Quick => 90,
        AutoScanDepthProfile.Thorough => 900,
        _ => 180
    };

    public static int DefaultRequests(string? depth) => AutoScanDepthProfile.Normalize(depth) switch
    {
        AutoScanDepthProfile.Quick => 400,
        AutoScanDepthProfile.Thorough => 4000,
        _ => 1000
    };

    public static int DefaultEndpoints(string? depth) =>
        AutoScanDepthProfile.Normalize(depth) == AutoScanDepthProfile.Thorough ? 30 : 12;

    /// <summary>The checks a depth runs by default.</summary>
    public static IReadOnlyList<string> DefaultChecks(string? depth, bool allowWrites)
    {
        var d = AutoScanDepthProfile.Normalize(depth);
        return Checks.Select(c => c.Name).Where(n =>
                (WriteChecks.ContainsKey(n)
                    ? allowWrites && (ThoroughExtra.Contains(n)
                        ? d == AutoScanDepthProfile.Thorough
                        : d != AutoScanDepthProfile.Quick || n is "xss-stored" or "ssti-stored")
                    : QuickSet.Contains(n)
                      || (d != AutoScanDepthProfile.Quick && StandardExtra.Contains(n))
                      || (d == AutoScanDepthProfile.Thorough && ThoroughExtra.Contains(n))))
            .ToList();
    }

    /// <summary>Build engine options for a tester-facing active scan.</summary>
    public static Options ToAutoScanOptions(ActiveScanOptions a)
    {
        var o = new Options
        {
            Host = a.Host,
            TargetUrl = a.TargetUrl,
            TargetMethod = a.TargetMethod,
            ScanDepth = AutoScanDepthProfile.Normalize(a.Depth),
            ConfirmBackend = true,
            MinConfidence = SecurityConfidence.Normalize(a.MinConfidence),
            IncludePaths = a.Scope.ToList(),
            ExcludePaths = a.SkipPaths.ToList(),
            KnownPublicIds = a.KnownPublicIds.ToList(),
            Retest = a.Retest,
            CallbackDomain = a.CallbackDomain
        };
        ApplyBudget(o, a.MaxSeconds, a.MaxRequests, a.MaxEndpoints);
        ApplyCheckSet(o, a.AllowWrites, _ => false);
        ApplyCheckLists(o, a.OnlyChecks, a.SkipChecks);
        return o;
    }

    /// <summary>Time, request and endpoint limits plus the probe gate. 0 = depth default.</summary>
    public static void ApplyBudget(Options o, int maxSeconds, int maxRequests, int maxEndpoints)
    {
        var depth = AutoScanDepthProfile.Normalize(o.ScanDepth);
        o.MaxStepSeconds = maxSeconds > 0 ? maxSeconds : DefaultSeconds(depth);
        o.MaxEndpoints = maxEndpoints > 0 ? maxEndpoints : DefaultEndpoints(depth);
        o.Gate = new ProbeGateOptions
        {
            MaxRequests = maxRequests > 0 ? maxRequests : DefaultRequests(depth),
            // Thorough keeps full timeouts so slow time-based payloads still land.
            AdaptiveTimeouts = depth != AutoScanDepthProfile.Thorough
        };
        if (depth != AutoScanDepthProfile.Thorough)
            o.TimeoutMs = Math.Min(o.TimeoutMs, 10_000);
    }

    /// <summary>
    /// Set every check to the depth default unless <paramref name="isExplicit"/> says the caller set its REST flag.
    /// Also sets the write-related engine switches (scaffolds, IDOR verbs, JSON CSRF replay).
    /// </summary>
    public static void ApplyCheckSet(Options o, bool allowWrites, Func<string, bool> isExplicit)
    {
        var depth = AutoScanDepthProfile.Normalize(o.ScanDepth);
        o.AllowWrites = allowWrites;
        var on = new HashSet<string>(DefaultChecks(depth, allowWrites), StringComparer.OrdinalIgnoreCase);
        foreach (var c in Checks)
        {
            if (c.RestFlag != null && isExplicit(c.RestFlag)) continue;
            // jwt: REST decides from the traffic (auth seen) when not explicit; scripts use the same rule in RunAsync.
            c.Set(o, on.Contains(c.Name));
        }

        o.ApplyDepthScannerPresets = false;
        var thorough = depth == AutoScanDepthProfile.Thorough;
        if (!isExplicit("allowGenericScaffold")) o.AllowGenericScaffold = thorough;
        o.AllowAutoRestScaffoldOnSparseSurface = thorough;
        if (!isExplicit("includeIdorMutatingProbes")) o.IncludeIdorMutatingProbes = false;
        if (!isExplicit("idorReadOnlyProbes")) o.IdorReadOnlyProbes = !allowWrites;
        if (!isExplicit("includeJsonApiProbing")) o.IncludeJsonApiProbing = allowWrites;
        if (!isExplicit("includeCsrfCorrelations")) o.IncludeCsrfCorrelations = depth != AutoScanDepthProfile.Quick;
        if (!isExplicit("includeMassAssignmentPatch")) o.IncludeMassAssignmentPatch = allowWrites && thorough;
        if (!isExplicit("includeMassAssignmentRegister")) o.IncludeMassAssignmentRegister = false;
        if (!isExplicit("massAssignmentVerifyPersistence")) o.MassAssignmentVerifyPersistence = allowWrites;
    }

    /// <summary>Apply onlyChecks (replace the set) then skipChecks. Throws on an unknown name.</summary>
    public static void ApplyCheckLists(Options o, IReadOnlyCollection<string>? only, IReadOnlyCollection<string>? skip)
    {
        var byName = Checks.ToDictionary(c => c.Name, StringComparer.OrdinalIgnoreCase);
        Check Find(string name) => byName.TryGetValue(name.Trim(), out var c)
            ? c
            : throw new ArgumentException($"Unknown check '{name}'. Known checks: {string.Join(", ", CheckNames)}.");

        if (only is { Count: > 0 })
        {
            var wanted = only.Select(Find).ToHashSet();
            foreach (var c in Checks)
                c.Set(o, wanted.Contains(c));
        }
        foreach (var name in skip ?? [])
            Find(name).Set(o, false);
    }
}
