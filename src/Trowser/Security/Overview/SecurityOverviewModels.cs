using System.Text.Json.Serialization;
using Trowser.Security.Orchestration;

namespace Trowser.Security.Overview;

/// <summary>Outcome of one finding or one section of the security overview.</summary>
public static class OverviewVerdict
{
    /// <summary>Likely exploitable: fails the scan.</summary>
    public const string Fail = "fail";
    /// <summary>Hygiene issue or unconfirmed lead: reported, does not fail the scan.</summary>
    public const string Warn = "warn";
    /// <summary>Context only.</summary>
    public const string Info = "info";
    public const string Pass = "pass";
    /// <summary>The section did not run (mode, no data, error). Never counts as a pass.</summary>
    public const string NotTested = "not-tested";

    public static int Rank(string? verdict) => verdict switch
    {
        Fail => 3,
        Warn => 2,
        NotTested => 1,
        _ => 0
    };
}

/// <summary>Section ids accepted by <see cref="SecurityOverviewOptions.Sections"/>.</summary>
public static class OverviewSections
{
    public const string Secrets = "secrets";
    public const string Libraries = "libraries";
    public const string Headers = "headers";
    public const string Cookies = "cookies";
    public const string Session = "session";
    public const string Transport = "transport";
    public const string Cors = "cors";
    public const string Cache = "cache";
    public const string Exposure = "exposure";
    public const string Clickjacking = "clickjacking";
    public const string Methods = "methods";
    public const string ClientLeads = "client";
    public const string SiteWide = "sitewide";

    /// <summary>Report order. Page sections run in this order; <see cref="Network"/> sections run beside them.</summary>
    public static readonly string[] All =
    [
        Cookies, Headers, Session, Secrets, Libraries, Transport, Cors, Cache, Exposure, Clickjacking, Methods,
        ClientLeads, SiteWide
    ];

    /// <summary>Sections that only send their own HTTP probes, so they can run in parallel with the page sections.</summary>
    public static readonly IReadOnlySet<string> Network =
        new HashSet<string>([Cors, Cache, Exposure, Methods], StringComparer.OrdinalIgnoreCase);

    public static string Title(string id) => id switch
    {
        Secrets => "Secrets",
        Libraries => "JavaScript libraries",
        Headers => "Security headers",
        Cookies => "Cookies",
        Session => "Session",
        Transport => "Transport (HTTPS, TLS, mixed content)",
        Cors => "CORS",
        Cache => "Caching of private data",
        Exposure => "Exposed files and information",
        Clickjacking => "Clickjacking",
        Methods => "HTTP methods",
        ClientLeads => "Client-side leads",
        SiteWide => "Other pages (Shadow)",
        _ => id
    };
}

/// <summary>Options for <c>RunSecurityOverview</c>, <c>POST /api/security</c>, and <c>browser_security</c>.</summary>
public sealed class SecurityOverviewOptions
{
    /// <summary>
    /// <c>safe</c> (default): GET, HEAD, OPTIONS and TRACE only, no request bodies.
    /// <c>active</c>: also probes PUT, DELETE and PATCH on the document URL.
    /// <c>passive</c>: no requests at all; only captured traffic and the page.
    /// </summary>
    public SafetyMode SafetyMode { get; set; } = SafetyMode.Safe;

    /// <summary>Sections to run (null or empty: all). Ids in <see cref="OverviewSections.All"/>.</summary>
    public List<string>? Sections { get; set; }

    /// <summary>Sections to skip.</summary>
    public List<string>? SkipSections { get; set; }

    /// <summary>
    /// Overall time budget. Sections run in parallel; a section still running when it runs out is NOT TESTED,
    /// and path checks stop early with a coverage note.
    /// </summary>
    public int MaxSeconds { get; set; } = 45;

    /// <summary>
    /// Cap on the overview's own probe requests (CORS, cache, exposed paths, redirect, cookie check).
    /// Checks past the cap are skipped with a coverage note. Path discovery counts toward it.
    /// </summary>
    public int MaxRequests { get; set; } = 150;

    /// <summary>Use per-host memory: new and fixed since last run, triage states.</summary>
    public bool UseMemory { get; set; } = true;

    /// <summary>Include findings Shadow collected on other pages of the same host.</summary>
    public bool IncludeShadow { get; set; } = true;

    /// <summary>Run the path wordlist in the exposure section.</summary>
    public bool IncludeDiscovery { get; set; } = true;

    /// <summary>Discovery wordlist (default <c>common</c>).</summary>
    public string Wordlist { get; set; } = "common";

    /// <summary>Extra paths to check for exposed files, for example <c>/backup.zip</c>.</summary>
    public List<string>? ExtraPaths { get; set; }

    /// <summary>Cookie names that hold the login session, when the name heuristics miss them.</summary>
    public List<string>? AuthCookieNames { get; set; }

    /// <summary>Cookie names that are not auth cookies even if the name looks like one.</summary>
    public List<string>? IgnoreCookieNames { get; set; }

    /// <summary>A finding fails the scan from this severity (default medium).</summary>
    public string MinSeverity { get; set; } = "medium";

    /// <summary>A finding fails the scan from this confidence (default likely).</summary>
    public string MinConfidence { get; set; } = SecurityConfidence.Likely;

    public bool Runs(string section)
    {
        if (SkipSections?.Any(s => s.Equals(section, StringComparison.OrdinalIgnoreCase)) == true)
            return false;
        return Sections == null || Sections.Count == 0
               || Sections.Any(s => s.Equals(section, StringComparison.OrdinalIgnoreCase));
    }
}

/// <summary>One finding of the overview, already judged.</summary>
public sealed class SecurityOverviewFinding
{
    public string Section { get; set; } = "";
    public string Category { get; set; } = "";
    public string Title { get; set; } = "";
    /// <summary>info, low, medium, high, critical.</summary>
    public string Severity { get; set; } = "info";
    public string Confidence { get; set; } = SecurityConfidence.Likely;
    /// <summary>exploitable, hygiene, informational.</summary>
    public string Tier { get; set; } = SecurityFindingTier.Informational;
    /// <summary>fail, warn or info, after triage.</summary>
    public string Verdict { get; set; } = OverviewVerdict.Info;
    public string? Endpoint { get; set; }
    /// <summary>What was observed. Page-derived, so escape it before writing it into HTML.</summary>
    public string? Evidence { get; set; }
    /// <summary>Why it matters, in one sentence.</summary>
    public string? Why { get; set; }
    /// <summary>How to fix it.</summary>
    public string? Fix { get; set; }
    /// <summary>Quicktest or tool to run next.</summary>
    public string? Next { get; set; }
    /// <summary>Stable id across runs (section, category, endpoint pattern, evidence key). Never contains a secret.</summary>
    public string Fingerprint { get; set; } = "";
    /// <summary>First seen in this run, while earlier runs exist.</summary>
    public bool IsNew { get; set; }
    /// <summary>open, accepted or ignored (from per-host memory).</summary>
    public string? Triage { get; set; }
    /// <summary>Verdict before triage; differs from <see cref="Verdict"/> when the finding was accepted or ignored.</summary>
    public string? OriginalVerdict { get; set; }

    [JsonIgnore]
    public bool IsSuppressed => Triage is SecurityOverviewMemory.StateAccepted or SecurityOverviewMemory.StateIgnored;

    public UnifiedSecurityFinding ToUnified() => UnifiedSecurityFinding.Create(
        Category, Title, Severity, Confidence, endpoint: Endpoint, evidence: Evidence, tier: Tier,
        nextActions: string.IsNullOrEmpty(Next) ? null : [Next], id: Fingerprint,
        extra: new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
        {
            ["section"] = Section,
            ["verdict"] = Verdict,
            ["fix"] = Fix,
            ["why"] = Why
        });

    public override string ToString() =>
        $"[{Verdict.ToUpperInvariant()}] [{Severity.ToUpperInvariant()}] {Title}" + (Endpoint != null ? $" — {Endpoint}" : "");
}

public sealed class SecurityOverviewSection
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    /// <summary>pass, warn, fail, info or not-tested.</summary>
    public string Verdict { get; set; } = OverviewVerdict.Pass;
    /// <summary>Why the section was not tested, or a one-line summary.</summary>
    public string? Reason { get; set; }
    public int ElapsedMs { get; set; }
    public List<SecurityOverviewFinding> Findings { get; set; } = [];
    /// <summary>Coverage notes: what was checked, what was skipped.</summary>
    public List<string> Notes { get; set; } = [];
}

/// <summary>A FAIL or WARN from the previous run that no longer appears.</summary>
public sealed class FixedFinding
{
    public string Fingerprint { get; set; } = "";
    public string Section { get; set; } = "";
    public string Title { get; set; } = "";
    public string? LastVerdict { get; set; }
}

public sealed class SecurityOverviewResult
{
    public string Url { get; set; } = "";
    public string Host { get; set; } = "";
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public string SafetyMode { get; set; } = "safe";
    /// <summary>cookie, bearer, cookie+bearer, or none.</summary>
    public string AuthMechanism { get; set; } = "none";
    public bool LoggedIn { get; set; }
    public List<string> AuthCookies { get; set; } = [];
    /// <summary>
    /// How the login cookies were confirmed: <c>confirmed</c> (removing them changed a GET), <c>not-confirmed</c>
    /// (no change, so cookie FAILs are lowered to WARN), <c>declared</c> (set by a login response or named in options),
    /// <c>not-run</c> (passive mode or no candidates).
    /// </summary>
    public string AuthCookieCheck { get; set; } = "not-run";
    public List<string> TechStack { get; set; } = [];
    public int ElapsedMs { get; set; }
    /// <summary>Probe requests the overview sent itself (path discovery included; Retire and secrets fetches not).</summary>
    public int Requests { get; set; }
    public List<SecurityOverviewSection> Sections { get; set; } = [];

    public int FailCount => AllFindings.Count(f => f.Verdict == OverviewVerdict.Fail);
    public int WarnCount => AllFindings.Count(f => f.Verdict == OverviewVerdict.Warn);
    public int InfoCount => AllFindings.Count(f => f.Verdict == OverviewVerdict.Info);
    public int NewCount => AllFindings.Count(f => f.IsNew && f.Verdict is OverviewVerdict.Fail or OverviewVerdict.Warn);
    public int SuppressedCount => AllFindings.Count(f => f.IsSuppressed);
    public int NotTestedCount => Sections.Count(s => s.Verdict == OverviewVerdict.NotTested);

    /// <summary>True when nothing fails. Warnings and NOT TESTED sections do not change it.</summary>
    public bool IsClean => FailCount == 0;

    /// <summary>Runs recorded for this host before this one (0 on the first run or without memory).</summary>
    public int PreviousRuns { get; set; }
    public List<FixedFinding> FixedSinceLastRun { get; set; } = [];

    /// <summary>What this scan never tests, with the quicktest that does.</summary>
    public List<string> NotCovered { get; set; } = [];
    /// <summary>Suggested next quicktests, with the reason.</summary>
    public List<string> NextQuicktests { get; set; } = [];
    public List<string> Warnings { get; set; } = [];

    [JsonIgnore]
    public IEnumerable<SecurityOverviewFinding> AllFindings => Sections.SelectMany(s => s.Findings);

    /// <summary>FAIL findings first, by severity, then WARN.</summary>
    public List<SecurityOverviewFinding> TopFindings(int max = 5) => AllFindings
        .Where(f => f.Verdict is OverviewVerdict.Fail or OverviewVerdict.Warn)
        .OrderByDescending(f => OverviewVerdict.Rank(f.Verdict))
        .ThenByDescending(f => SecurityOverviewPolicy.SeverityRank(f.Severity))
        .ThenByDescending(f => SecurityConfidence.Rank(f.Confidence))
        .Take(max)
        .ToList();

    public SecurityOverviewSection? Section(string id) =>
        Sections.FirstOrDefault(s => s.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
}
