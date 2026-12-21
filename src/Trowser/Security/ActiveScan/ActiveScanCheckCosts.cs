using Result = Trowser.Security.AutoScanPipeline.AutoScanResult;

namespace Trowser.Security.ActiveScan;

/// <summary>Probe requests one Active Scan check sends in a standard run: typical, and the most it should ever take.</summary>
public readonly record struct CheckCost(int Typical, int Worst);

/// <summary>
/// The cost half of the scanner contract: every check in <see cref="ActiveScanDefaults.CheckNames"/> declares its
/// request cost here, and <see cref="PerCheck"/> sums what each check actually spent in a run so the report can
/// put the two side by side. Kept as its own table, keyed by check name, so adding a check stays a one-line change.
/// </summary>
public static class ActiveScanCheckCosts
{
    /// <summary>
    /// Estimates at standard depth (12 endpoints). Refine from the per-check numbers the report prints
    /// (<c>requests</c> column) after a lab run; a run above <c>Worst</c> is flagged in the report.
    /// </summary>
    public static IReadOnlyDictionary<string, CheckCost> Declared { get; } = new Dictionary<string, CheckCost>(StringComparer.OrdinalIgnoreCase)
    {
        ["sqli"] = new(150, 600),
        ["sqli-login"] = new(20, 80),
        ["xss"] = new(80, 400),
        ["xss-dom"] = new(10, 60),
        ["xss-stored"] = new(10, 40),
        ["cmd"] = new(60, 300),
        ["ssti"] = new(60, 300),
        ["ssti-stored"] = new(10, 40),
        ["path-traversal"] = new(60, 300),
        ["ssrf"] = new(30, 150),
        ["open-redirect"] = new(30, 120),
        ["idor"] = new(30, 150),
        ["csrf"] = new(0, 20),
        ["nosql"] = new(40, 200),
        ["ldap"] = new(20, 100),
        ["cache"] = new(10, 60),
        ["passive"] = new(0, 0),
        ["csti"] = new(20, 120),
        ["parser-probe"] = new(30, 120),
        ["nextjs-rsc"] = new(2, 20),
        ["jwt"] = new(20, 100),
        ["auth-enforcement"] = new(15, 60),
        ["host-header"] = new(15, 60),
        ["crlf"] = new(15, 60),
        ["mass-assignment"] = new(10, 60),
        ["bfla"] = new(20, 80),
        ["prototype-pollution"] = new(10, 60),
        ["cache-deception"] = new(15, 90),
        ["deserialization"] = new(15, 80),
        ["file-upload"] = new(15, 90),
        ["rest-scaffold"] = new(30, 150),
        ["path-filter-bypass"] = new(30, 150),
        ["auth-bypass-pivot"] = new(20, 100),
        ["trusted-header-bypass"] = new(10, 60),
        ["cookie-prefix-bypass"] = new(4, 20),
        ["forced-error"] = new(10, 50),
        ["xssi"] = new(0, 10),
        ["cors"] = new(6, 30),
        ["graphql"] = new(6, 40),
        ["websocket"] = new(0, 10),
        ["sse"] = new(0, 0),
        ["http-methods"] = new(6, 30),
        ["missing-parameter"] = new(10, 50),
        ["swaggering"] = new(20, 150),
    };

    /// <summary>What one check spent in a run. <see cref="Requests"/> is null when the run had no probe gate.</summary>
    public sealed class Spend
    {
        public string Check { get; set; } = "";
        public int? Requests { get; set; }
        public int ElapsedMs { get; set; }
        public int Findings { get; set; }
        public CheckCost? Declared { get; set; }
        public bool OverWorst => Requests is { } r && Declared is { } d && r > d.Worst;
    }

    /// <summary>
    /// Sum <see cref="AutoScanPipeline.AutoScanResult.ScannerCosts"/> per check (scanner names folded onto check names
    /// with <see cref="ActiveScanDefaults.CheckForScanner"/>) and count the run's findings per check. Most expensive first.
    /// </summary>
    public static List<Spend> PerCheck(Result r)
    {
        static string Key(string scanner) => ActiveScanDefaults.CheckForScanner(scanner) ?? scanner;
        var findings = r.Findings.GroupBy(f => Key(f.Scanner), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        return r.ScannerCosts
            .GroupBy(c => Key(c.Scanner), StringComparer.OrdinalIgnoreCase)
            .Select(g => new Spend
            {
                Check = g.Key,
                Requests = g.Any(c => c.Requests != null) ? g.Sum(c => c.Requests ?? 0) : null,
                ElapsedMs = g.Sum(c => c.ElapsedMs),
                Findings = findings.GetValueOrDefault(g.Key),
                Declared = Declared.TryGetValue(g.Key, out var d) ? d : null
            })
            .OrderByDescending(s => s.Requests ?? 0)
            .ThenByDescending(s => s.ElapsedMs)
            .ToList();
    }
}
