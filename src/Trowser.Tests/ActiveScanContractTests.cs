using System.Text.RegularExpressions;
using Trowser.Security.ActiveScan;
using Xunit;

namespace Trowser.Tests;

/// <summary>Source contract: every scanner name Active Scan can put on a finding has its own policy case.</summary>
public class ActiveScanContractTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Trowser.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static string Security => Path.Combine(RepoRoot(), "src", "Trowser", "Security");

    // Labels on SkippedEndpointInfo, not on findings.
    private static readonly HashSet<string> NotFindingScanners = new(StringComparer.Ordinal) { "all", "plan", "probe-gate" };

    // Probes whose finding Category becomes the AutoScanFinding.Scanner (`Scanner = f.Category` in AutoScanPipeline).
    private static readonly string[] CategorySources =
    [
        "CmdCanaryProbe.cs", "DeserializationScanProbe.cs", "FileUploadScanProbe.cs", "UploadXxeProbe.cs",
        "NextJsRscScanProbe.cs", "ParserProbe.cs", "ParserProbeHeuristics.cs"
    ];

    private static readonly Regex[] CategoryPatterns =
    [
        new(@"\bCategory\s*=\s*""([^""]+)"""),
        new(@"\bCategory\s*=\s*[^,;]*?\?\s*""([^""]+)""\s*:\s*""([^""]+)"""),
        new(@"\bMakeFinding\(\s*""([^""]+)"""),
        new(@"\bTryRecordUploadFinding\(\s*\w+,\s*\w+,\s*\w+,\s*""([^""]+)"""),
        new(@"\bAddFinding\(\s*findings,\s*pt,[^""]*""[^""]*"",\s*""([^""]+)"""),
    ];

    internal static SortedSet<string> EmittedScanners()
    {
        var names = new SortedSet<string>(StringComparer.Ordinal);
        void AddAll(Regex rx, string text)
        {
            foreach (Match m in rx.Matches(text))
                for (var g = 1; g < m.Groups.Count; g++)
                    if (m.Groups[g].Success) names.Add(m.Groups[g].Value);
        }

        foreach (var file in Directory.EnumerateFiles(Security, "*.cs", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            AddAll(new Regex(@"\bScanner\s*=\s*""([^""]+)"""), text);
            AddAll(new Regex(@"\bforXss\s*\?\s*""([^""]+)""\s*:\s*""([^""]+)"""), text);
        }
        foreach (var file in Directory.EnumerateFiles(Path.Combine(Security, "ActiveScan"), "*.cs"))
            AddAll(new Regex(@"\bAdd\(result,\s*""([^""]+)"""), File.ReadAllText(file));
        foreach (var name in CategorySources)
        {
            var text = File.ReadAllText(Path.Combine(Security, name));
            foreach (var rx in CategoryPatterns) AddAll(rx, text);
        }
        names.ExceptWith(NotFindingScanners);
        return names;
    }

    private static HashSet<string> PolicyCases()
    {
        var text = File.ReadAllText(Path.Combine(Security, "ActiveScan", "ActiveScanPolicy.cs"));
        var start = text.IndexOf(" Judge(", StringComparison.Ordinal);
        var end = text.IndexOf("default:", start, StringComparison.Ordinal);
        Assert.True(start > 0 && end > start, "ActiveScanPolicy.Judge switch not found");
        return Regex.Matches(text[start..end], @"case\s+""([^""]+)""\s*:").Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);
    }

    [Fact]
    public void Policy_has_a_case_for_every_scanner_active_scan_emits()
    {
        var emitted = EmittedScanners();
        Assert.True(emitted.Count > 40, $"only {emitted.Count} scanner names found; the source patterns no longer match");
        Assert.Contains("xxe-upload", emitted);
        Assert.Contains("parser-differential", emitted);
        Assert.Contains("trusted-header-bypass", emitted);

        var missing = emitted.Except(PolicyCases()).ToList();
        Assert.True(missing.Count == 0, "ActiveScanPolicy.Judge has no case for: " + string.Join(", ", missing));
    }

    [Fact]
    public void Every_check_declares_its_request_cost()
    {
        var missing = ActiveScanDefaults.CheckNames.Where(n => !ActiveScanCheckCosts.Declared.ContainsKey(n)).ToList();
        Assert.True(missing.Count == 0, "No CheckCost for: " + string.Join(", ", missing));
        Assert.All(ActiveScanCheckCosts.Declared, kv => Assert.True(kv.Value.Typical <= kv.Value.Worst, kv.Key));
    }

    [Fact]
    public void Every_emitted_scanner_folds_onto_a_check_for_cost_and_memory()
    {
        // Context-only names that belong to no check.
        var noCheck = new HashSet<string>(StringComparer.Ordinal) { "correlation", "custom-probe", "deferred-injection" };
        var unmapped = EmittedScanners().Where(s => !noCheck.Contains(s) && ActiveScanDefaults.CheckForScanner(s) == null).ToList();
        Assert.True(unmapped.Count == 0, "CheckForScanner has no check for: " + string.Join(", ", unmapped));
    }
}
