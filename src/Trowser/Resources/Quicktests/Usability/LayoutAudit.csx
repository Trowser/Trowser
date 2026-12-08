// @title Layout Audit
// @shadow never
// @effects mutates
// Layout audit: cut-off, overlapping, covered and unreachable content at the current size, phone/tablet/desktop
// viewports, CSS breakpoint edges, 200% zoom layout, 200% text, WCAG text spacing and pseudo-translation.
// One run with a shared baseline; each section asserts only the problems that its pass introduced.

var url = await GetCurrentUrl();
Log($"Layout audit: {await GetTitle()}");
Log(url);
Log("");

var result = await CheckLayout(new LayoutOptions { Passes = ["quicktest"] });
Log(result.Summary);
foreach (var w in result.Warnings)
    Log($"  Note: {w}");
if (result.BreakpointWidthsTested.Count > 0)
    Log($"Breakpoint widths tested: {string.Join(", ", result.BreakpointWidthsTested)}");
Log("");

void AssertSection(string title, Func<string, bool> passMatches, string expectation, bool introducedOnly = true)
{
    Assert.Section(title);
    var ran = result.Passes.Where(p => passMatches(p.Name)).ToList();
    if (ran.Count == 0)
    {
        Log("  (pass not run)");
        return;
    }
    foreach (var failed in ran.Where(p => p.Status != "ok"))
        Log($"  Pass {failed.Name} did not complete: {failed.Error}");

    var problems = result.Findings
        .Where(f => f.Severity >= LayoutSeverity.Medium && f.Passes.Any(passMatches))
        .Where(f => !introducedOnly || !f.PresentAtCurrent)
        .ToList();
    if (problems.Count == 0)
    {
        Assert.Pass(expectation);
        return;
    }
    Assert.Fail($"{expectation}: {problems.Count} problem(s)",
        string.Join("\n", problems.Take(10).Select(f => $"[{f.Severity}] {f.Title}: {f.Description}")));
}

AssertSection("Current size", p => p == "current", "No Medium+ layout problems at the current size", introducedOnly: false);
AssertSection("SmallPhone 320px (WCAG 1.4.10 reflow)", p => p == "SmallPhone", "No new layout problems on a small phone");
AssertSection("LandscapePad (tablet landscape)", p => p == "LandscapePad", "No new layout problems on a landscape tablet");
AssertSection("BigDesktop 1920px", p => p == "BigDesktop", "No new layout problems on a large desktop");
AssertSection("CSS breakpoint edges", p => p.StartsWith("breakpoint-", StringComparison.Ordinal), "No new layout problems just below the page's breakpoints");
AssertSection("200% zoom layout (640×400, WCAG 1.4.10)", p => p == "zoom", "No new layout problems at 200% zoom");
AssertSection("200% text (WCAG 1.4.4)", p => p == "textOnly", "No new layout problems with text at 200%");
AssertSection("Text spacing (WCAG 1.4.12)", p => p == "spacing", "No new layout problems with WCAG text spacing");
AssertSection("Pseudo-translation", p => p == "pseudo", "No new layout problems with longer translated text");

Log("");
Log(result.Format(includeDetails: true));
