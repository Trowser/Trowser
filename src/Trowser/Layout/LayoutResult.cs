using System.Text;

namespace Trowser.Layout;

public enum LayoutFindingKind
{
    /// <summary>Text or a control is partly cut off by a box that hides overflow.</summary>
    Clipped,
    /// <summary>Text or a control visible at the baseline layout disappears completely (narrower viewport or text-stress pass).</summary>
    Lost,
    /// <summary>Lines of text overlap each other or a graphic/control.</summary>
    Collision,
    /// <summary>A visible element sits on top of a control, so clicks hit the wrong thing.</summary>
    Covered,
    /// <summary>An invisible element (transparent layer) intercepts clicks meant for a control.</summary>
    ClickBlocked,
    /// <summary>Controls inside a fixed/sticky panel lie beyond the screen and can never be scrolled to.</summary>
    Unreachable,
    /// <summary>The page scrolls horizontally.</summary>
    Sideways,
    /// <summary>The page is taller than the screen but cannot be scrolled.</summary>
    ScrollLocked,
    /// <summary>The viewport meta tag disables or limits pinch zoom.</summary>
    ZoomBlocked,
    /// <summary>Keyboard focus lands on elements that stay invisible when focused.</summary>
    HiddenFocusable,
    /// <summary>A banner, dialog or layer covers most of the page.</summary>
    Overlay
}

public enum LayoutSeverity
{
    Info,
    Low,
    Medium,
    High
}

public enum LayoutConfidence
{
    Low,
    Medium,
    High
}

public sealed record LayoutFinding
{
    public LayoutFindingKind Kind { get; init; }
    public LayoutSeverity Severity { get; init; }
    public LayoutConfidence Confidence { get; init; }
    /// <summary>Short headline, e.g. "Text is cut off".</summary>
    public string Title { get; init; } = "";
    /// <summary>What was measured, in plain language.</summary>
    public string Description { get; init; } = "";
    /// <summary>Typical fix.</summary>
    public string Hint { get; init; } = "";
    /// <summary>CSS selector of the affected element (page-level findings use html, body or meta).</summary>
    public string Selector { get; init; } = "";
    /// <summary>Selector shape shared by repeated components (used for grouping).</summary>
    public string Template { get; init; } = "";
    /// <summary>Visible text or label of the element (untrusted page content).</summary>
    public string Text { get; init; } = "";
    /// <summary>Snapshot ref of the element, when it had one.</summary>
    public int? Ref { get; init; }
    public bool IsControl { get; init; }
    /// <summary>Selector of the element that clips, covers or collides with this one.</summary>
    public string? Related { get; init; }
    /// <summary>Pixels cut off, overlapping or overflowing, when that applies.</summary>
    public int? Pixels { get; init; }
    public List<string> Wcag { get; init; } = new();
    /// <summary>Passes the finding was seen in, in run order.</summary>
    public List<string> Passes { get; init; } = new();
    public string FirstPass { get; init; } = "";
    /// <summary>The problem also exists at the current layout (not only under a stress or viewport pass).</summary>
    public bool PresentAtCurrent { get; init; }
    /// <summary>Number of elements this finding stands for (similar components are grouped).</summary>
    public int Count { get; init; } = 1;
    /// <summary>Other affected elements or labels (up to a handful).</summary>
    public List<string> Examples { get; init; } = new();
    public string? EvidencePath { get; init; }

    internal string MergeKey { get; init; } = "";
    internal int NodeId { get; init; }

    public override string ToString() =>
        $"[{Severity}] {Kind} @ {Selector}: {Description} ({string.Join(", ", Passes)})";
}

public sealed record LayoutPassResult
{
    public string Name { get; init; } = "";
    public string Kind { get; init; } = "";
    public int ViewportWidth { get; init; }
    public int ViewportHeight { get; init; }
    /// <summary>ok, failed or skipped.</summary>
    public string Status { get; init; } = "ok";
    public string? Error { get; init; }
    public int Findings { get; init; }
    public int ControlsTested { get; init; }
    public int DurationMs { get; init; }
}

public sealed class LayoutOptions
{
    /// <summary>Pass names or aliases; see <see cref="LayoutPasses"/>. Default: current layout only.</summary>
    public IReadOnlyList<string> Passes { get; init; } = ["current"];
    /// <summary>Extra screens to scroll through when hit-testing controls (0–20). Scrolling can trigger lazy loading.</summary>
    public int ScrollScreens { get; init; } = 2;
    /// <summary>Hit-test controls (Covered / ClickBlocked).</summary>
    public bool HitTest { get; init; } = true;
    /// <summary>Focus elements to find ones that stay invisible when focused.</summary>
    public bool FocusCheck { get; init; } = true;
    public bool Evidence { get; init; }
    public int MaxEvidence { get; init; } = 10;
    public string? EvidenceDirectory { get; init; }
    public Func<string, string, Task>? AttachEvidenceAsync { get; init; }
}

public sealed class LayoutResult
{
    /// <summary>No finding at Low or above.</summary>
    public bool IsClean => !Findings.Any(f => f.Severity >= LayoutSeverity.Low);
    /// <summary>No finding at Medium or above (what <c>AssertLayout</c> checks).</summary>
    public bool IsCleanIgnoringLow => !Findings.Any(f => f.Severity >= LayoutSeverity.Medium);
    public int HighCount => Findings.Count(f => f.Severity == LayoutSeverity.High);
    public int MediumCount => Findings.Count(f => f.Severity == LayoutSeverity.Medium);
    public int LowCount => Findings.Count(f => f.Severity == LayoutSeverity.Low);
    public int InfoCount => Findings.Count(f => f.Severity == LayoutSeverity.Info);
    public string Url { get; init; } = "";
    public string Title { get; init; } = "";
    public List<LayoutFinding> Findings { get; init; } = new();
    public List<LayoutPassResult> Passes { get; init; } = new();
    public List<string> PassesRun => Passes.Where(p => p.Status == "ok").Select(p => p.Name).ToList();
    public List<int> BreakpointWidthsTested { get; init; } = new();
    public List<string> Warnings { get; init; } = new();
    public int ControlsTested { get; init; }
    public int DurationMs { get; init; }
    public string Summary { get; init; } = "";

    public string Format(bool includeDetails = true)
    {
        var sb = new StringBuilder();
        sb.AppendLine(Summary);
        if (!includeDetails)
            return sb.ToString().TrimEnd();

        foreach (var w in Warnings)
            sb.AppendLine($"  Warning: {w}");

        foreach (var f in Findings)
        {
            sb.AppendLine();
            var count = f.Count > 1 ? $" ({f.Count} elements)" : "";
            sb.AppendLine($"[{f.Severity}] {f.Title}{count}");
            sb.AppendLine($"  {f.Description}");
            sb.AppendLine($"  Element: {f.Selector}{(f.Ref is { } r ? $" (ref {r})" : "")}");
            if (f.Examples.Count > 0)
                sb.AppendLine($"  Also: {string.Join("; ", f.Examples)}");
            var atCurrent = f.PresentAtCurrent && !f.Passes.Contains("current") ? " (also at the current layout)" : "";
            sb.AppendLine($"  Seen in: {string.Join(", ", f.Passes)}{atCurrent} · confidence {f.Confidence.ToString().ToLowerInvariant()}");
            if (f.Wcag.Count > 0)
                sb.AppendLine($"  WCAG: {string.Join(", ", f.Wcag)}");
            if (!string.IsNullOrEmpty(f.Hint))
                sb.AppendLine($"  Fix: {f.Hint}");
            if (!string.IsNullOrEmpty(f.EvidencePath))
                sb.AppendLine($"  Evidence: {f.EvidencePath}");
        }

        return sb.ToString().TrimEnd();
    }

    public string FormatHtml()
    {
        var sb = new StringBuilder();
        sb.Append("<p>").Append(HtmlExportText.Encode(Summary)).Append("</p>");
        if (Warnings.Count > 0)
        {
            sb.Append("<ul>");
            foreach (var w in Warnings)
                sb.Append("<li><em>").Append(HtmlExportText.Encode(w)).Append("</em></li>");
            sb.Append("</ul>");
        }
        if (Findings.Count == 0)
            return sb.ToString();

        sb.Append("<ul>");
        foreach (var f in Findings)
        {
            sb.Append("<li><strong>")
                .Append(HtmlExportText.Encode(f.Severity.ToString()))
                .Append("</strong> ")
                .Append(HtmlExportText.Encode(f.Title))
                .Append(": ")
                .Append(HtmlExportText.Encode(f.Description))
                .Append(" — <code>")
                .Append(HtmlExportText.Encode(f.Selector))
                .Append("</code>");
            if (f.Passes.Count > 0)
            {
                sb.Append(" <em>(")
                    .Append(HtmlExportText.Encode(string.Join(", ", f.Passes)))
                    .Append(")</em>");
            }
            sb.Append("</li>");
        }
        sb.Append("</ul>");
        return sb.ToString();
    }
}
