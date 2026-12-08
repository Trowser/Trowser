using System.Globalization;
using System.Text.RegularExpressions;

namespace Trowser.Layout;

/// <summary>Turns raw measurements into findings: wording, severity, confidence, merging across passes and grouping.</summary>
internal static class LayoutRules
{
    private const int MaxExamples = 5;

    public static List<LayoutFinding> FromMeasure(LayoutRawMeasure measure, LayoutPass pass) =>
        measure.Issues.Select(i => FromIssue(i, pass)).OfType<LayoutFinding>().ToList();

    public static LayoutFinding? FromIssue(LayoutRawIssue i, LayoutPass pass)
    {
        var f = i.Kind switch
        {
            "clipped" => Clipped(i),
            "lost" => Lost(i, pass),
            "collision" => Collision(i),
            "covered" => Covered(i),
            "click-blocked" => ClickBlocked(i),
            "unreachable" => Unreachable(i),
            "sideways" => Sideways(i),
            "scroll-locked" => ScrollLocked(i),
            "zoom-blocked" => ZoomBlocked(i),
            "hidden-focusable" => HiddenFocusable(i),
            "overlay" => Overlay(i),
            _ => null
        };
        if (f == null)
            return null;

        var wcag = f.Wcag.Count > 0 || f.Kind is LayoutFindingKind.Covered or LayoutFindingKind.ClickBlocked or LayoutFindingKind.Overlay
            ? f.Wcag
            : LayoutPasses.WcagFor(pass);
        return f with
        {
            Selector = i.Sel,
            Template = i.Tpl,
            Text = i.Text,
            Ref = i.Ref,
            IsControl = i.Control,
            NodeId = i.Id,
            Wcag = wcag.ToList(),
            Passes = [pass.Name],
            FirstPass = pass.Name,
            MergeKey = MergeKey(i)
        };
    }

    internal static string MergeKey(LayoutRawIssue i)
    {
        var subject = i.Id > 0 ? "#" + i.Id.ToString(CultureInfo.InvariantCulture) : i.Sel;
        var other = i.Other is { } o ? (o.Id > 0 ? "#" + o.Id.ToString(CultureInfo.InvariantCulture) : o.Sel) : "";
        // Clipped and lost are the same symptom seen at different strengths.
        var kind = i.Kind == "lost" ? "clipped" : i.Kind;
        return $"{kind}|{subject}|{other}";
    }

    // ---------- per kind ----------

    private static LayoutFinding Clipped(LayoutRawIssue i)
    {
        var label = Label(i);
        var cut = Px(i.CutPx);
        var by = ClipperText(i);
        var axis = i.Axis == "x" ? "width" : "height";
        LayoutFinding f;
        if (i.Box)
        {
            f = new LayoutFinding
            {
                Kind = LayoutFindingKind.Clipped,
                Title = "Control is cut off",
                Description = $"{label} is cut off by {cut}px of its {Px(i.SizePx)}px {axis}, by {by}.",
                Confidence = cut >= 4 ? LayoutConfidence.High : LayoutConfidence.Medium
            };
        }
        else if (i.Mode == "truncated")
        {
            f = new LayoutFinding
            {
                Kind = LayoutFindingKind.Clipped,
                Title = "Lines of text are hidden",
                Description = $"{label}: whole lines of text are hidden ({cut}px) because {by} has a fixed {axis} and hides overflow.",
                Confidence = LayoutConfidence.Medium
            };
        }
        else
        {
            f = new LayoutFinding
            {
                Kind = LayoutFindingKind.Clipped,
                Title = i.Control ? "Control text is cut off" : "Text is cut off",
                Description = $"{label} is cut off: {cut}px of its {Px(i.SizePx)}px {axis} is hidden by {by}.",
                Confidence = cut >= 4 ? LayoutConfidence.High : LayoutConfidence.Medium
            };
        }

        return f with
        {
            Severity = i.Alert ? LayoutSeverity.High : LayoutSeverity.Medium,
            Hint = i.Edge == "page"
                ? "Keep content inside the page: it is positioned past an edge the page cannot scroll to."
                : i.Axis == "x"
                    ? "Let the text wrap (remove white-space: nowrap or a fixed width), or truncate with text-overflow: ellipsis and expose the full text."
                    : "Let the box grow with its content: use min-height instead of height, or remove overflow: hidden.",
            Related = i.Self ? null : i.Clipper?.Sel,
            Pixels = cut
        };
    }

    private static LayoutFinding Lost(LayoutRawIssue i, LayoutPass pass) => new()
    {
        Kind = LayoutFindingKind.Lost,
        Severity = i.Alert ? LayoutSeverity.High : LayoutSeverity.Medium,
        Confidence = LayoutConfidence.Medium,
        Title = "Text disappears",
        Description = $"{Label(i)} is visible at the current layout but completely hidden in the {pass.Name} pass" +
                      (i.Clipper != null ? $", clipped away by {i.Clipper.Sel}." : "."),
        Hint = "Boxes with a fixed height and overflow: hidden lose text when it grows; let them grow with their content.",
        Related = i.Clipper?.Sel
    };

    private static LayoutFinding Collision(LayoutRawIssue i)
    {
        var label = Label(i);
        var pct = (int)Math.Round(i.Ratio * 100);
        if (i.SameElement)
        {
            return new LayoutFinding
            {
                Kind = LayoutFindingKind.Collision,
                Severity = LayoutSeverity.Medium,
                Confidence = i.Ratio >= 0.25 ? LayoutConfidence.High : LayoutConfidence.Medium,
                Title = "Lines of text overlap",
                Description = $"The lines of {label} overlap each other by {pct}% of a line: the line height is smaller than the text.",
                Hint = "Use a unitless line-height (for example 1.4) instead of a fixed pixel value."
            };
        }

        var other = i.Other != null ? NodeLabel(i.Other) : "another element";
        return new LayoutFinding
        {
            Kind = LayoutFindingKind.Collision,
            Severity = LayoutSeverity.Medium,
            Confidence = i.Graphic ? LayoutConfidence.Medium : i.Ratio >= 0.3 ? LayoutConfidence.High : LayoutConfidence.Medium,
            Title = i.Graphic ? "Text overlaps an image or control" : "Text overlaps other text",
            Description = $"{label} overlaps {other}" + (i.Graphic ? "." : $" ({pct}% of the smaller line)."),
            Hint = "Absolutely positioned or negatively offset elements do not move when text grows or wraps; use normal flow, flex or grid.",
            Related = i.Other?.Sel
        };
    }

    private static LayoutFinding Covered(LayoutRawIssue i)
    {
        var blocker = i.Blocker != null ? NodeLabel(i.Blocker) : "another element";
        var where = i.Chrome ? " (a fixed or sticky bar)" : "";
        return new LayoutFinding
        {
            Kind = LayoutFindingKind.Covered,
            Severity = LayoutSeverity.High,
            Confidence = LayoutConfidence.High,
            Title = "Control is covered",
            Description = $"{Label(i)} is under {blocker}{where}; a click on it lands on the covering element" +
                          (i.AfterScroll ? " even after scrolling it into view." : "."),
            Hint = i.Chrome
                ? "Leave room for sticky headers and footers (scroll-padding-top / scroll-margin, or padding at the end of the page)."
                : "Move the covering element out of the way, or make room for the control.",
            Related = i.Blocker?.Sel
        };
    }

    private static LayoutFinding ClickBlocked(LayoutRawIssue i)
    {
        var blocker = i.Blocker?.Sel ?? "an invisible element";
        return new LayoutFinding
        {
            Kind = LayoutFindingKind.ClickBlocked,
            Severity = LayoutSeverity.High,
            Confidence = LayoutConfidence.High,
            Title = "Control can't be clicked",
            Description = $"{Label(i)} looks clickable, but an invisible element ({blocker}) on top of it catches the click.",
            Hint = "Remove the transparent layer, hide it with display: none when inactive, or give it pointer-events: none.",
            Related = i.Blocker?.Sel
        };
    }

    private static LayoutFinding Unreachable(LayoutRawIssue i) => new()
    {
        Kind = LayoutFindingKind.Unreachable,
        Severity = LayoutSeverity.High,
        Confidence = LayoutConfidence.High,
        Title = "Controls can't be reached",
        Description = $"{Plural(i.Count, "control")} in the fixed panel {Label(i)} {(i.Count == 1 ? "is" : "are")} {Px(i.OverflowPx)}px below the bottom of the screen, and the panel can't be scrolled" +
                      Examples(i.Examples),
        Hint = "Give the panel max-height: 100dvh (or 100vh) and overflow-y: auto.",
        Count = Math.Max(1, i.Count),
        Examples = i.Examples.Take(MaxExamples).ToList(),
        Pixels = Px(i.OverflowPx)
    };

    private static LayoutFinding Sideways(LayoutRawIssue i)
    {
        var over = Px(i.OverflowPx);
        var page = Px(i.PageOverflowPx);
        string desc;
        if (i.Id == 0)
            desc = $"The page is {page}px wider than the screen, so it scrolls sideways; no single element could be blamed.";
        else if (i.HiddenCulprit)
            desc = $"The page is {page}px wider than the screen because of {Label(i)}, which is not visibly on screen (an off-canvas menu or an element parked outside the page?).";
        else
            desc = $"The page is {page}px wider than the screen; {Label(i)} sticks out {over}px past the edge.";

        return new LayoutFinding
        {
            Kind = LayoutFindingKind.Sideways,
            Severity = Math.Max(over, page) >= 8 ? LayoutSeverity.Medium : LayoutSeverity.Low,
            Confidence = i.HiddenCulprit || i.Id == 0 ? LayoutConfidence.Medium : LayoutConfidence.High,
            Title = "Page scrolls sideways",
            Description = desc,
            Hint = i.HiddenCulprit
                ? "Hide off-canvas content with display: none or visibility: hidden, or clip it with overflow-x: clip on its container."
                : "Let wide content shrink or wrap (max-width: 100%, min-width: 0 on flex items, overflow-wrap: anywhere); put wide tables in a scrollable container.",
            Pixels = Math.Max(over, page)
        };
    }

    private static LayoutFinding ScrollLocked(LayoutRawIssue i)
    {
        var reason = i.Reason switch
        {
            "body-clips" => "the body has a fixed height and hides overflow",
            "body-fixed" => "the body is position: fixed",
            "root-overflow-hidden" => "overflow is hidden on html/body",
            _ => i.Reason ?? "scrolling is disabled"
        };
        var desc = $"The page content is {Px(i.ContentPx)}px tall, the screen is {Px(i.ViewportPx)}px, and it can't be scrolled ({reason}).";
        if (i.Count > 0)
            desc += $" {Plural(i.Count, "control")} below the screen can't be reached" + Examples(i.Examples);
        if (i.Explained)
            desc += " A dialog or banner is open, which usually explains the lock; it should go away when that is closed.";

        return new LayoutFinding
        {
            Kind = LayoutFindingKind.ScrollLocked,
            Severity = i.Explained ? LayoutSeverity.Info : i.Count > 0 ? LayoutSeverity.High : LayoutSeverity.Medium,
            Confidence = i.Explained ? LayoutConfidence.Medium : LayoutConfidence.High,
            Title = "Page can't be scrolled",
            Description = desc,
            Hint = "Remove overflow: hidden and fixed heights from html and body, or only lock scrolling while a dialog is open.",
            Count = 1,
            Examples = i.Examples.Take(MaxExamples).ToList()
        };
    }

    private static LayoutFinding ZoomBlocked(LayoutRawIssue i) => new()
    {
        Kind = LayoutFindingKind.ZoomBlocked,
        Severity = LayoutSeverity.Medium,
        Confidence = LayoutConfidence.High,
        Title = "Pinch-zoom is disabled",
        Description = $"The viewport meta tag sets {i.Reason}, which stops mobile users from zooming in.",
        Hint = "Remove user-scalable=no and maximum-scale from the viewport meta tag.",
        Wcag = ["1.4.4"]
    };

    private static LayoutFinding HiddenFocusable(LayoutRawIssue i)
    {
        var desc = i.Container && i.Count > 1
            ? $"{Plural(i.Count, "focusable element")} inside {Label(i)} stay invisible when they get keyboard focus" + Examples(i.Examples)
            : $"{Label(i)} gets keyboard focus but stays invisible, so keyboard users lose track of where they are.";
        return new LayoutFinding
        {
            Kind = LayoutFindingKind.HiddenFocusable,
            Severity = LayoutSeverity.Medium,
            Confidence = LayoutConfidence.Medium,
            Title = "Keyboard focus goes to invisible elements",
            Description = desc,
            Hint = "Hide inactive content with display: none, visibility: hidden or the inert attribute (not just off-screen or transparent), or show it on :focus.",
            Wcag = ["2.4.7"],
            Count = Math.Max(1, i.Count),
            Examples = i.Container ? i.Examples.Take(MaxExamples).ToList() : []
        };
    }

    private static LayoutFinding Overlay(LayoutRawIssue i)
    {
        var cov = (int)Math.Round(i.Coverage * 100);
        var skipped = i.Suppressed > 0 ? $" {Plural(i.Suppressed, "control")} behind it {(i.Suppressed == 1 ? "was" : "were")} not hit-tested." : "";
        var text = string.IsNullOrWhiteSpace(i.Text) ? "" : $" Text: {Quote(i.Text, 100)}.";
        return i.OverlayKind switch
        {
            "invisible" => new LayoutFinding
            {
                Kind = LayoutFindingKind.Overlay,
                Severity = LayoutSeverity.High,
                Confidence = LayoutConfidence.High,
                Title = "Invisible layer blocks the page",
                Description = $"An element you can't see ({i.Sel}) covers {cov}% of the screen and catches clicks meant for the page." +
                              (i.Suppressed > 0 ? $" {Plural(i.Suppressed, "control")} under it can't be clicked." : ""),
                Hint = "Remove the layer when it is not in use (display: none), or give it pointer-events: none.",
                Count = Math.Max(1, i.Suppressed)
            },
            "consent" => new LayoutFinding
            {
                Kind = LayoutFindingKind.Overlay,
                Severity = LayoutSeverity.Info,
                Confidence = LayoutConfidence.Medium,
                Title = "Consent banner covers the page",
                Description = $"A cookie or consent banner covers {cov}% of the screen.{skipped} Accept or reject it and run again to test the page behind it.{text}",
                Hint = "Click the banner's accept or reject button before auditing the page underneath."
            },
            "iframe" => new LayoutFinding
            {
                Kind = LayoutFindingKind.Overlay,
                Severity = LayoutSeverity.Info,
                Confidence = LayoutConfidence.Medium,
                Title = "Embedded frame covers the page",
                Description = $"An embedded frame covers {cov}% of the screen; its content is not audited.{skipped}{text}",
                Hint = "Close the frame, or audit its page separately."
            },
            _ => new LayoutFinding
            {
                Kind = LayoutFindingKind.Overlay,
                Severity = LayoutSeverity.Info,
                Confidence = LayoutConfidence.Medium,
                Title = "Dialog covers the page",
                Description = $"A dialog or overlay covers {cov}% of the screen.{skipped} Close it and run again to test the page behind it.{text}",
                Hint = "Close the dialog before auditing the page underneath, or keep it open to audit the dialog itself."
            }
        };
    }

    // ---------- merge, group, order ----------

    /// <summary>
    /// Merges the same problem seen in several passes. <paramref name="passOrder"/> lists every pass in run order;
    /// findings only seen in <paramref name="silentPasses"/> are dropped, and those passes are not listed on findings.
    /// </summary>
    public static List<LayoutFinding> Merge(IEnumerable<LayoutFinding> findings, IReadOnlyList<string> passOrder, ISet<string>? silentPasses = null)
    {
        int Rank(string pass)
        {
            for (var k = 0; k < passOrder.Count; k++)
                if (passOrder[k] == pass)
                    return k;
            return passOrder.Count;
        }

        var speculative = new HashSet<string>(["pseudo", "rtl"], StringComparer.OrdinalIgnoreCase);
        var merged = new List<LayoutFinding>();
        foreach (var g in findings.GroupBy(f => f.MergeKey))
        {
            var items = g.OrderBy(f => Rank(f.FirstPass)).ToList();
            var allPasses = items.SelectMany(f => f.Passes).Distinct().OrderBy(Rank).ToList();
            var shown = allPasses.Where(p => silentPasses == null || !silentPasses.Contains(p)).ToList();
            if (shown.Count == 0)
                continue;

            var atCurrent = allPasses.Contains("current");
            var first = items.FirstOrDefault(f => shown.Contains(f.FirstPass)) ?? items[0];
            // Prefer the wording of the worst occurrence (clipped beats lost when both happen).
            var worst = items.OrderByDescending(f => f.Severity).ThenBy(f => f.Kind == LayoutFindingKind.Lost ? 1 : 0).First();
            var severity = worst.Severity;
            if (severity > LayoutSeverity.Low && shown.All(speculative.Contains) && !atCurrent)
                severity = LayoutSeverity.Low;

            merged.Add(worst with
            {
                Severity = severity,
                Confidence = items.Max(f => f.Confidence),
                Wcag = items.SelectMany(f => f.Wcag).Distinct().OrderBy(w => w, StringComparer.Ordinal).ToList(),
                Pixels = items.Max(f => f.Pixels),
                Passes = shown,
                FirstPass = shown[0],
                PresentAtCurrent = atCurrent,
                EvidencePath = first.EvidencePath ?? items.Select(f => f.EvidencePath).FirstOrDefault(p => p != null)
            });
        }
        return merged;
    }

    /// <summary>
    /// Folds findings that share a cause into one: text cut by the same container, controls under the same blocker,
    /// repeated components (same selector template), and every element that widens the page in the same passes.
    /// </summary>
    public static List<LayoutFinding> Group(List<LayoutFinding> findings, IReadOnlyList<string> passOrder)
    {
        static string? GroupKey(LayoutFinding f)
        {
            if (f.NodeId == 0)
                return null;
            switch (f.Kind)
            {
                case LayoutFindingKind.Sideways:
                    return $"{f.Kind}|passes:{string.Join(",", f.Passes)}|{f.Severity}";
                case LayoutFindingKind.Covered or LayoutFindingKind.ClickBlocked when !string.IsNullOrEmpty(f.Related):
                    return $"{f.Kind}|by:{f.Related}|{f.Severity}";
                case LayoutFindingKind.Clipped or LayoutFindingKind.Lost when !string.IsNullOrEmpty(f.Related):
                    return $"{f.Kind}|{f.Title}|by:{Shape(f.Related)}|{f.Severity}";
                case LayoutFindingKind.Clipped or LayoutFindingKind.Lost or LayoutFindingKind.Collision or LayoutFindingKind.HiddenFocusable
                    when !string.IsNullOrEmpty(f.Template):
                    return $"{f.Kind}|{f.Title}|tpl:{f.Template}|{f.Severity}";
                default:
                    return null;
            }
        }

        var result = new List<LayoutFinding>();
        foreach (var g in findings.GroupBy(f => GroupKey(f) ?? "\u0001" + f.MergeKey))
        {
            var items = g.OrderByDescending(f => f.Passes.Count).ThenByDescending(f => f.Confidence).ThenByDescending(f => f.Pixels ?? 0).ToList();
            if (items.Count == 1 || GroupKey(items[0]) == null)
            {
                result.AddRange(items);
                continue;
            }

            var lead = items[0];
            var others = items.Skip(1).ToList();
            var examples = lead.Examples
                .Concat(others.Select(o => string.IsNullOrWhiteSpace(o.Text) ? o.Selector : $"{o.Selector} {Quote(o.Text, 40)}"))
                .Distinct().Take(MaxExamples).ToList();
            var passes = items.SelectMany(f => f.Passes).Distinct()
                .OrderBy(p => IndexOf(passOrder, p) is var k && k < 0 ? int.MaxValue : k).ToList();
            var more = lead.Kind == LayoutFindingKind.Sideways
                ? $" {Plural(others.Count, "other element")} also {(others.Count == 1 ? "sticks" : "stick")} out."
                : $" {Plural(others.Count, "other element")} {(others.Count == 1 ? "has" : "have")} the same problem.";
            result.Add(lead with
            {
                Count = items.Sum(f => f.Count),
                Examples = examples,
                Description = lead.Description + more,
                Passes = passes,
                FirstPass = passes[0],
                PresentAtCurrent = items.Any(f => f.PresentAtCurrent),
                Wcag = items.SelectMany(f => f.Wcag).Distinct().OrderBy(w => w, StringComparer.Ordinal).ToList(),
                Pixels = items.Max(f => f.Pixels),
                Confidence = items.Max(f => f.Confidence),
                EvidencePath = lead.EvidencePath ?? others.Select(o => o.EvidencePath).FirstOrDefault(p => p != null)
            });
        }
        return result;
    }

    public static List<LayoutFinding> Sort(IEnumerable<LayoutFinding> findings, IReadOnlyList<string> passOrder) =>
        findings
            .OrderByDescending(f => f.Severity)
            .ThenByDescending(f => f.Confidence)
            .ThenBy(f => Math.Max(0, IndexOf(passOrder, f.FirstPass)))
            .ThenBy(f => f.Kind)
            .ThenBy(f => f.Selector, StringComparer.Ordinal)
            .ToList();

    public static string Summary(IReadOnlyList<LayoutFinding> findings, IReadOnlyList<LayoutPassResult> passes, int warnings)
    {
        var ran = passes.Where(p => p.Status == "ok").Select(p => p.Name).ToList();
        var failed = passes.Count(p => p.Status == "failed");
        var where = ran.Count == 1 ? $"the {ran[0]} pass" : $"{ran.Count} passes ({string.Join(", ", ran)})";
        string head;
        if (ran.Count == 0)
            head = "Layout: no pass completed.";
        else if (findings.Count == 0)
            head = $"Layout: no problems found in {where}.";
        else
        {
            var parts = new[] { LayoutSeverity.High, LayoutSeverity.Medium, LayoutSeverity.Low, LayoutSeverity.Info }
                .Select(s => (s, n: findings.Count(f => f.Severity == s)))
                .Where(x => x.n > 0)
                .Select(x => $"{x.n} {x.s}");
            head = $"Layout: {string.Join(", ", parts)} in {where}.";
        }
        if (failed > 0)
            head += $" {Plural(failed, "pass")} failed.";
        if (warnings > 0)
            head += $" {Plural(warnings, "warning")}.";
        return head;
    }

    /// <summary>Selector without positional parts, so siblings of one list (li:nth-of-type(1), (2), …) compare equal.</summary>
    internal static string Shape(string? selector) =>
        Regex.Replace(selector ?? "", @":nth-(of-type|child)\(\d+\)", "");

    // ---------- text helpers ----------

    private static int IndexOf(IReadOnlyList<string> list, string value)
    {
        for (var k = 0; k < list.Count; k++)
            if (list[k] == value)
                return k;
        return -1;
    }

    internal static string Label(LayoutRawIssue i) =>
        !string.IsNullOrWhiteSpace(i.Text) ? $"{Quote(i.Text, 60)} ({i.Sel})" : i.Sel;

    private static string NodeLabel(LayoutRawNode n) =>
        !string.IsNullOrWhiteSpace(n.Text) ? $"{n.Sel} {Quote(n.Text, 40)}" : n.Sel;

    private static string ClipperText(LayoutRawIssue i)
    {
        if (i.Edge == "page")
            return "the edge of the page (the page can't scroll that way)";
        if (i.Self || i.Clipper == null)
            return "its own box";
        return i.Clipper.Sel;
    }

    internal static string Quote(string text, int max)
    {
        var t = string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        if (t.Length > max)
            t = t[..(max - 1)].TrimEnd() + "…";
        return $"\"{t}\"";
    }

    private static string Examples(List<string> examples) =>
        examples.Count == 0 ? "." : ": " + string.Join(", ", examples.Take(4).Select(e => Quote(e, 40))) + ".";

    private static string Plural(int n, string noun) =>
        n == 1 ? $"1 {noun}" : $"{n} {(noun.EndsWith('s') ? noun + "es" : noun + "s")}";

    private static int Px(double v) => (int)Math.Round(v);
}
