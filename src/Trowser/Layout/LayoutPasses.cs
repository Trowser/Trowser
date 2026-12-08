using Trowser.Automation;

namespace Trowser.Layout;

public enum LayoutPassKind
{
    Current,
    Viewport,
    Breakpoint,
    Zoom,
    RealZoom,
    TextOnly,
    Spacing,
    Pseudo,
    Rtl
}

/// <summary>One layout to measure. Width/Height 0 on a Viewport pass means "reset to the window size".</summary>
public sealed record LayoutPass(string Name, LayoutPassKind Kind, int Width = 0, int Height = 0)
{
    public bool IsStress => Kind is LayoutPassKind.TextOnly or LayoutPassKind.Spacing or LayoutPassKind.Pseudo or LayoutPassKind.Rtl;
    public bool ChangesViewport => Kind is LayoutPassKind.Viewport or LayoutPassKind.Breakpoint or LayoutPassKind.Zoom;

    /// <summary>Stress name understood by the page library.</summary>
    public string? StressName => Kind switch
    {
        LayoutPassKind.TextOnly => "textOnly",
        LayoutPassKind.Spacing => "spacing",
        LayoutPassKind.Pseudo => "pseudo",
        LayoutPassKind.Rtl => "rtl",
        _ => null
    };

    /// <summary>Translation and RTL stress find real problems, but often ones the site never ships.</summary>
    public bool IsSpeculative => Kind is LayoutPassKind.Pseudo or LayoutPassKind.Rtl;
}

public sealed class LayoutPassPlan
{
    /// <summary>Fixed passes in run order (breakpoints are resolved from the page's CSS at run time).</summary>
    public List<LayoutPass> Passes { get; init; } = new();
    public bool Breakpoints { get; init; }
    /// <summary>False when the caller did not ask for "current"; it still runs first as a silent baseline.</summary>
    public bool CurrentRequested { get; init; }
}

public static class LayoutPasses
{
    public const int ZoomWidth = 640;
    public const int ZoomHeight = 400;
    public const int MaxBreakpointEdges = 4;

    private static readonly string[] QuicktestNames =
        ["current", "SmallPhone", "LandscapePad", "BigDesktop", "breakpoints", "zoom", "textOnly", "spacing", "pseudo"];

    private static readonly Dictionary<string, string[]> Aliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["quicktest"] = QuicktestNames,
        ["all"] = ["current", "SmallPhone", "LandscapePad", "BigDesktop", "breakpoints", "zoom", "realZoom", "textOnly", "spacing", "pseudo", "rtl"],
        ["wcag"] = ["current", "reflow", "zoom", "textOnly", "spacing"],
        ["viewports"] = ["SmallPhone", "LandscapePad", "BigDesktop"],
        ["stress"] = ["textOnly", "spacing", "pseudo"]
    };

    /// <summary>Names accepted in <c>passes</c>, for help text and error messages.</summary>
    public static string ValidNamesText =>
        "current, reflow, zoom, realZoom, breakpoints, textOnly, spacing, pseudo, rtl, a viewport preset (" +
        string.Join(", ", AutomationContext.ViewportPresets.Keys) +
        "), WIDTHxHEIGHT (e.g. 1280x800), or an alias (" + string.Join(", ", Aliases.Keys) + ")";

    /// <summary>Parses pass names. Throws <see cref="ArgumentException"/> listing every name it does not know.</summary>
    public static LayoutPassPlan Parse(IEnumerable<string>? requested)
    {
        var names = (requested ?? []).Select(n => n?.Trim() ?? "").Where(n => n.Length > 0).ToList();
        if (names.Count == 0)
            names.Add("current");

        var expanded = new List<string>();
        foreach (var n in names)
        {
            if (Aliases.TryGetValue(n, out var alias))
                expanded.AddRange(alias);
            else
                expanded.Add(n);
        }

        var passes = new List<LayoutPass>();
        var unknown = new List<string>();
        var breakpoints = false;
        var currentRequested = false;
        foreach (var n in expanded)
        {
            if (n.Equals("breakpoints", StringComparison.OrdinalIgnoreCase) || n.Equals("breakpoint", StringComparison.OrdinalIgnoreCase))
            {
                breakpoints = true;
                continue;
            }
            var pass = ParseOne(n);
            if (pass == null)
            {
                unknown.Add(n);
                continue;
            }
            if (pass.Kind == LayoutPassKind.Current)
                currentRequested = true;
            passes.Add(pass);
        }

        if (unknown.Count > 0)
            throw new ArgumentException(
                $"Unknown layout pass{(unknown.Count > 1 ? "es" : "")}: {string.Join(", ", unknown.Distinct())}. Valid: {ValidNamesText}.");

        var ordered = Order(passes);
        if (!ordered.Any(p => p.Kind == LayoutPassKind.Current))
            ordered.Insert(0, new LayoutPass("current", LayoutPassKind.Current));

        return new LayoutPassPlan { Passes = ordered, Breakpoints = breakpoints, CurrentRequested = currentRequested };
    }

    internal static LayoutPass? ParseOne(string name)
    {
        var n = name.Trim();
        switch (n.ToLowerInvariant())
        {
            case "current":
            case "baseline":
                return new LayoutPass("current", LayoutPassKind.Current);
            case "reflow":
                return new LayoutPass("reflow", LayoutPassKind.Viewport, 320, 568);
            case "zoom":
                return new LayoutPass("zoom", LayoutPassKind.Zoom, ZoomWidth, ZoomHeight);
            case "realzoom":
                return new LayoutPass("realZoom", LayoutPassKind.RealZoom);
            case "textonly":
            case "text":
                return new LayoutPass("textOnly", LayoutPassKind.TextOnly);
            case "spacing":
                return new LayoutPass("spacing", LayoutPassKind.Spacing);
            case "pseudo":
            case "translation":
                return new LayoutPass("pseudo", LayoutPassKind.Pseudo);
            case "rtl":
                return new LayoutPass("rtl", LayoutPassKind.Rtl);
        }

        var compact = n.Replace(" ", "").Replace("-", "").Replace("_", "");
        var preset = AutomationContext.ViewportPresets.FirstOrDefault(p => p.Key.Equals(compact, StringComparison.OrdinalIgnoreCase));
        if (preset.Key != null)
            return new LayoutPass(preset.Key, LayoutPassKind.Viewport, preset.Value.Width, preset.Value.Height);

        var x = compact.IndexOfAny(['x', 'X', '×']);
        if (x > 0 && int.TryParse(compact[..x], out var w) && int.TryParse(compact[(x + 1)..], out var h)
            && w is >= 200 and <= 7680 && h is >= 200 and <= 4320)
            return new LayoutPass($"{w}x{h}", LayoutPassKind.Viewport, w, h);

        return null;
    }

    /// <summary>Canonical order: current, viewports (wide to narrow), breakpoints, zoom, real zoom, then stress passes. Duplicates dropped.</summary>
    public static List<LayoutPass> Order(IEnumerable<LayoutPass> passes)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return passes
            .Where(p => seen.Add(p.Kind is LayoutPassKind.Viewport or LayoutPassKind.Breakpoint ? $"{p.Width}x{p.Height}" : p.Name))
            .OrderBy(p => (int)p.Kind)
            .ThenByDescending(p => p.Width == 0 ? int.MaxValue : p.Width)
            .ToList();
    }

    /// <summary>
    /// Picks widths just below where the page's media queries switch layout (min-width W → W-1, max-width W → W),
    /// most frequently used first, skipping widths close to ones already tested.
    /// </summary>
    public static List<int> SelectBreakpointEdges(IEnumerable<int> minWidths, IEnumerable<int> maxWidths, IEnumerable<int> alreadyTested, int max = MaxBreakpointEdges)
    {
        var tested = alreadyTested.Where(w => w > 0).ToList();
        var candidates = minWidths.Select(w => w - 1).Concat(maxWidths)
            .Where(w => w is >= 300 and <= 1920)
            .GroupBy(w => w)
            .OrderByDescending(g => g.Count())
            .ThenByDescending(g => g.Key);

        var picked = new List<int>();
        foreach (var g in candidates)
        {
            if (picked.Count >= max)
                break;
            if (tested.Concat(picked).Any(t => Math.Abs(t - g.Key) < 16))
                continue;
            picked.Add(g.Key);
        }
        return picked.OrderByDescending(w => w).ToList();
    }

    /// <summary>WCAG success criteria a pass exercises.</summary>
    internal static List<string> WcagFor(LayoutPass pass) => pass.Kind switch
    {
        LayoutPassKind.Zoom => ["1.4.10"],
        LayoutPassKind.Viewport when pass.Width is > 0 and <= 320 => ["1.4.10"],
        LayoutPassKind.TextOnly or LayoutPassKind.RealZoom => ["1.4.4"],
        LayoutPassKind.Spacing => ["1.4.12"],
        _ => []
    };
}
