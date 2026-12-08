using System.Text.Json;
using System.Text.Json.Serialization;

namespace Trowser.Layout;

// Shapes returned by layout-audit.js. All strings in here are untrusted page content.

internal sealed class LayoutRawNode
{
    public int Id { get; set; }
    public string Sel { get; set; } = "";
    public string Tag { get; set; } = "";
    public string Text { get; set; } = "";
    public string? Position { get; set; }
    public bool Invisible { get; set; }
    public string? PointerEvents { get; set; }
}

internal sealed class LayoutRawIssue
{
    public string Kind { get; set; } = "";
    public int Id { get; set; }
    public string Sel { get; set; } = "";
    public string Tpl { get; set; } = "";
    public string Tag { get; set; } = "";
    public string Role { get; set; } = "";
    public string Text { get; set; } = "";
    public bool Control { get; set; }
    public bool Alert { get; set; }
    public int? Ref { get; set; }

    // clipped / lost
    public string? Mode { get; set; }
    public string? Axis { get; set; }
    public double CutPx { get; set; }
    public double SizePx { get; set; }
    public bool Self { get; set; }
    public LayoutRawNode? Clipper { get; set; }
    public string? Edge { get; set; }
    public bool Box { get; set; }

    // collision
    public LayoutRawNode? Other { get; set; }
    public bool SameElement { get; set; }
    public double Ratio { get; set; }
    public bool Graphic { get; set; }

    // covered / click-blocked
    public LayoutRawNode? Blocker { get; set; }
    public bool AfterScroll { get; set; }
    public bool Chrome { get; set; }

    // unreachable / hidden-focusable / scroll-locked
    public int Count { get; set; }
    public List<string> Examples { get; set; } = new();
    public bool Container { get; set; }

    // sideways
    public double OverflowPx { get; set; }
    public double PageOverflowPx { get; set; }
    public bool HiddenCulprit { get; set; }

    // scroll-locked / zoom-blocked
    public string? Reason { get; set; }
    public double ContentPx { get; set; }
    public double ViewportPx { get; set; }
    public bool Explained { get; set; }

    // overlay
    public string? OverlayKind { get; set; }
    public double Coverage { get; set; }
    public int Suppressed { get; set; }
}

internal sealed class LayoutRawMeasure
{
    public string Url { get; set; } = "";
    public string Title { get; set; } = "";
    public int ViewportW { get; set; }
    public int ViewportH { get; set; }
    public double DocW { get; set; }
    public double DocH { get; set; }
    public string Dir { get; set; } = "ltr";
    public int Iframes { get; set; }
    public int ControlsTested { get; set; }
    public int ControlsUntested { get; set; }
    public int TextNodes { get; set; }
    public int Ms { get; set; }
    public List<LayoutRawIssue> Issues { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
}

internal sealed class LayoutRawBegin
{
    public string Url { get; set; } = "";
    public string ReadyState { get; set; } = "";
    public bool HasBody { get; set; }
}

internal sealed class LayoutRawStress
{
    public string Kind { get; set; } = "";
    public int Changed { get; set; }
    public string? FlippedTo { get; set; }
}

internal sealed class LayoutRawRestore
{
    public bool Restored { get; set; } = true;
    public List<string> Problems { get; set; } = new();
}

internal sealed class LayoutRawBreakpoints
{
    public List<int> Min { get; set; } = new();
    public List<int> Max { get; set; } = new();
    public int BlockedSheets { get; set; }
}

internal static class LayoutRawJson
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        NumberHandling = JsonNumberHandling.AllowReadingFromString
    };

    public static T Parse<T>(string json) where T : new()
    {
        if (string.IsNullOrWhiteSpace(json))
            return new T();
        return JsonSerializer.Deserialize<T>(json, Options) ?? new T();
    }
}
