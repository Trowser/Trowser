using System.Globalization;
using Trowser.Security;

namespace Trowser.Laws;

/// <summary>
/// Something Trowser does to the page between the "before" and "after" facts of a transition Law:
/// <c>Law("Cart survives reload").OnPage("/cart").Across(Transition.Reload).Expect((b, a) =&gt; ...)</c>.
/// </summary>
public sealed class Transition
{
    private Transition(string kind, string label)
    {
        Kind = kind;
        Label = label;
    }

    /// <summary>Stable id: <c>reload</c>, <c>back-forward</c>, <c>viewport</c>, <c>offline</c>, <c>double-submit</c>.</summary>
    public string Kind { get; }

    /// <summary>Tester-readable description, e.g. <c>viewport 390×844</c>.</summary>
    public string Label { get; }

    internal int Width { get; private init; }
    internal int Height { get; private init; }
    internal int DurationMs { get; private init; }
    internal string? Selector { get; private init; }

    /// <summary>True when the transition deliberately changes server state (needs safety mode active).</summary>
    public bool Mutates => Kind == "double-submit";

    /// <summary>Reload the page.</summary>
    public static Transition Reload { get; } = new("reload", "reload");

    /// <summary>Go back, then forward again (bfcache / history restore).</summary>
    public static Transition BackForward { get; } = new("back-forward", "back and forward");

    /// <summary>Resize the viewport, check, then restore it.</summary>
    public static Transition Viewport(int width, int height)
    {
        if (width < 200 || height < 200 || width > 7680 || height > 4320)
            throw new ArgumentOutOfRangeException(nameof(width), "Viewport must be between 200×200 and 7680×4320.");
        return new Transition("viewport", $"viewport {width}×{height}") { Width = width, Height = height };
    }

    /// <summary>Go offline for <paramref name="milliseconds"/>, come back online, wait for the page to settle.</summary>
    public static Transition Offline(int milliseconds = 3000)
    {
        if (milliseconds is < 100 or > 60000)
            throw new ArgumentOutOfRangeException(nameof(milliseconds), "Offline duration must be 100–60000 ms.");
        return new Transition("offline", $"offline {milliseconds.ToString(CultureInfo.InvariantCulture)} ms") { DurationMs = milliseconds };
    }

    /// <summary>Click <paramref name="selector"/> twice in quick succession. Changes server state: runs only at safety mode active.</summary>
    public static Transition DoubleSubmit(string selector)
    {
        LawAction.RequireSelector(selector);
        return new Transition("double-submit", $"double submit {selector}") { Selector = selector };
    }

    /// <summary>Parse a REST/MCP transition name: <c>reload</c>, <c>back-forward</c>, <c>viewport:390x844</c>, <c>offline:3000</c>.</summary>
    internal static bool TryParse(string? text, out Transition? transition)
    {
        transition = null;
        if (string.IsNullOrWhiteSpace(text))
            return false;
        var t = text.Trim();
        var colon = t.IndexOf(':');
        var kind = (colon < 0 ? t : t[..colon]).ToLowerInvariant();
        var arg = colon < 0 ? "" : t[(colon + 1)..];
        try
        {
            switch (kind)
            {
                case "reload":
                    transition = Reload;
                    return true;
                case "back-forward" or "backforward":
                    transition = BackForward;
                    return true;
                case "viewport":
                    var parts = arg.Split('x', 'X', '×');
                    if (parts.Length == 2
                        && int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var w)
                        && int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var h))
                    {
                        transition = Viewport(w, h);
                        return true;
                    }
                    return false;
                case "offline":
                    transition = arg.Length == 0
                        ? Offline()
                        : int.TryParse(arg, NumberStyles.Integer, CultureInfo.InvariantCulture, out var ms) ? Offline(ms) : null;
                    return transition != null;
                case "double-submit":
                    transition = DoubleSubmit(arg);
                    return true;
            }
        }
        catch (ArgumentException)
        {
            return false;
        }
        return false;
    }

    public override string ToString() => Label;
}

/// <summary>
/// A tester action a transition Law watches: <c>After(LawAction.Click("#add-to-cart"))</c>. Shadow checks it when
/// you perform the action yourself; transition checks and explore runs perform it for you.
/// </summary>
public sealed class LawAction
{
    private LawAction(string kind, string? selector, string? value, string? key)
    {
        Kind = kind;
        Selector = selector;
        Value = value;
        Key = key;
    }

    /// <summary><c>click</c>, <c>fill</c>, <c>press</c> or <c>select</c>.</summary>
    public string Kind { get; }
    public string? Selector { get; }
    public string? Value { get; }
    public string? Key { get; }

    public string Label => Kind switch
    {
        "press" => Selector == null ? $"press {Key}" : $"press {Key} in {Selector}",
        _ => $"{Kind} {Selector}"
    };

    /// <summary>Clicking an element matching <paramref name="selector"/> (or inside it).</summary>
    public static LawAction Click(string selector)
    {
        RequireSelector(selector);
        return new LawAction("click", selector.Trim(), null, null);
    }

    /// <summary>Changing the value of a field matching <paramref name="selector"/>. Checks and explore runs type <paramref name="value"/>.</summary>
    public static LawAction Fill(string selector, string value = "test")
    {
        RequireSelector(selector);
        return new LawAction("fill", selector.Trim(), value ?? "", null);
    }

    /// <summary>Pressing <paramref name="key"/> (<c>Enter</c>, <c>Escape</c>), optionally only inside <paramref name="selector"/>.</summary>
    public static LawAction Press(string key, string? selector = null)
    {
        if (string.IsNullOrWhiteSpace(key))
            throw new ArgumentException("LawAction.Press needs a key such as \"Enter\".", nameof(key));
        return new LawAction("press", string.IsNullOrWhiteSpace(selector) ? null : selector.Trim(), null, key.Trim());
    }

    /// <summary>Choosing an option in a select matching <paramref name="selector"/>. Checks and explore runs pick <paramref name="value"/>.</summary>
    public static LawAction Select(string selector, string value = "")
    {
        RequireSelector(selector);
        return new LawAction("select", selector.Trim(), value ?? "", null);
    }

    internal static void RequireSelector(string? selector)
    {
        if (string.IsNullOrWhiteSpace(selector))
            throw new ArgumentException("A CSS selector is required.", nameof(selector));
        if (selector.Contains('\n') || selector.Contains('\r') || selector.Length > 500)
            throw new ArgumentException("The selector must be a single line of at most 500 characters.", nameof(selector));
    }

    public override string ToString() => Label;
}

/// <summary>The facts before and after a transition, for checks that prefer one parameter: <c>t =&gt; t.After.Count(".item") == t.Before.Count(".item")</c>.</summary>
public sealed class TransitionFacts
{
    internal TransitionFacts(PageFacts before, PageFacts after)
    {
        Before = before;
        After = after;
    }

    public PageFacts Before { get; }
    public PageFacts After { get; }
}

/// <summary>
/// A Law over a transition. <c>b</c> are the facts before, <c>a</c> after:
/// <c>.Across(Transition.Reload).Expect((b, a) =&gt; a.Number(".badge") == b.Number(".badge"))</c>.
/// Facts the checks read from <c>b</c> are captured before the action; a fact first read on a branch the
/// capture did not see makes that run not applicable and is captured next time.
/// </summary>
public sealed class TransitionLaw
{
    private readonly LawSpec _spec;

    internal TransitionLaw(LawSpec spec) => _spec = spec;

    /// <summary>Only check when <paramref name="guard"/> holds on the page before the action.</summary>
    public TransitionLaw When(Func<PageFacts, bool> guard)
    {
        _spec.PageWhen = guard;
        _spec.Touch();
        return this;
    }

    public TransitionLaw Expect(Func<PageFacts, PageFacts, bool> assertion) => Add(null, forbid: false, assertion);

    public TransitionLaw Expect(string checkName, Func<PageFacts, PageFacts, bool> assertion) => Add(checkName, forbid: false, assertion);

    public TransitionLaw Forbid(Func<PageFacts, PageFacts, bool> forbiddenPredicate) => Add(null, forbid: true, forbiddenPredicate);

    public TransitionLaw Forbid(string checkName, Func<PageFacts, PageFacts, bool> forbiddenPredicate) => Add(checkName, forbid: true, forbiddenPredicate);

    public TransitionLaw Severity(Severity severity)
    {
        _spec.Severity = severity;
        _spec.Touch();
        return this;
    }

    public TransitionLaw Tags(params string[] tags)
    {
        LawBuilderShared.AddTags(_spec, tags);
        return this;
    }

    /// <summary>Re-read the "after" page once after a short delay before reporting a failure (default on).</summary>
    public TransitionLaw Confirm(bool confirm = true)
    {
        _spec.Confirm = confirm;
        _spec.Touch();
        return this;
    }

    /// <summary>
    /// <c>After(LawAction...)</c> Laws are checked when you perform the action yourself (default on).
    /// <c>Passive(false)</c> leaves them to transition checks and explore runs.
    /// </summary>
    public TransitionLaw Passive(bool passive = true)
    {
        _spec.Passive = passive;
        _spec.Touch();
        return this;
    }

    private TransitionLaw Add(string? name, bool forbid, Func<PageFacts, PageFacts, bool> predicate)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        _spec.AddCheck(_spec.TransitionChecks, name, forbid, t => predicate(t.Before, t.After));
        return this;
    }
}
