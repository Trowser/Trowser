using Trowser.Security;

namespace Trowser.Laws;

/// <summary>State shared by <see cref="LawBuilder"/> and the typed builders it hands out; registers the Law.</summary>
internal sealed class LawSpec
{
    private readonly LawRegistry _registry;
    private readonly string? _defaultPagePattern;
    private bool _registered;

    public LawSpec(LawRegistry registry, string name, string? siteFilter, string? sourceFile, string? defaultPagePattern, string? culture)
    {
        _registry = registry;
        Name = name;
        SiteFilter = siteFilter;
        SourceFile = sourceFile;
        _defaultPagePattern = defaultPagePattern;
        Culture = culture;
    }

    public string Name { get; }
    public string? SiteFilter { get; }
    public string? SourceFile { get; set; }
    public string? Culture { get; }
    public LawTriggerKind Trigger { get; private set; } = LawTriggerKind.Page;
    public string? Pattern { get; private set; }
    public bool HasAssertion { get; private set; }
    public LawCostClass Cost { get; set; } = LawCostClass.Page;
    public Severity Severity { get; set; } = Severity.Medium;
    public HashSet<string> Tags { get; } = new(StringComparer.OrdinalIgnoreCase);
    public bool Confirm { get; set; } = true;
    public bool AnyHost { get; set; }

    public Func<PageFacts, bool>? PageWhen { get; set; }
    public List<LawCheck<PageFacts>> PageChecks { get; } = [];
    public Func<ResponseFacts, bool>? ResponseWhen { get; set; }
    public List<LawCheck<ResponseFacts>> ResponseChecks { get; } = [];
    public Func<ConsoleFacts, bool>? ConsoleWhen { get; set; }
    public List<LawCheck<ConsoleFacts>> ConsoleChecks { get; } = [];
    public List<LawCheck<TransitionFacts>> TransitionChecks { get; } = [];
    public Transition? Transition { get; private set; }
    public LawAction? TransitionAction { get; private set; }
    public bool Passive { get; set; } = true;

    public void SetTransition(string method, Transition? transition, LawAction? action)
    {
        if (transition == null && action == null)
            throw new ArgumentNullException(method == "After" ? "action" : "transition");
        if (Trigger is LawTriggerKind.Response or LawTriggerKind.Console)
            throw new InvalidOperationException($"Law \"{Name}\": .{method}() works on page Laws, not OnResponse/OnConsole.");
        var pattern = Trigger == LawTriggerKind.Page ? Pattern : null;
        SetTrigger(method, LawTriggerKind.Transition, pattern, LawCostClass.Heavy);
        Transition = transition;
        TransitionAction = action;
        Touch();
    }

    public void SetTrigger(string method, LawTriggerKind trigger, string? pattern, LawCostClass cost)
    {
        if (HasAssertion)
            throw new InvalidOperationException(
                $"Law \"{Name}\": .{method}() must come before .Expect() / .Forbid(). " +
                "Triggers and OnPage/OnResponse patterns cannot be changed after the assertion.");
        Trigger = trigger;
        Pattern = pattern;
        Cost = cost;
        Touch();
    }

    public void AddCheck<T>(List<LawCheck<T>> checks, string? name, bool forbid, Func<T, bool> predicate)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        if (name != null && string.IsNullOrWhiteSpace(name))
            throw new ArgumentException($"Law \"{Name}\": a check name must not be empty.", nameof(name));
        if (name != null && checks.Any(c => string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException($"Law \"{Name}\": two checks are named \"{name}\".");
        checks.Add(new LawCheck<T> { Name = name?.Trim(), Forbid = forbid, Predicate = predicate });
        HasAssertion = true;
        Register();
    }

    public void Touch()
    {
        if (_registered)
            Register();
    }

    private void Register()
    {
        var pagePattern = Trigger is LawTriggerKind.Page or LawTriggerKind.Transition ? Pattern ?? _defaultPagePattern : Pattern;
        var def = new LawDefinition
        {
            Id = LawRegistry.MakeId(SourceFile, Name),
            Name = Name,
            SiteFilter = SiteFilter,
            Trigger = Trigger,
            TriggerPattern = pagePattern,
            Cost = Cost,
            Severity = Severity,
            Tags = Tags,
            ConfirmOnFail = Confirm,
            SourceFile = SourceFile,
            Culture = Culture,
            AnyHost = AnyHost,
            PageWhen = PageWhen,
            PageChecks = PageChecks.ToList(),
            ResponseWhen = ResponseWhen,
            ResponseChecks = ResponseChecks.ToList(),
            ConsoleWhen = ConsoleWhen,
            ConsoleChecks = ConsoleChecks.ToList(),
            TransitionChecks = TransitionChecks.ToList(),
            Transition = Transition,
            TransitionAction = TransitionAction,
            Passive = Passive
        };
        _registry.Register(def);
        _registered = true;
    }
}

/// <summary>
/// Start of a Law: <c>Law("name")</c>. Pick a trigger (<see cref="OnPage"/>, <see cref="OnResponse"/>,
/// <see cref="OnConsole"/>, <see cref="OnDemand"/>) to get a builder whose lambdas are typed for it, so
/// <c>p =&gt;</c>, <c>r =&gt;</c> and <c>c =&gt;</c> need no type annotation. Without a trigger the Law is a page Law on every page.
/// </summary>
public sealed class LawBuilder
{
    private readonly LawSpec _spec;

    internal LawBuilder(
        LawRegistry registry,
        string name,
        string? siteFilter,
        string? sourceFile = null,
        string? defaultPagePattern = null,
        string? culture = null)
    {
        _spec = new LawSpec(registry, name, siteFilter, sourceFile, defaultPagePattern, culture);
    }

    internal LawBuilder WithSourceFile(string path)
    {
        _spec.SourceFile = path;
        return this;
    }

    /// <summary>Check on every page load whose path matches <paramref name="pathPattern"/> (<c>/cart*</c>, <c>*</c>).</summary>
    public PageLaw OnPage(string pathPattern)
    {
        _spec.SetTrigger(nameof(OnPage), LawTriggerKind.Page, pathPattern, LawCostClass.Page);
        return new PageLaw(_spec);
    }

    /// <summary>Check every response matching <paramref name="methodAndPathPattern"/> (<c>GET /api/cart*</c>).</summary>
    public ResponseLaw OnResponse(string methodAndPathPattern)
    {
        _spec.SetTrigger(nameof(OnResponse), LawTriggerKind.Response, methodAndPathPattern, LawCostClass.Response);
        return new ResponseLaw(_spec);
    }

    /// <summary>Check console messages whose level contains <paramref name="levelPattern"/> (<c>error</c>).</summary>
    public ConsoleLaw OnConsole(string? levelPattern = null)
    {
        _spec.SetTrigger(nameof(OnConsole), LawTriggerKind.Console, levelPattern, LawCostClass.Console);
        return new ConsoleLaw(_spec);
    }

    /// <summary>Page facts, checked only when asked: Check Laws, Shadow Heavy, scripts. Never on navigation.</summary>
    public PageLaw OnDemand()
    {
        _spec.SetTrigger(nameof(OnDemand), LawTriggerKind.Demand, null, LawCostClass.Heavy);
        return new PageLaw(_spec);
    }

    /// <summary>Page facts, checked by the serendipity timer and on demand.</summary>
    public PageLaw OnTimer()
    {
        _spec.SetTrigger(nameof(OnTimer), LawTriggerKind.Timer, null, LawCostClass.Heavy);
        return new PageLaw(_spec);
    }

    /// <summary>Obsolete: there is one serendipity timer (Shadow settings); the interval is ignored.</summary>
    [Obsolete("The interval is ignored; use OnTimer(). The serendipity interval is set in Shadow settings.")]
    public PageLaw OnTimer(string? interval) => OnTimer();

    /// <summary>Before/after facts across <paramref name="transition"/> on every page (or the <c>Site</c> default pages).</summary>
    public TransitionLaw Across(Transition transition)
    {
        _spec.SetTransition(nameof(Across), transition, null);
        return new TransitionLaw(_spec);
    }

    /// <summary>Before/after facts around a tester action on every page (or the <c>Site</c> default pages).</summary>
    public TransitionLaw After(LawAction action)
    {
        _spec.SetTransition(nameof(After), null, action);
        return new TransitionLaw(_spec);
    }

    /// <summary>Page facts, checked after scripted actions and on demand.</summary>
    public PageLaw OnAction(string? description = null)
    {
        _spec.SetTrigger(nameof(OnAction), LawTriggerKind.Action, description, LawCostClass.Heavy);
        return new PageLaw(_spec);
    }

    public LawBuilder When(Func<PageFacts, bool> guard)
    {
        _spec.PageWhen = guard;
        _spec.Touch();
        return this;
    }

    public LawBuilder Expect(Func<PageFacts, bool> assertion) => Add(null, forbid: false, assertion);

    public LawBuilder Expect(string checkName, Func<PageFacts, bool> assertion) => Add(checkName, forbid: false, assertion);

    public LawBuilder Forbid(Func<PageFacts, bool> forbiddenPredicate) => Add(null, forbid: true, forbiddenPredicate);

    public LawBuilder Forbid(string checkName, Func<PageFacts, bool> forbiddenPredicate) => Add(checkName, forbid: true, forbiddenPredicate);

    public LawBuilder Severity(Severity severity)
    {
        _spec.Severity = severity;
        _spec.Touch();
        return this;
    }

    public LawBuilder Tags(params string[] tags)
    {
        LawBuilderShared.AddTags(_spec, tags);
        return this;
    }

    public LawBuilder Cost(LawCostClass cost)
    {
        _spec.Cost = cost;
        _spec.Touch();
        return this;
    }

    public LawBuilder Confirm(bool confirm = true)
    {
        _spec.Confirm = confirm;
        _spec.Touch();
        return this;
    }

    private LawBuilder Add(string? name, bool forbid, Func<PageFacts, bool> predicate)
    {
        _spec.AddCheck(_spec.PageChecks, name, forbid, predicate);
        return this;
    }
}

/// <summary>A Law over the page (DOM, URL, title, the page's responses, session memory). Lambdas receive <see cref="PageFacts"/>.</summary>
public sealed class PageLaw
{
    private readonly LawSpec _spec;

    internal PageLaw(LawSpec spec) => _spec = spec;

    /// <summary>Turn this into a transition Law: before/after facts across <paramref name="transition"/> on these pages.</summary>
    public TransitionLaw Across(Transition transition)
    {
        _spec.SetTransition(nameof(Across), transition, null);
        return new TransitionLaw(_spec);
    }

    /// <summary>Turn this into a transition Law: before/after facts around a tester action on these pages.</summary>
    public TransitionLaw After(LawAction action)
    {
        _spec.SetTransition(nameof(After), null, action);
        return new TransitionLaw(_spec);
    }

    /// <summary>Only check pages where <paramref name="guard"/> holds; otherwise the Law is not applicable.</summary>
    public PageLaw When(Func<PageFacts, bool> guard)
    {
        _spec.PageWhen = guard;
        _spec.Touch();
        return this;
    }

    /// <summary>Must hold. Several Expect/Forbid calls are separate checks; every failing one is reported.</summary>
    public PageLaw Expect(Func<PageFacts, bool> assertion) => Add(null, forbid: false, assertion);

    /// <summary>Named check: failures say <c>Check 'name' failed</c>.</summary>
    public PageLaw Expect(string checkName, Func<PageFacts, bool> assertion) => Add(checkName, forbid: false, assertion);

    /// <summary>Must never hold.</summary>
    public PageLaw Forbid(Func<PageFacts, bool> forbiddenPredicate) => Add(null, forbid: true, forbiddenPredicate);

    public PageLaw Forbid(string checkName, Func<PageFacts, bool> forbiddenPredicate) => Add(checkName, forbid: true, forbiddenPredicate);

    public PageLaw Severity(Severity severity)
    {
        _spec.Severity = severity;
        _spec.Touch();
        return this;
    }

    public PageLaw Tags(params string[] tags)
    {
        LawBuilderShared.AddTags(_spec, tags);
        return this;
    }

    public PageLaw Cost(LawCostClass cost)
    {
        _spec.Cost = cost;
        _spec.Touch();
        return this;
    }

    /// <summary>Re-read the page once after a short delay before reporting a failure (default on).</summary>
    public PageLaw Confirm(bool confirm = true)
    {
        _spec.Confirm = confirm;
        _spec.Touch();
        return this;
    }

    private PageLaw Add(string? name, bool forbid, Func<PageFacts, bool> predicate)
    {
        _spec.AddCheck(_spec.PageChecks, name, forbid, predicate);
        return this;
    }
}

/// <summary>A Law over each matching network response. Lambdas receive <see cref="ResponseFacts"/>.</summary>
public sealed class ResponseLaw
{
    private readonly LawSpec _spec;

    internal ResponseLaw(LawSpec spec) => _spec = spec;

    public ResponseLaw When(Func<ResponseFacts, bool> guard)
    {
        _spec.ResponseWhen = guard;
        _spec.Touch();
        return this;
    }

    public ResponseLaw Expect(Func<ResponseFacts, bool> assertion) => Add(null, forbid: false, assertion);

    public ResponseLaw Expect(string checkName, Func<ResponseFacts, bool> assertion) => Add(checkName, forbid: false, assertion);

    public ResponseLaw Forbid(Func<ResponseFacts, bool> forbiddenPredicate) => Add(null, forbid: true, forbiddenPredicate);

    public ResponseLaw Forbid(string checkName, Func<ResponseFacts, bool> forbiddenPredicate) => Add(checkName, forbid: true, forbiddenPredicate);

    /// <summary>
    /// Also check responses from other sites (CDNs, analytics, third-party APIs). By default a response Law
    /// only sees responses from the <c>Site(...)</c> host, or from the page's own site when there is no <c>Site</c>.
    /// </summary>
    public ResponseLaw FromAnyHost()
    {
        _spec.AnyHost = true;
        _spec.Touch();
        return this;
    }

    public ResponseLaw Severity(Severity severity)
    {
        _spec.Severity = severity;
        _spec.Touch();
        return this;
    }

    public ResponseLaw Tags(params string[] tags)
    {
        LawBuilderShared.AddTags(_spec, tags);
        return this;
    }

    public ResponseLaw Cost(LawCostClass cost)
    {
        _spec.Cost = cost;
        _spec.Touch();
        return this;
    }

    public ResponseLaw Confirm(bool confirm = true)
    {
        _spec.Confirm = confirm;
        _spec.Touch();
        return this;
    }

    private ResponseLaw Add(string? name, bool forbid, Func<ResponseFacts, bool> predicate)
    {
        _spec.AddCheck(_spec.ResponseChecks, name, forbid, predicate);
        return this;
    }
}

/// <summary>A Law over each matching console message. Lambdas receive <see cref="ConsoleFacts"/>.</summary>
public sealed class ConsoleLaw
{
    private readonly LawSpec _spec;

    internal ConsoleLaw(LawSpec spec) => _spec = spec;

    public ConsoleLaw When(Func<ConsoleFacts, bool> guard)
    {
        _spec.ConsoleWhen = guard;
        _spec.Touch();
        return this;
    }

    public ConsoleLaw Expect(Func<ConsoleFacts, bool> assertion) => Add(null, forbid: false, assertion);

    public ConsoleLaw Expect(string checkName, Func<ConsoleFacts, bool> assertion) => Add(checkName, forbid: false, assertion);

    public ConsoleLaw Forbid(Func<ConsoleFacts, bool> forbiddenPredicate) => Add(null, forbid: true, forbiddenPredicate);

    public ConsoleLaw Forbid(string checkName, Func<ConsoleFacts, bool> forbiddenPredicate) => Add(checkName, forbid: true, forbiddenPredicate);

    public ConsoleLaw Severity(Severity severity)
    {
        _spec.Severity = severity;
        _spec.Touch();
        return this;
    }

    public ConsoleLaw Tags(params string[] tags)
    {
        LawBuilderShared.AddTags(_spec, tags);
        return this;
    }

    public ConsoleLaw Cost(LawCostClass cost)
    {
        _spec.Cost = cost;
        _spec.Touch();
        return this;
    }

    public ConsoleLaw Confirm(bool confirm = true)
    {
        _spec.Confirm = confirm;
        _spec.Touch();
        return this;
    }

    private ConsoleLaw Add(string? name, bool forbid, Func<ConsoleFacts, bool> predicate)
    {
        _spec.AddCheck(_spec.ConsoleChecks, name, forbid, predicate);
        return this;
    }
}

internal static class LawBuilderShared
{
    public static void AddTags(LawSpec spec, string[] tags)
    {
        foreach (var t in tags)
            if (!string.IsNullOrWhiteSpace(t))
                spec.Tags.Add(t.Trim());
        spec.Touch();
    }
}
