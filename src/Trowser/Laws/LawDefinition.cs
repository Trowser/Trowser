using System.Collections.Concurrent;
using Trowser.Security;

namespace Trowser.Laws;

/// <summary>One <c>.Expect(...)</c> or <c>.Forbid(...)</c> of a Law, optionally named.</summary>
public sealed class LawCheck<TFacts>
{
    public string? Name { get; init; }
    public bool Forbid { get; init; }
    public required Func<TFacts, bool> Predicate { get; init; }
}

public sealed class LawDefinition
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public string? SiteFilter { get; init; }
    public LawTriggerKind Trigger { get; init; }
    public string? TriggerPattern { get; init; }
    public LawCostClass Cost { get; init; } = LawCostClass.Page;
    public Severity Severity { get; init; } = Severity.Medium;
    public HashSet<string> Tags { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public bool ConfirmOnFail { get; init; } = true;
    public string? SourceFile { get; init; }

    /// <summary>Culture used to read ambiguous numbers such as <c>1.234</c> (from <c>Site(..., culture:)</c>).</summary>
    public string? Culture { get; init; }

    /// <summary>Response Laws only: also check third-party responses (<c>.FromAnyHost()</c>).</summary>
    public bool AnyHost { get; init; }

    public Func<PageFacts, bool>? PageWhen { get; init; }
    public IReadOnlyList<LawCheck<PageFacts>> PageChecks { get; init; } = [];

    public Func<ResponseFacts, bool>? ResponseWhen { get; init; }
    public IReadOnlyList<LawCheck<ResponseFacts>> ResponseChecks { get; init; } = [];

    public Func<ConsoleFacts, bool>? ConsoleWhen { get; init; }
    public IReadOnlyList<LawCheck<ConsoleFacts>> ConsoleChecks { get; init; } = [];

    /// <summary>Transition Laws: checks over before/after facts; <see cref="PageWhen"/> guards the before page.</summary>
    public IReadOnlyList<LawCheck<TransitionFacts>> TransitionChecks { get; init; } = [];

    /// <summary>Transition Laws: what Trowser does between before and after (<c>Across(...)</c>).</summary>
    public Transition? Transition { get; init; }

    /// <summary>Transition Laws: the tester action between before and after (<c>After(...)</c>).</summary>
    public LawAction? TransitionAction { get; init; }

    /// <summary><c>After(...)</c> Laws: also check when the tester performs the action (default on).</summary>
    public bool Passive { get; init; } = true;

    /// <summary>"reload", "click #add", … for transition Laws; null otherwise.</summary>
    public string? TransitionLabel => Transition?.Label ?? TransitionAction?.Label;

    /// <summary>
    /// Before-facts keys learned at runtime: a check read them on a branch the collect pass did not see.
    /// Captured up front on the next run so the Law becomes applicable.
    /// </summary>
    internal ConcurrentDictionary<string, byte> LearnedBeforeKeys { get; } = new(StringComparer.Ordinal);

    /// <summary>All page expectations combined with AND (null when there are none).</summary>
    public Func<PageFacts, bool>? PageExpect => CombineExpect(PageChecks);

    /// <summary>All page prohibitions combined with OR (null when there are none).</summary>
    public Func<PageFacts, bool>? PageForbid => CombineForbid(PageChecks);

    public Func<ResponseFacts, bool>? ResponseExpect => CombineExpect(ResponseChecks);
    public Func<ResponseFacts, bool>? ResponseForbid => CombineForbid(ResponseChecks);
    public Func<ConsoleFacts, bool>? ConsoleExpect => CombineExpect(ConsoleChecks);
    public Func<ConsoleFacts, bool>? ConsoleForbid => CombineForbid(ConsoleChecks);

    public DateTime? LastEvaluatedUtc { get; set; }

    /// <summary>Page, Action, Timer and Demand Laws all evaluate <see cref="PageFacts"/> predicates.</summary>
    public bool UsesPageFacts => Trigger is LawTriggerKind.Page or LawTriggerKind.Action or LawTriggerKind.Timer or LawTriggerKind.Demand;
    public LawVerdict? LastVerdict { get; set; }
    public string? LastFailDetail { get; set; }
    public string? LastFailUrl { get; set; }
    public int PassCount { get; set; }
    public int FailCount { get; set; }
    public int NotApplicableCount { get; set; }

    /// <summary>Why the Law was not applicable, with counts (When guard, path pattern, missing response, …).</summary>
    public ConcurrentDictionary<string, int> NotApplicableReasons { get; } = new(StringComparer.Ordinal);

    /// <summary>Most frequent not-applicable reason, or null.</summary>
    public (string Reason, int Count)? TopNotApplicableReason
    {
        get
        {
            var top = NotApplicableReasons.OrderByDescending(kv => kv.Value).FirstOrDefault();
            return top.Key == null ? null : (top.Key, top.Value);
        }
    }

    /// <summary>Most coverage entries kept per Law (<see cref="CheckedOn"/>).</summary>
    public const int MaxCheckedOn = 20;

    private readonly ConcurrentDictionary<string, byte> _checkedOn = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Page paths and endpoints where the Law passed or failed this session (at most <see cref="MaxCheckedOn"/>).</summary>
    public IReadOnlyList<string> CheckedOn => _checkedOn.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>Repro script written by the last explore run that broke this Law.</summary>
    public string? LastReproPath { get; set; }

    /// <summary>Steps of that repro (shrunk trail), in tester words.</summary>
    public IReadOnlyList<string> LastReproSteps { get; set; } = [];

    internal void NoteCheckedOn(string? url)
    {
        var key = CoverageKey(url);
        if (key == null || _checkedOn.ContainsKey(key) || _checkedOn.Count >= MaxCheckedOn)
            return;
        _checkedOn.TryAdd(key, 0);
    }

    /// <summary>The path of <paramref name="url"/> ("/" for the root), or a trimmed raw value when it is not absolute.</summary>
    internal static string? CoverageKey(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return null;
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return string.IsNullOrEmpty(uri.AbsolutePath) ? "/" : uri.AbsolutePath;
        var raw = url.Trim();
        return raw.Length <= 120 ? raw : raw[..120];
    }

    internal void NoteNotApplicable(string? reason)
    {
        var key = string.IsNullOrWhiteSpace(reason) ? "not applicable" : reason;
        if (NotApplicableReasons.Count >= 20 && !NotApplicableReasons.ContainsKey(key))
            key = "other";
        NotApplicableReasons.AddOrUpdate(key, 1, (_, n) => n + 1);
    }

    /// <summary>When the Law runs, in tester words: "Every page", "On demand", "Responses", …</summary>
    public string TriggerLabel => Trigger switch
    {
        LawTriggerKind.Page => "Every page",
        LawTriggerKind.Demand => "On demand",
        LawTriggerKind.Action => "After actions",
        LawTriggerKind.Timer => "Timer",
        LawTriggerKind.Response => "Responses",
        LawTriggerKind.Console => "Console",
        LawTriggerKind.Transition => TransitionAction != null ? $"After {TransitionAction.Label}" : $"Across {Transition?.Label}",
        _ => Trigger.ToString()
    };

    /// <summary>Last verdict, or why the Law never ran: "never exercised (When guard 31×)".</summary>
    public string StatusLabel =>
        LastVerdict?.ToString()
        ?? (TopNotApplicableReason is { } top ? $"never exercised ({top.Reason} {top.Count}×)" : "not exercised");

    private static Func<T, bool>? CombineExpect<T>(IReadOnlyList<LawCheck<T>> checks)
    {
        var list = checks.Where(c => !c.Forbid).Select(c => c.Predicate).ToList();
        return list.Count == 0 ? null : facts => list.All(p => p(facts));
    }

    private static Func<T, bool>? CombineForbid<T>(IReadOnlyList<LawCheck<T>> checks)
    {
        var list = checks.Where(c => c.Forbid).Select(c => c.Predicate).ToList();
        return list.Count == 0 ? null : facts => list.Any(p => p(facts));
    }
}
