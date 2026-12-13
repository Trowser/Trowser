using System.IO;
using Trowser.Decisions;
using Trowser.Security;

namespace Trowser.Laws;

/// <summary>
/// Turns the best new Law proposal into a review-lane Decision card in the AI Assistant, throttled:
/// one open card at a time, at most <see cref="MaxCardsPerSession"/> per session, only when
/// <see cref="Enabled"/> says so. A card with no answer simply expires; nothing happens to the proposal.
/// </summary>
public sealed class LawProposalDecisions
{
    public const string CheckpointPrefix = "law-proposal:";
    public const int MaxCardsPerSession = 5;
    private const int CardTimeoutMs = 600_000;
    private static readonly TimeSpan Debounce = TimeSpan.FromSeconds(2);

    private readonly LawService _laws;
    private readonly DecisionStore _decisions;
    private readonly Func<bool> _enabled;
    private readonly object _lock = new();
    private readonly HashSet<string> _asked = new(StringComparer.Ordinal);
    private string? _openDecisionId;
    private string? _openProposalId;
    private int _cardsThisSession;
    private bool _pickScheduled;

    public const string AcceptKey = "A";
    public const string AcceptLowKey = "B";
    public const string EditKey = "C";
    public const string RejectKey = "D";
    public const string NeverSimilarKey = "E";

    /// <summary>The tester chose "Edit first": the host should open the proposal in the Proposals tab.</summary>
    public event Action<LawProposal>? EditRequested;

    /// <summary>A card action ran (accepted, rejected...). Message is for the status bar / log.</summary>
    public event Action<string>? Acted;

    public LawProposalDecisions(LawService laws, DecisionStore decisions, Func<bool> enabled)
    {
        _laws = laws;
        _decisions = decisions;
        _enabled = enabled;
        _laws.Proposals.Added += _ => SchedulePick();
        _laws.Proposals.Removed += OnProposalRemoved;
        _decisions.Resolved += OnResolved;
    }

    public int CardsThisSession
    {
        get { lock (_lock) return _cardsThisSession; }
    }

    private void SchedulePick()
    {
        lock (_lock)
        {
            if (_pickScheduled || _openDecisionId != null || _cardsThisSession >= MaxCardsPerSession)
                return;
            _pickScheduled = true;
        }
        // Debounce: one ranking pass adds several proposals; ask about the best of them, not the first.
        _ = Task.Delay(Debounce).ContinueWith(_ => PickAndAsk(), TaskScheduler.Default);
    }

    /// <summary>Raises a card for the best proposal not asked about yet. Returns the decision, or null.</summary>
    internal Decision? PickAndAsk()
    {
        LawProposal? best;
        lock (_lock)
        {
            _pickScheduled = false;
            if (!SafeEnabled() || _openDecisionId != null || _cardsThisSession >= MaxCardsPerSession)
                return null;
            best = _laws.Proposals.Proposals.FirstOrDefault(p => !_asked.Contains(p.Id));
            if (best == null)
                return null;
            _asked.Add(best.Id);
            _cardsThisSession++;
            _openProposalId = best.Id;
            _openDecisionId = "";
        }

        var decision = _decisions.Add(BuildDecision(best));
        lock (_lock)
        {
            if (_openDecisionId == "")
                _openDecisionId = decision.Id;
        }
        return decision;
    }

    internal static Decision BuildDecision(LawProposal p)
    {
        var evidence = p.Evidence.Count > 0 ? " " + string.Join(" ", p.Evidence.Take(2)) : "";
        return new Decision
        {
            Question = $"Mined Law proposal (score {p.Score}): {p.Title}. Keep it?",
            Lane = DecisionLanes.Review,
            Urgency = DecisionUrgencies.Low,
            TimeoutMs = CardTimeoutMs,
            CheckpointId = CheckpointPrefix + p.Id,
            Recommendation = Trim(p.Rationale + evidence, 400),
            Options =
            [
                new DecisionOption { Key = AcceptKey, Label = "Accept", Detail = "Add it to your mined Laws file for this site." },
                new DecisionOption { Key = AcceptLowKey, Label = "Accept as Low", Detail = "Add it with severity Low (a hint, not an alarm)." },
                new DecisionOption { Key = EditKey, Label = "Edit first", Detail = "Open it in Shadow → Laws → Proposals." },
                new DecisionOption { Key = RejectKey, Label = "Reject", Detail = "Drop this proposal." },
                new DecisionOption { Key = NeverSimilarKey, Label = "Never propose similar", Detail = "Drop it and stop proposing this kind of Law for this field on this site." }
            ]
        };
    }

    private static string Trim(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";

    private bool SafeEnabled()
    {
        try
        {
            return _enabled();
        }
        catch
        {
            return false;
        }
    }

    private void OnProposalRemoved(string proposalId)
    {
        string? decisionId;
        lock (_lock)
        {
            if (_openProposalId != proposalId || string.IsNullOrEmpty(_openDecisionId))
                return;
            decisionId = _openDecisionId;
        }
        // Accepted or rejected elsewhere (Proposals tab, REST) or withdrawn by a counterexample.
        _decisions.Cancel(decisionId, "The proposal is no longer pending.");
    }

    private void OnResolved(Decision decision)
    {
        if (decision.CheckpointId?.StartsWith(CheckpointPrefix, StringComparison.Ordinal) != true)
            return;
        var proposalId = decision.CheckpointId[CheckpointPrefix.Length..];
        lock (_lock)
        {
            if (_openDecisionId == decision.Id || _openProposalId == proposalId)
            {
                _openDecisionId = null;
                _openProposalId = null;
            }
        }

        if (decision.Status == DecisionStatuses.Answered)
            _ = ActAsync(proposalId, decision.AnswerKey);

        // Free slot: the next best proposal (if any) may get a card.
        SchedulePick();
    }

    internal async Task ActAsync(string proposalId, string? key)
    {
        try
        {
            switch (key)
            {
                case AcceptKey:
                case AcceptLowKey:
                    var accepted = await _laws.AcceptProposalAsync(proposalId, key == AcceptLowKey ? Severity.Low : null);
                    if (accepted is { } a)
                        Acted?.Invoke($"Law accepted into {Path.GetFileName(a.Path)}: {a.Proposal.Title}");
                    break;
                case EditKey:
                    var p = _laws.Proposals.Get(proposalId);
                    if (p != null)
                        EditRequested?.Invoke(p);
                    break;
                case RejectKey:
                    if (_laws.Proposals.Reject(proposalId))
                        Acted?.Invoke("Law proposal rejected.");
                    break;
                case NeverSimilarKey:
                    if (_laws.Proposals.Reject(proposalId, similar: true))
                        Acted?.Invoke("Law proposal rejected; similar proposals will not be offered again.");
                    break;
            }
        }
        catch (Exception ex)
        {
            Acted?.Invoke("Law proposal: " + ex.Message);
        }
    }
}
