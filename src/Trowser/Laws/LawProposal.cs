using System.IO;
using System.Text.Json;

namespace Trowser.Laws;

public sealed class LawProposal
{
    public required string Id { get; init; }
    public required string Title { get; init; }
    public required string Code { get; init; }
    public string Source { get; init; } = "mining";
    public string? Kind { get; init; }
    public int Observations { get; init; }
    public int Counterexamples { get; init; }
    public DateTime CreatedUtc { get; init; } = DateTime.UtcNow;
    public string? Host { get; init; }
    public string? Rationale { get; init; }
    public IReadOnlyList<string> Evidence { get; init; } = [];

    /// <summary>Ranking 0–100: kind strength, sample size, distinct pages, nearby findings. Higher is offered first.</summary>
    public int Score { get; init; }

    /// <summary>
    /// Proposals with the same key are "similar" (same kind, host and field/selector). "Never propose similar"
    /// remembers this key so the miner stops offering that kind of Law for that field on that site.
    /// </summary>
    public string? SimilarityKey { get; init; }

    /// <summary>Distinct page paths the pattern was seen from.</summary>
    public int Pages { get; init; }

    /// <summary>A copy with different code (e.g. severity rewritten on "accept as Low").</summary>
    public LawProposal WithCode(string code) => new()
    {
        Id = Id,
        Title = Title,
        Code = code,
        Source = Source,
        Kind = Kind,
        Observations = Observations,
        Counterexamples = Counterexamples,
        CreatedUtc = CreatedUtc,
        Host = Host,
        Rationale = Rationale,
        Evidence = Evidence,
        Score = Score,
        SimilarityKey = SimilarityKey,
        Pages = Pages
    };
}

/// <summary>
/// Pending Law proposals and the ids the user rejected. With <see cref="EnablePersistence"/> both survive restarts,
/// so a rejected proposal is not offered again.
/// </summary>
public sealed class LawProposalStore
{
    private const int MaxProposals = 500;
    private const int MaxRejected = 5000;

    private readonly object _lock = new();
    private readonly List<LawProposal> _proposals = [];
    private readonly HashSet<string> _rejected = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _rejectedSimilar = new(StringComparer.OrdinalIgnoreCase);
    private string? _persistPath;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private sealed class Persisted
    {
        public List<LawProposal> Proposals { get; set; } = [];
        public List<string> Rejected { get; set; } = [];
        public List<string> RejectedSimilar { get; set; } = [];
    }

    /// <summary>A new proposal was stored. Raised outside the store lock.</summary>
    public event Action<LawProposal>? Added;

    /// <summary>A proposal left the list (accepted, rejected or withdrawn). Raised outside the store lock.</summary>
    public event Action<string>? Removed;

    /// <summary>Pending proposals, best first (highest <see cref="LawProposal.Score"/>, then most observations).</summary>
    public IReadOnlyList<LawProposal> Proposals
    {
        get
        {
            lock (_lock)
                return _proposals
                    .OrderByDescending(p => p.Score)
                    .ThenByDescending(p => p.Observations)
                    .ThenBy(p => p.Title, StringComparer.OrdinalIgnoreCase)
                    .ToList();
        }
    }

    public LawProposal? Get(string id)
    {
        lock (_lock)
            return _proposals.FirstOrDefault(p => p.Id == id);
    }

    /// <summary>True when the user chose "never propose similar" for this key.</summary>
    public bool IsSimilarRejected(string? similarityKey)
    {
        if (string.IsNullOrEmpty(similarityKey))
            return false;
        lock (_lock)
            return _rejectedSimilar.Contains(similarityKey);
    }

    /// <summary>Load proposals and rejections from <paramref name="path"/> and save there after every change.</summary>
    public void EnablePersistence(string path)
    {
        lock (_lock)
        {
            _persistPath = path;
            try
            {
                if (!File.Exists(path))
                    return;
                var data = JsonSerializer.Deserialize<Persisted>(File.ReadAllText(path), JsonOptions);
                if (data == null)
                    return;
                foreach (var id in data.Rejected.Take(MaxRejected))
                    _rejected.Add(id);
                foreach (var key in data.RejectedSimilar.Take(MaxRejected))
                    _rejectedSimilar.Add(key);
                foreach (var p in data.Proposals)
                {
                    if (_proposals.Count >= MaxProposals)
                        break;
                    if (p.Kind != null && LawMiner.RetiredKinds.Contains(p.Kind))
                        continue;
                    if (!_rejected.Contains(p.Id) && !IsSimilarRejectedLocked(p) && _proposals.All(x => x.Id != p.Id))
                        _proposals.Add(p);
                }
                // Lists saved before the per-host caps existed can be long; keep only the best mined ones per host and kind.
                var overCap = _proposals
                    .Where(p => p.Source == "mining")
                    .GroupBy(p => p.Host ?? "", StringComparer.OrdinalIgnoreCase)
                    .SelectMany(g =>
                    {
                        var byKind = g.GroupBy(p => p.Kind ?? "", StringComparer.Ordinal)
                            .SelectMany(k => k.OrderByDescending(p => p.Score).ThenBy(p => p.Id, StringComparer.Ordinal)
                                .Skip(LawMiner.MaxPendingPerHostKind));
                        var best = g.Except(byKind).OrderByDescending(p => p.Score).ThenByDescending(p => p.Observations)
                            .ThenBy(p => p.Id, StringComparer.Ordinal).Skip(LawMiner.MaxPendingPerHost);
                        return byKind.Concat(best);
                    })
                    .ToHashSet();
                _proposals.RemoveAll(overCap.Contains);
            }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
            {
                System.Diagnostics.Debug.WriteLine($"Law proposals could not be loaded from {path}: {ex.Message}");
            }
        }
    }

    public bool Contains(string id)
    {
        lock (_lock)
            return _proposals.Any(p => p.Id == id);
    }

    public void Add(LawProposal proposal)
    {
        lock (_lock)
        {
            if (_rejected.Contains(proposal.Id) || IsSimilarRejectedLocked(proposal))
                return;
            if (_proposals.Any(p => p.Id == proposal.Id))
                return;
            if (_proposals.Count >= MaxProposals)
                return;
            _proposals.Add(proposal);
            Save();
        }
        Added?.Invoke(proposal);
    }

    /// <param name="similar">Also remember <see cref="LawProposal.SimilarityKey"/>: drop and never offer similar proposals.</param>
    public bool Reject(string id, bool similar = false)
    {
        List<string> removedIds;
        lock (_lock)
        {
            var target = _proposals.FirstOrDefault(p => p.Id == id);
            if (target == null)
                return false;
            if (_rejected.Count < MaxRejected)
                _rejected.Add(id);
            removedIds = [id];
            if (similar && !string.IsNullOrEmpty(target.SimilarityKey))
            {
                if (_rejectedSimilar.Count < MaxRejected)
                    _rejectedSimilar.Add(target.SimilarityKey);
                removedIds.AddRange(_proposals
                    .Where(p => p.Id != id && string.Equals(p.SimilarityKey, target.SimilarityKey, StringComparison.OrdinalIgnoreCase))
                    .Select(p => p.Id));
            }
            _proposals.RemoveAll(p => removedIds.Contains(p.Id));
            Save();
        }
        foreach (var removed in removedIds)
            Removed?.Invoke(removed);
        return true;
    }

    /// <summary>Drop a pending proposal without remembering it as rejected (a counterexample turned up).</summary>
    public bool Withdraw(string id)
    {
        lock (_lock)
        {
            if (_proposals.RemoveAll(p => p.Id == id) == 0)
                return false;
            Save();
        }
        Removed?.Invoke(id);
        return true;
    }

    /// <summary>
    /// Empties the pending list without recording a decision: nothing is remembered as rejected or accepted,
    /// so the same proposals may come back later. Returns how many were removed.
    /// </summary>
    public int Clear()
    {
        List<string> removed;
        lock (_lock)
        {
            removed = _proposals.Select(p => p.Id).ToList();
            if (removed.Count == 0)
                return 0;
            _proposals.Clear();
            Save();
        }
        foreach (var id in removed)
            Removed?.Invoke(id);
        return removed.Count;
    }

    /// <summary>
    /// Applies one mining pass in a single save: <paramref name="withdrawals"/> leave the list, <paramref name="offers"/>
    /// are added or refresh the pending copy (current counts and score). Per host, only the
    /// <paramref name="maxPerHost"/> best mined proposals stay pending, and at most <paramref name="maxPerHostKind"/>
    /// of one kind; weaker ones are withdrawn (not rejected) and can come back when they rank higher.
    /// </summary>
    public void ApplyMining(IReadOnlyCollection<LawProposal> offers, IReadOnlyCollection<string> withdrawals, int maxPerHost,
        int maxPerHostKind = int.MaxValue)
    {
        var added = new List<LawProposal>();
        var removed = new List<string>();
        lock (_lock)
        {
            var offeredIds = offers.Select(o => o.Id).ToHashSet(StringComparer.Ordinal);
            foreach (var id in withdrawals)
            {
                if (!offeredIds.Contains(id) && _proposals.RemoveAll(p => p.Id == id) > 0)
                    removed.Add(id);
            }

            var changed = removed.Count > 0;
            foreach (var hostGroup in offers.GroupBy(o => o.Host ?? "", StringComparer.OrdinalIgnoreCase))
            {
                var host = hostGroup.Key;
                var candidates = hostGroup
                    .Where(o => !_rejected.Contains(o.Id) && !IsSimilarRejectedLocked(o))
                    .GroupBy(o => o.Id, StringComparer.Ordinal)
                    .Select(g => g.Last())
                    .ToList();
                var candidateIds = candidates.Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
                // Mined proposals for this host from earlier passes or sessions compete for the same slots.
                var pool = candidates
                    .Concat(_proposals.Where(p => p.Source == "mining" && !candidateIds.Contains(p.Id)
                                                  && string.Equals(p.Host ?? "", host, StringComparison.OrdinalIgnoreCase)))
                    .OrderByDescending(p => p.Score)
                    .ThenByDescending(p => p.Observations)
                    .ThenBy(p => p.Id, StringComparer.Ordinal)
                    .ToList();

                var kept = 0;
                var perKind = new Dictionary<string, int>(StringComparer.Ordinal);
                foreach (var p in pool)
                {
                    var idx = _proposals.FindIndex(x => x.Id == p.Id);
                    var kindCount = perKind.GetValueOrDefault(p.Kind ?? "");
                    var fits = kept < maxPerHost && kindCount < maxPerHostKind;
                    if (fits)
                    {
                        kept++;
                        perKind[p.Kind ?? ""] = kindCount + 1;
                    }
                    if (!fits)
                    {
                        if (idx >= 0)
                        {
                            _proposals.RemoveAt(idx);
                            removed.Add(p.Id);
                            changed = true;
                        }
                        continue;
                    }
                    if (idx >= 0)
                    {
                        if (candidateIds.Contains(p.Id) && !SameContent(_proposals[idx], p))
                        {
                            _proposals[idx] = p;
                            changed = true;
                        }
                    }
                    else if (_proposals.Count < MaxProposals)
                    {
                        _proposals.Add(p);
                        added.Add(p);
                        changed = true;
                    }
                }
            }

            if (changed)
                Save();
        }
        foreach (var id in removed)
            Removed?.Invoke(id);
        foreach (var p in added)
            Added?.Invoke(p);
    }

    public LawProposal? Accept(string id)
    {
        LawProposal p;
        lock (_lock)
        {
            var idx = _proposals.FindIndex(p => p.Id == id);
            if (idx < 0) return null;
            p = _proposals[idx];
            _proposals.RemoveAt(idx);
            // Decided: the miner must not offer the same Law again on its next pass.
            if (_rejected.Count < MaxRejected)
                _rejected.Add(id);
            Save();
        }
        Removed?.Invoke(id);
        return p;
    }

    private static bool SameContent(LawProposal a, LawProposal b) =>
        a.Score == b.Score && a.Observations == b.Observations && a.Pages == b.Pages
        && a.Title == b.Title && a.Code == b.Code && a.Rationale == b.Rationale;

    private bool IsSimilarRejectedLocked(LawProposal p) =>
        !string.IsNullOrEmpty(p.SimilarityKey) && _rejectedSimilar.Contains(p.SimilarityKey);

    private void Save()
    {
        if (_persistPath == null)
            return;
        try
        {
            var dir = Path.GetDirectoryName(_persistPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            var json = JsonSerializer.Serialize(new Persisted
            {
                Proposals = _proposals,
                Rejected = _rejected.ToList(),
                RejectedSimilar = _rejectedSimilar.ToList()
            }, JsonOptions);
            var tmp = _persistPath + ".tmp";
            File.WriteAllText(tmp, json);
            File.Move(tmp, _persistPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Debug.WriteLine($"Law proposals could not be saved to {_persistPath}: {ex.Message}");
        }
    }
}