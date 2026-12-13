using Trowser.Security;

namespace Trowser.Laws;

/// <summary>One Law at one place (page path or endpoint): how often it passed, failed or errored there.</summary>
public sealed class LawOutcomeCell
{
    public required string LawId { get; init; }
    public required string LawName { get; init; }
    public required string Location { get; init; }
    public Severity Severity { get; init; }
    public string? SourceFile { get; init; }
    public int Passed { get; internal set; }
    public int Failed { get; internal set; }
    public int Errors { get; internal set; }
    public string? LastFailMessage { get; internal set; }
    public string? LastFailUrl { get; internal set; }
    public string? LastErrorMessage { get; internal set; }
    public DateTime LastUtc { get; internal set; }

    internal LawOutcomeCell Copy() => (LawOutcomeCell)MemberwiseClone();
}

/// <summary>
/// Every Law verdict this session, folded per Law × location. The source of Law reports and JUnit output.
/// Not-applicable verdicts are not cells; the report lists Laws that never ran from the registry instead.
/// </summary>
public sealed class LawOutcomeLedger
{
    /// <summary>Most Law × location cells kept; later new locations are counted in <see cref="Dropped"/>.</summary>
    public const int MaxCells = 5000;

    private readonly object _lock = new();
    private readonly Dictionary<(string LawId, string Location), LawOutcomeCell> _cells = new();

    public int Dropped { get; private set; }

    public bool IsEmpty
    {
        get
        {
            lock (_lock)
                return _cells.Count == 0;
        }
    }

    public void Record(LawCheckResult result, string? location)
    {
        if (result.Verdict is not (LawVerdict.Pass or LawVerdict.Fail or LawVerdict.Error))
            return;
        var where = string.IsNullOrWhiteSpace(location) ? "(unknown)" : location.Trim();
        if (where.Length > 300)
            where = where[..300];

        lock (_lock)
        {
            var key = (result.LawId, where);
            if (!_cells.TryGetValue(key, out var cell))
            {
                if (_cells.Count >= MaxCells)
                {
                    Dropped++;
                    return;
                }
                cell = new LawOutcomeCell
                {
                    LawId = result.LawId,
                    LawName = result.Name,
                    Location = where,
                    Severity = result.Severity,
                    SourceFile = result.SourceFile
                };
                _cells[key] = cell;
            }

            cell.LastUtc = DateTime.UtcNow;
            switch (result.Verdict)
            {
                case LawVerdict.Pass:
                    cell.Passed++;
                    break;
                case LawVerdict.Fail:
                    cell.Failed++;
                    cell.LastFailMessage = result.Detail ?? result.Message;
                    cell.LastFailUrl = result.ContextUrl;
                    break;
                case LawVerdict.Error:
                    cell.Errors++;
                    cell.LastErrorMessage = result.Message;
                    break;
            }
        }
    }

    public IReadOnlyList<LawOutcomeCell> Snapshot()
    {
        lock (_lock)
            return _cells.Values.Select(c => c.Copy()).ToList();
    }

    public void Clear()
    {
        lock (_lock)
        {
            _cells.Clear();
            Dropped = 0;
        }
    }

    /// <summary>Host plus endpoint-normalized path of <paramref name="url"/> (ids folded to <c>*</c>).</summary>
    public static string PageLocation(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return "(unknown)";
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return url.Length <= 120 ? url : url[..120];
        var path = LawMiner.NormalizeEndpointPath(url);
        return uri.Host + (string.IsNullOrEmpty(path) ? "/" : path);
    }

    public static string ResponseLocation(string? method, string? url) =>
        (string.IsNullOrWhiteSpace(method) ? "GET" : method.ToUpperInvariant()) + " " + PageLocation(url);
}
