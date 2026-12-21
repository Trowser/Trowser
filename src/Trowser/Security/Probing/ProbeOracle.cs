namespace Trowser.Security.Probing;

/// <summary>
/// Decides whether two <see cref="ResponseModel"/>s differ. Attributes that vary between two baselines are
/// unstable and ignored; a difference must show up consistently across probe rounds.
/// </summary>
public static class ProbeOracle
{
    /// <summary>Length-like attributes may move by this fraction before they count as different (sqlmap DIFF_TOLERANCE).</summary>
    public const double Tolerance = 0.05;

    public sealed record Verdict(bool Differs, string Why, IReadOnlyList<string> Attributes);

    /// <summary>Attributes that differ between two baselines of the same request.</summary>
    public static HashSet<string> UnstableAttributes(ResponseModel first, ResponseModel second) =>
        [.. Diff(first, second).Select(d => d.Attr)];

    /// <summary>True when no stable attribute is left to compare: a differential check on this point is not meaningful.</summary>
    public static bool NothingStable(HashSet<string> unstable) =>
        unstable.Contains(ResponseModel.AttrStatus) && unstable.Contains(ResponseModel.AttrStructure)
        && unstable.Contains(ResponseModel.AttrWords);

    public static Verdict Compare(ResponseModel a, ResponseModel b, ISet<string>? unstable = null)
    {
        var diffs = Diff(a, b).Where(d => unstable == null || !unstable.Contains(d.Attr)).ToList();
        return new Verdict(diffs.Count > 0,
            diffs.Count == 0 ? "no stable attribute differs" : string.Join("; ", diffs.Select(d => d.Why)),
            diffs.Select(d => d.Attr).ToList());
    }

    /// <summary>
    /// A difference counts only when the same attribute differs in every round. Each round is an (a, b) pair;
    /// callers should alternate the send order between rounds.
    /// </summary>
    public static Verdict ConsistentlyDiffers(IReadOnlyList<(ResponseModel A, ResponseModel B)> rounds, ISet<string>? unstable = null)
    {
        if (rounds.Count == 0) return new Verdict(false, "no rounds", []);
        var verdicts = rounds.Select(r => Compare(r.A, r.B, unstable)).ToList();
        var common = verdicts.Select(v => (IEnumerable<string>)v.Attributes)
            .Aggregate((x, y) => x.Intersect(y)).ToList();
        return common.Count == 0
            ? new Verdict(false, "no attribute differed in every round", [])
            : new Verdict(true, verdicts[0].Why, common);
    }

    private static List<(string Attr, string Why)> Diff(ResponseModel a, ResponseModel b)
    {
        var list = new List<(string, string)>();
        if (a.Status != b.Status) list.Add((ResponseModel.AttrStatus, $"status {a.Status} vs {b.Status}"));
        if (a.ContentKind != b.ContentKind) list.Add((ResponseModel.AttrKind, $"content kind {a.ContentKind} vs {b.ContentKind}"));
        if (a.StructureHash != b.StructureHash) list.Add((ResponseModel.AttrStructure, "structure differs"));
        if (Moved(a.WordCount, b.WordCount)) list.Add((ResponseModel.AttrWords, $"word count {a.WordCount} vs {b.WordCount}"));
        if (Moved(a.LineCount, b.LineCount)) list.Add((ResponseModel.AttrLines, $"line count {a.LineCount} vs {b.LineCount}"));
        if (Moved(a.ByteLength, b.ByteLength)) list.Add((ResponseModel.AttrLength, $"length {a.ByteLength} vs {b.ByteLength}"));
        if (a.ReflectionCount != b.ReflectionCount) list.Add((ResponseModel.AttrReflection, $"reflection count {a.ReflectionCount} vs {b.ReflectionCount}"));
        return list;
    }

    private static bool Moved(int x, int y)
    {
        if (x == y) return false;
        var max = Math.Max(x, y);
        return Math.Abs(x - y) > Math.Max(1, max * Tolerance);
    }
}
