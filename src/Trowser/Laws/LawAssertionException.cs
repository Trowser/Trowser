namespace Trowser.Laws;

/// <summary>
/// Thrown by <c>AssertLaws</c> and friends when a Law is violated. The CLI exits with code 1 for it
/// (a test failure) and 2 for any other script error.
/// </summary>
public sealed class LawAssertionException : InvalidOperationException
{
    public IReadOnlyList<LawCheckResult> Failures { get; }

    public LawAssertionException(string message, IReadOnlyList<LawCheckResult> failures) : base(message)
    {
        Failures = failures;
    }

    /// <summary>Names of the violated Laws, distinct, in order.</summary>
    public IReadOnlyList<string> LawNames => Failures.Select(f => f.Name).Distinct(StringComparer.Ordinal).ToList();

    public static void ThrowIfFailed(LawCheckSummary summary, string? label = null, bool includeErrors = false)
    {
        var failures = summary.Results
            .Where(r => r.Verdict == LawVerdict.Fail || (includeErrors && r.Verdict == LawVerdict.Error))
            .ToList();
        if (failures.Count == 0)
            return;
        var message = label == null
            ? $"Law assertion failed: {string.Join("; ", failures.Select(f => f.Name))}"
            : $"Law assertion failed after {label}: {summary.Failed} failed, {summary.Errors} error(s)";
        throw new LawAssertionException(message, failures);
    }
}
