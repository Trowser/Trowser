using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace Trowser.Laws;

/// <summary>
/// Collects <see cref="Must"/> failures for the Law check running on this thread.
/// Outside a Law check (plain scripts) nothing is recorded and <see cref="Must"/> just returns a bool.
/// </summary>
internal sealed class MustScope
{
    [ThreadStatic] private static MustScope? _current;

    public List<string> Failures { get; } = [];
    private int _suspended;

    public static MustScope? Current => _current;

    public static T Run<T>(MustScope scope, Func<T> action)
    {
        var previous = _current;
        _current = scope;
        try
        {
            return action();
        }
        finally
        {
            _current = previous;
        }
    }

    /// <summary>Stop recording while a predicate is replayed only to learn which facts it reads.</summary>
    public static IDisposable Suspend()
    {
        var scope = _current;
        if (scope == null)
            return NoopDisposable.Instance;
        scope._suspended++;
        return new Resume(scope);
    }

    internal static void Report(string message)
    {
        var scope = _current;
        if (scope == null || scope._suspended > 0 || scope.Failures.Count >= 10)
            return;
        scope.Failures.Add(message);
    }

    private sealed class Resume(MustScope scope) : IDisposable
    {
        private bool _done;

        public void Dispose()
        {
            if (_done)
                return;
            _done = true;
            scope._suspended--;
        }
    }

    private sealed class NoopDisposable : IDisposable
    {
        public static readonly NoopDisposable Instance = new();
        public void Dispose() { }
    }
}

/// <summary>
/// Assertions that say what went wrong: <c>Must.Equal(p.Text("#total"), "12.00")</c> fails with
/// <c>p.Text("#total") was "11.00", expected "12.00"</c>. Each returns true when it holds, so they
/// combine with <c>&amp;&amp;</c> inside <c>.Expect(...)</c>.
/// </summary>
public static class Must
{
    public static bool Equal<T>(T actual, T expected, [CallerArgumentExpression(nameof(actual))] string? expression = null)
    {
        var ok = EqualityComparer<T>.Default.Equals(actual, expected);
        return Check(ok, () => $"{Expr(expression)} was {Show(actual)}, expected {Show(expected)}");
    }

    public static bool NotEqual<T>(T actual, T unexpected, [CallerArgumentExpression(nameof(actual))] string? expression = null)
    {
        var ok = !EqualityComparer<T>.Default.Equals(actual, unexpected);
        return Check(ok, () => $"{Expr(expression)} was {Show(actual)}, which it must not be");
    }

    /// <summary>Numbers equal within <paramref name="tolerance"/> (money: 0.01). NaN never matches.</summary>
    public static bool ApproxEqual(double actual, double expected, double tolerance = 0.01, [CallerArgumentExpression(nameof(actual))] string? expression = null)
    {
        var ok = !double.IsNaN(actual) && !double.IsNaN(expected) && Math.Abs(actual - expected) <= tolerance;
        return Check(ok, () => $"{Expr(expression)} was {Num(actual)}, expected {Num(expected)} (±{Num(tolerance)})");
    }

    /// <summary><paramref name="actual"/> equals the sum of <paramref name="parts"/> within <paramref name="tolerance"/>.</summary>
    public static bool ApproxEqual(double actual, IEnumerable<double> parts, double tolerance = 0.01, [CallerArgumentExpression(nameof(actual))] string? expression = null)
    {
        var list = parts.ToList();
        var sum = list.Where(v => !double.IsNaN(v)).Sum();
        var ok = !double.IsNaN(actual) && Math.Abs(actual - sum) <= tolerance;
        return Check(ok, () =>
            $"{Expr(expression)} was {Num(actual)}, expected the sum {Num(sum)} of {list.Count} value(s) [{string.Join(", ", list.Take(8).Select(Num))}{(list.Count > 8 ? ", …" : "")}] (±{Num(tolerance)})");
    }

    public static bool AtLeast(double actual, double minimum, [CallerArgumentExpression(nameof(actual))] string? expression = null) =>
        Check(!double.IsNaN(actual) && actual >= minimum, () => $"{Expr(expression)} was {Num(actual)}, expected at least {Num(minimum)}");

    public static bool AtMost(double actual, double maximum, [CallerArgumentExpression(nameof(actual))] string? expression = null) =>
        Check(!double.IsNaN(actual) && actual <= maximum, () => $"{Expr(expression)} was {Num(actual)}, expected at most {Num(maximum)}");

    public static bool Between(double actual, double minimum, double maximum, [CallerArgumentExpression(nameof(actual))] string? expression = null) =>
        Check(!double.IsNaN(actual) && actual >= minimum && actual <= maximum,
            () => $"{Expr(expression)} was {Num(actual)}, expected between {Num(minimum)} and {Num(maximum)}");

    /// <summary>Case-insensitive substring check.</summary>
    public static bool Contains(string? actual, string expected, [CallerArgumentExpression(nameof(actual))] string? expression = null) =>
        Check(actual != null && actual.Contains(expected, StringComparison.OrdinalIgnoreCase),
            () => $"{Expr(expression)} was {Show(actual)}, expected it to contain {Show(expected)}");

    /// <summary>Case-insensitive substring must be absent.</summary>
    public static bool NotContains(string? actual, string unexpected, [CallerArgumentExpression(nameof(actual))] string? expression = null) =>
        Check(actual == null || !actual.Contains(unexpected, StringComparison.OrdinalIgnoreCase),
            () => $"{Expr(expression)} was {Show(actual)}, which contains {Show(unexpected)}");

    /// <summary>Case-insensitive regular expression match (100 ms timeout).</summary>
    public static bool Matches(string? actual, string pattern, [CallerArgumentExpression(nameof(actual))] string? expression = null)
    {
        bool ok;
        try
        {
            ok = actual != null && Regex.IsMatch(actual, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
        }
        catch (RegexMatchTimeoutException)
        {
            ok = false;
        }
        return Check(ok, () => $"{Expr(expression)} was {Show(actual)}, expected to match /{pattern}/");
    }

    public static bool NotEmpty(string? actual, [CallerArgumentExpression(nameof(actual))] string? expression = null) =>
        Check(!string.IsNullOrWhiteSpace(actual), () => $"{Expr(expression)} was empty");

    public static bool NotEmpty<T>(IEnumerable<T>? actual, [CallerArgumentExpression(nameof(actual))] string? expression = null) =>
        Check(actual != null && actual.Any(), () => $"{Expr(expression)} was empty");

    public static bool OneOf<T>(T actual, IEnumerable<T> allowed, [CallerArgumentExpression(nameof(actual))] string? expression = null)
    {
        var list = allowed.ToList();
        return Check(list.Contains(actual), () => $"{Expr(expression)} was {Show(actual)}, expected one of [{string.Join(", ", list.Take(10).Select(v => Show(v)))}]");
    }

    /// <summary>No value appears twice.</summary>
    public static bool Unique<T>(IEnumerable<T> values, [CallerArgumentExpression(nameof(values))] string? expression = null)
    {
        var seen = new HashSet<T>();
        foreach (var v in values)
        {
            if (!seen.Add(v))
                return Check(false, () => $"{Expr(expression)} has {Show(v)} more than once");
        }
        return true;
    }

    /// <summary>Values are in ascending (or descending) order; equal neighbours are allowed.</summary>
    public static bool Sorted<T>(IEnumerable<T> values, bool descending = false, [CallerArgumentExpression(nameof(values))] string? expression = null)
        where T : IComparable<T>
    {
        var list = values.ToList();
        for (var i = 1; i < list.Count; i++)
        {
            var cmp = list[i - 1].CompareTo(list[i]);
            if (descending ? cmp < 0 : cmp > 0)
            {
                var index = i;
                return Check(false, () =>
                    $"{Expr(expression)} is not sorted {(descending ? "descending" : "ascending")}: {Show(list[index - 1])} comes before {Show(list[index])} (positions {index} and {index + 1})");
            }
        }
        return true;
    }

    /// <summary>Generic condition with your own message: <c>Must.Hold(qty &gt; 0, "quantity is positive")</c>.</summary>
    public static bool Hold(bool condition, string description) =>
        Check(condition, () => $"expected {description}");

    private static bool Check(bool ok, Func<string> message)
    {
        if (!ok)
            MustScope.Report("Must: " + message());
        return ok;
    }

    private static string Expr(string? expression) =>
        string.IsNullOrWhiteSpace(expression) ? "value" : Trim(expression.Trim(), 80);

    private static string Show<T>(T value) => value switch
    {
        null => "null",
        string s => "\"" + Trim(s, 80) + "\"",
        double d => Num(d),
        float f => Num(f),
        IFormattable fmt => fmt.ToString(null, CultureInfo.InvariantCulture),
        _ => Trim(value.ToString() ?? "", 80)
    };

    private static string Num(double d) =>
        double.IsNaN(d) ? "NaN (no number found)" : d.ToString("0.########", CultureInfo.InvariantCulture);

    private static string Trim(string s, int max) => s.Length <= max ? s : s[..(max - 3)] + "...";
}
