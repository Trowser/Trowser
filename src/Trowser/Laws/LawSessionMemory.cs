using System.Globalization;

namespace Trowser.Laws;

/// <summary>
/// What each Law remembered earlier in this browser session (<c>p.Session</c> / <c>r.Session</c>).
/// Keys are per Law, so two Laws can use the same key without seeing each other's values.
/// </summary>
public sealed class LawSessionMemory
{
    private const int MaxDistinctValuesPerKey = 1000;
    private const int MaxSlots = 5000;

    private readonly object _lock = new();
    private readonly Dictionary<string, Slot> _slots = new(StringComparer.Ordinal);

    internal sealed class Slot
    {
        public required string First { get; init; }
        public required DateTime FirstUtc { get; init; }
        public required string FirstUrl { get; init; }
        public string Last { get; set; } = "";
        public DateTime LastUtc { get; set; }
        public string LastUrl { get; set; } = "";
        /// <summary>The value observed before <see cref="Last"/> (null when there was only one observation).</summary>
        public string? BeforeLast { get; set; }
        public Dictionary<string, int> Seen { get; init; } = new(StringComparer.Ordinal);

        /// <summary>
        /// The same value again on the same URL is the same observation checked twice (Check Laws after Shadow,
        /// a confirmation re-read), not a new one.
        /// </summary>
        public bool IsReobservation(string value, string url) =>
            string.Equals(Last, value, StringComparison.Ordinal) && string.Equals(LastUrl, url, StringComparison.Ordinal);

        public Slot Copy() => new()
        {
            First = First,
            FirstUtc = FirstUtc,
            FirstUrl = FirstUrl,
            Last = Last,
            LastUtc = LastUtc,
            LastUrl = LastUrl,
            BeforeLast = BeforeLast,
            Seen = new Dictionary<string, int>(Seen, StringComparer.Ordinal)
        };
    }

    /// <summary>Number of remembered keys across all Laws.</summary>
    public int Count
    {
        get
        {
            lock (_lock)
                return _slots.Count;
        }
    }

    /// <summary>Forget everything (start a fresh test session).</summary>
    public void Reset()
    {
        lock (_lock)
            _slots.Clear();
    }

    /// <summary>Forget what Laws from <paramref name="sourceFile"/> remembered (the file changed).</summary>
    public void ResetSource(string sourceFile)
    {
        var prefix = sourceFile + "|";
        lock (_lock)
        {
            foreach (var k in _slots.Keys.Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)).ToList())
                _slots.Remove(k);
        }
    }

    internal Slot? Get(string lawId, string key)
    {
        lock (_lock)
            return _slots.TryGetValue(SlotKey(lawId, key), out var s) ? s.Copy() : null;
    }

    internal void Commit(LawSessionStaging staging)
    {
        if (staging.Writes.Count == 0)
            return;
        lock (_lock)
        {
            foreach (var w in staging.Writes)
            {
                var k = SlotKey(w.LawId, w.Key);
                if (!_slots.TryGetValue(k, out var slot))
                {
                    if (_slots.Count >= MaxSlots)
                        continue;
                    slot = new Slot { First = w.Value, FirstUtc = w.Utc, FirstUrl = w.Url };
                    _slots[k] = slot;
                }
                else if (slot.IsReobservation(w.Value, w.Url))
                {
                    slot.LastUtc = w.Utc;
                    continue;
                }
                else
                    slot.BeforeLast = slot.Last;

                slot.Last = w.Value;
                slot.LastUtc = w.Utc;
                slot.LastUrl = w.Url;
                if (slot.Seen.TryGetValue(w.Value, out var n))
                    slot.Seen[w.Value] = n + 1;
                else if (slot.Seen.Count < MaxDistinctValuesPerKey)
                    slot.Seen[w.Value] = 1;
            }
        }
        staging.Writes.Clear();
    }

    private static string SlotKey(string lawId, string key) => lawId + "\0" + key;
}

/// <summary>Writes made during one Law evaluation; committed only when the evaluation finishes.</summary>
internal sealed class LawSessionStaging
{
    internal readonly record struct Write(string LawId, string Key, string Value, string Url, DateTime Utc);

    public List<Write> Writes { get; } = [];

    public void AddFrom(LawSessionStaging other) => Writes.AddRange(other.Writes);
}

/// <summary>
/// Memory across pages for one Law: <c>p.Session.Same("customer", p.Text("#customer-id"))</c>.
/// The first value is kept; later values are compared with it (or with the previous value).
/// </summary>
public sealed class SessionFacts
{
    private readonly LawSessionMemory _memory;
    private readonly string _lawId;
    private readonly string _url;
    private readonly LawSessionStaging _staging;
    private readonly List<string>? _trace;
    private readonly string _label;

    internal SessionFacts(
        LawSessionMemory memory,
        string lawId,
        string url,
        LawSessionStaging staging,
        List<string>? trace,
        string label)
    {
        _memory = memory;
        _lawId = lawId;
        _url = url;
        _staging = staging;
        _trace = trace;
        _label = label;
    }

    /// <summary>True the first time; afterwards true only while <paramref name="value"/> equals the first value seen.</summary>
    public bool Same(string key, string? value)
    {
        var v = value ?? "";
        var slot = Observe(key, v);
        var ok = slot == null || string.Equals(slot.First, v, StringComparison.Ordinal);
        Record($"{_label}.Same(\"{key}\")", slot == null
            ? $"first value \"{Trim(v)}\""
            : ok ? $"\"{Trim(v)}\" (same as {Where(slot.FirstUtc, slot.FirstUrl)})"
            : $"now \"{Trim(v)}\", first \"{Trim(slot.First)}\" {Where(slot.FirstUtc, slot.FirstUrl)}");
        return ok;
    }

    /// <summary>Numeric <see cref="Same(string, string)"/> within <paramref name="tolerance"/>.</summary>
    public bool Same(string key, double value, double tolerance = 0.001)
    {
        var slot = Observe(key, Format(value));
        var ok = slot == null || (TryParse(slot.First, out var first) && Math.Abs(first - value) <= tolerance);
        Record($"{_label}.Same(\"{key}\")", slot == null
            ? $"first value {Format(value)}"
            : ok ? $"{Format(value)} (same as {Where(slot.FirstUtc, slot.FirstUrl)})"
            : $"now {Format(value)}, first {slot.First} {Where(slot.FirstUtc, slot.FirstUrl)}");
        return ok;
    }

    /// <summary>True when <paramref name="value"/> is greater than the previous value (or there is none).</summary>
    public bool Increasing(string key, double value) => CompareWithPrevious("Increasing", key, value, strict: true);

    /// <summary>True when <paramref name="value"/> is not lower than the previous value (or there is none).</summary>
    public bool NonDecreasing(string key, double value) => CompareWithPrevious("NonDecreasing", key, value, strict: false);

    /// <summary>True when <paramref name="value"/> was already seen for <paramref name="key"/> earlier in the session.</summary>
    public bool SeenBefore(string key, string? value)
    {
        var v = value ?? "";
        var slot = Observe(key, v);
        var seen = slot != null && slot.Seen.TryGetValue(v, out var times) && times > (slot.IsReobservation(v, _url) ? 1 : 0);
        Record($"{_label}.SeenBefore(\"{key}\", \"{Trim(v)}\")", seen ? "true" : "false");
        return seen;
    }

    /// <summary>How many times <paramref name="value"/> has been seen for <paramref name="key"/>, including now.</summary>
    public int Count(string key, string? value)
    {
        var v = value ?? "";
        var slot = Observe(key, v);
        var n = (slot != null && slot.Seen.TryGetValue(v, out var c) ? c : 0)
            + (slot != null && slot.IsReobservation(v, _url) ? 0 : 1);
        Record($"{_label}.Count(\"{key}\", \"{Trim(v)}\")", n.ToString(CultureInfo.InvariantCulture));
        return n;
    }

    /// <summary>The first value remembered for <paramref name="key"/>, or null. Does not record anything.</summary>
    public string? First(string key) => _memory.Get(_lawId, key)?.First;

    /// <summary>The previous value remembered for <paramref name="key"/>, or null. Does not record anything.</summary>
    public string? Previous(string key) => _memory.Get(_lawId, key)?.Last;

    private bool CompareWithPrevious(string method, string key, double value, bool strict)
    {
        var slot = Observe(key, Format(value));
        var previous = slot == null ? null : slot.IsReobservation(Format(value), _url) ? slot.BeforeLast : slot.Last;
        if (previous == null || !TryParse(previous, out var prev))
        {
            Record($"{_label}.{method}(\"{key}\")", $"first value {Format(value)}");
            return true;
        }

        var ok = strict ? value > prev : value >= prev;
        Record($"{_label}.{method}(\"{key}\")", ok
            ? $"{Format(value)} after {Format(prev)}"
            : $"now {Format(value)}, previous {Format(prev)} {Where(slot!.LastUtc, slot.LastUrl)}");
        return ok;
    }

    private LawSessionMemory.Slot? Observe(string key, string value)
    {
        if (string.IsNullOrWhiteSpace(key))
            throw new ArgumentException("Session key must not be empty.", nameof(key));
        var slot = _memory.Get(_lawId, key);
        _staging.Writes.Add(new LawSessionStaging.Write(_lawId, key, value, _url, DateTime.UtcNow));
        return slot;
    }

    private void Record(string label, string value)
    {
        if (_trace == null || _trace.Count >= 12)
            return;
        _trace.Add($"{label}: {value}");
    }

    private static string Where(DateTime utc, string url)
    {
        var path = Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.PathAndQuery : url;
        return $"(seen {utc.ToLocalTime():HH:mm:ss} on {Trim(path)})";
    }

    private static string Format(double v) => v.ToString("R", CultureInfo.InvariantCulture);

    private static bool TryParse(string s, out double v) =>
        double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out v);

    private static string Trim(string s) => s.Length <= 60 ? s : s[..57] + "...";
}
