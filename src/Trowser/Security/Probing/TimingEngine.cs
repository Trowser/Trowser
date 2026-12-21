namespace Trowser.Security.Probing;

/// <summary>
/// Time-based confirmation. Two shapes:
/// <list type="bullet">
/// <item><see cref="DelayDependenceAsync"/> for payloads that take a sleep length (SQL SLEEP(n), shell sleep n):
/// alternate a low and a high requested delay and require the measured time to follow the requested time on a
/// straight line with slope near 1 (ZAP TimingUtils). A server that is slow for any other reason cannot track
/// the requested number.</item>
/// <item><see cref="ConsistentSlowdownAsync"/> for payloads whose cost cannot be chosen (ReDoS, parser bombs,
/// gadget chains): attack and control alternate with the order swapped, and every attack must be slower than
/// every control by the threshold.</item>
/// </list>
/// </summary>
public static class TimingEngine
{
    public sealed record Options
    {
        public double LowSeconds { get; init; } = 1;
        public double HighSeconds { get; init; } = 6;
        public int MaxRequests { get; init; } = 6;
        /// <summary>Below this correlation after three samples the check gives up (refuted).</summary>
        public double EarlyExitCorrelation { get; init; } = 0.7;
        public double MinCorrelation { get; init; } = 0.8;
        public double MinSlope { get; init; } = 0.8;
        public double MaxSlope { get; init; } = 1.2;
        /// <summary>Accept after this many samples when the fit already holds.</summary>
        public int MinSamplesToAccept { get; init; } = 4;
    }

    public sealed record Sample(double RequestedSeconds, double MeasuredSeconds);

    public sealed record Verdict(bool Dependent, string Why, int Requests, IReadOnlyList<Sample> Samples, double Slope, double Correlation);

    /// <summary>Do not run time-based probes against a host that is already slow or under gentle pacing.</summary>
    public const double MaxBaselineSeconds = 2.0;

    public static bool Applicable(double? baselineP95Seconds, bool gentleMode, out string why)
    {
        if (gentleMode)
        {
            why = "the probe gate is in gentle mode";
            return false;
        }
        if (baselineP95Seconds is > MaxBaselineSeconds)
        {
            why = $"normal responses already take {baselineP95Seconds:0.0} s";
            return false;
        }
        why = "";
        return true;
    }

    /// <summary>High delay that fits inside the request timeout with headroom; 0 when no useful delay fits.</summary>
    public static double HighSecondsFor(int timeoutMs, double preferred = 6)
    {
        var fit = Math.Min(preferred, timeoutMs / 1000.0 - 2);
        return fit >= 3 ? Math.Floor(fit) : 0;
    }

    /// <summary>
    /// <paramref name="send"/> sends the payload with the given sleep length and returns the measured seconds.
    /// Starts with the low delay, so a parameter that does not sleep is refuted by the first request.
    /// </summary>
    public static async Task<Verdict> DelayDependenceAsync(
        Func<double, CancellationToken, Task<double>> send, Options? options = null, CancellationToken ct = default)
    {
        var o = options ?? new Options();
        if (o.MaxRequests < 3) throw new ArgumentOutOfRangeException(nameof(options), "DelayDependence needs at least 3 requests.");
        if (o.HighSeconds <= o.LowSeconds) throw new ArgumentOutOfRangeException(nameof(options), "HighSeconds must exceed LowSeconds.");

        var samples = new List<Sample>();
        var high = false;
        while (samples.Count < o.MaxRequests)
        {
            ct.ThrowIfCancellationRequested();
            var requested = high ? o.HighSeconds : o.LowSeconds;
            high = !high;
            var measured = await send(requested, ct);
            samples.Add(new Sample(requested, measured));

            var (slope, r) = Fit(samples);
            if (measured < requested)
                return new Verdict(false, $"asked for {requested:0.#} s, the response took {measured:0.00} s", samples.Count, samples, slope, r);
            if (samples.Count >= 3 && r < o.EarlyExitCorrelation)
                return new Verdict(false, $"response time does not follow the requested delay (correlation {r:0.00})", samples.Count, samples, slope, r);
            if (samples.Count >= o.MinSamplesToAccept && Accepts(o, slope, r))
                return Accept(samples, slope, r);
        }

        var (s, c) = Fit(samples);
        return Accepts(o, s, c)
            ? Accept(samples, s, c)
            : new Verdict(false, $"fit too weak (slope {s:0.00}, correlation {c:0.00})", samples.Count, samples, s, c);
    }

    private static bool Accepts(Options o, double slope, double r) =>
        r >= o.MinCorrelation && slope >= o.MinSlope && slope <= o.MaxSlope;

    private static Verdict Accept(List<Sample> samples, double slope, double r) =>
        new(true,
            $"response time followed the requested delay over {samples.Count} requests " +
            $"({string.Join(", ", samples.Select(x => $"{x.RequestedSeconds:0.#}s→{x.MeasuredSeconds:0.00}s"))}; slope {slope:0.00}, correlation {r:0.00})",
            samples.Count, samples, slope, r);

    /// <summary>Least-squares slope and Pearson correlation of measured against requested.</summary>
    internal static (double Slope, double Correlation) Fit(IReadOnlyList<Sample> samples)
    {
        var n = samples.Count;
        if (n < 2) return (0, 0);
        double sx = 0, sy = 0, sxx = 0, syy = 0, sxy = 0;
        foreach (var p in samples)
        {
            sx += p.RequestedSeconds;
            sy += p.MeasuredSeconds;
            sxx += p.RequestedSeconds * p.RequestedSeconds;
            syy += p.MeasuredSeconds * p.MeasuredSeconds;
            sxy += p.RequestedSeconds * p.MeasuredSeconds;
        }
        var vx = n * sxx - sx * sx;
        var vy = n * syy - sy * sy;
        var cov = n * sxy - sx * sy;
        if (vx <= 0) return (0, 0);
        var slope = cov / vx;
        // Measured times that do not vary at all cannot correlate with anything.
        var r = vy <= 1e-12 ? 0 : cov / Math.Sqrt(vx * vy);
        return (slope, r);
    }

    /// <summary>
    /// Confirm a slowdown seen once. Each round sends control and attack, the order swapped every round
    /// (round 1 attack first). Holds when the fastest attack is still slower than the slowest control by
    /// <paramref name="minDeltaSeconds"/>, and every attack took at least <paramref name="minAttackSeconds"/>.
    /// </summary>
    public static async Task<Verdict> ConsistentSlowdownAsync(
        Func<CancellationToken, Task<double>> control,
        Func<CancellationToken, Task<double>> attack,
        double minDeltaSeconds,
        int rounds = 2,
        double minAttackSeconds = 0,
        CancellationToken ct = default)
    {
        if (rounds < 1) throw new ArgumentOutOfRangeException(nameof(rounds));
        var controls = new List<double>();
        var attacks = new List<double>();
        var samples = new List<Sample>();
        for (var i = 0; i < rounds; i++)
        {
            ct.ThrowIfCancellationRequested();
            if (i % 2 == 0)
            {
                attacks.Add(await attack(ct));
                controls.Add(await control(ct));
            }
            else
            {
                controls.Add(await control(ct));
                attacks.Add(await attack(ct));
            }
            samples.Add(new Sample(0, controls[^1]));
            samples.Add(new Sample(1, attacks[^1]));

            var gap = attacks.Min() - controls.Max();
            if (gap < minDeltaSeconds || attacks.Min() < minAttackSeconds)
                return new Verdict(false,
                    $"the slowdown did not repeat (attack {attacks.Min():0.00} s vs control {controls.Max():0.00} s)",
                    samples.Count, samples, 0, 0);
        }
        return new Verdict(true,
            $"every attack was at least {minDeltaSeconds:0.#} s slower than every control over {rounds} round(s) with the order swapped " +
            $"(attacks {string.Join("/", attacks.Select(a => a.ToString("0.00")))} s, controls {string.Join("/", controls.Select(c => c.ToString("0.00")))} s)",
            samples.Count, samples, 0, 0);
    }
}
