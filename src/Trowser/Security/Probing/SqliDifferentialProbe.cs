namespace Trowser.Security.Probing;

/// <summary>
/// Differential SQL injection checks that need no error message and no echoed output:
/// an arithmetic expression the database evaluates, and a boolean pair with random operands.
/// Every verdict goes through <see cref="ResponseModel"/> / <see cref="ProbeOracle"/> and must hold in two rounds
/// with the send order swapped, so a cached page, a counter or a timestamp cannot produce it.
/// </summary>
public static class SqliDifferentialProbe
{
    public sealed record Hit(string Mechanism, string Payload, string Control, string Detail, int Requests);

    public sealed record Outcome(Hit? Hit, int Requests, string Note);

    /// <summary>Sends one value for the marker and returns the parsed response.</summary>
    public delegate Task<ResponseModel> Sender(string value, CancellationToken ct);

    private static readonly Random Rng = new();

    /// <summary>Random integer in [low, high] — injectable so tests are deterministic.</summary>
    internal static int Next(Random rng, int low, int high) => rng.Next(low, high + 1);

    public static async Task<Outcome> RunAsync(
        Sender send, string baselineValue, string controlValue, CancellationToken ct, Random? rng = null)
    {
        rng ??= Rng;
        var requests = 0;

        async Task<ResponseModel> Send(string v)
        {
            requests++;
            return await send(v, ct);
        }

        var baseA = await Send(baselineValue);
        var baseB = await Send(baselineValue);
        var unstable = ProbeOracle.UnstableAttributes(baseA, baseB);
        if (ProbeOracle.NothingStable(unstable))
            return new Outcome(null, requests, "responses are too unstable to compare");

        var control = await Send(controlValue);
        if (!ProbeOracle.Compare(baseA, control, unstable).Differs)
            return new Outcome(null, requests, "the parameter does not change the response, so there is no oracle");

        var n = 0;
        var m = 0;
        var numeric = int.TryParse(baselineValue, out n) && int.TryParse(controlValue, out m) && n != m;
        if (!numeric)
        {
            n = 0;
            m = 0;
        }

        // Expression-based: (n+r)-r must behave like n, (m+r)-r like m. A string parameter cannot satisfy both.
        var expressionHolds = numeric;
        string exprN = "", exprM = "";
        for (var round = 0; round < 2 && expressionHolds; round++)
        {
            var r = Next(rng, 11, 97);
            exprN = $"{n + r}-{r}";
            exprM = $"{m + r}-{r}";
            ResponseModel gotN, gotM;
            if (round == 0)
            {
                gotN = await Send(exprN);
                gotM = await Send(exprM);
            }
            else
            {
                gotM = await Send(exprM);
                gotN = await Send(exprN);
            }

            expressionHolds = !ProbeOracle.Compare(baseA, gotN, unstable).Differs
                              && !ProbeOracle.Compare(control, gotM, unstable).Differs
                              && ProbeOracle.Compare(baseA, gotM, unstable).Differs;
        }

        if (expressionHolds)
        {
            return new Outcome(new Hit("expression-based", exprM, exprN,
                $"'{exprN}' returned the response for {n} and '{exprM}' returned the response for {m}, in two rounds; " +
                "the database evaluated the arithmetic.", requests), requests, "confirmed");
        }

        // Boolean pair with random operands, numeric and single-quote styles, two rounds each.
        foreach (var style in numeric ? new[] { "num", "quote" } : new[] { "quote", "like" })
        {
            var consistent = true;
            string? truePayload = null, falsePayload = null;
            for (var round = 0; round < 2 && consistent; round++)
            {
                var a = Next(rng, 101, 989);
                var b = a + Next(rng, 1, 9);
                var v = numeric ? n.ToString() : baselineValue;
                (truePayload, falsePayload) = style switch
                {
                    "num" => ($"{v} AND {a}={a}", $"{v} AND {a}={b}"),
                    "like" => ($"{v}%' AND '{a}'='{a}", $"{v}%' AND '{a}'='{b}"),
                    _ => ($"{v}' AND '{a}'='{a}", $"{v}' AND '{a}'='{b}")
                };
                ResponseModel t, f;
                if (round == 0)
                {
                    t = await Send(truePayload);
                    f = await Send(falsePayload);
                }
                else
                {
                    f = await Send(falsePayload);
                    t = await Send(truePayload);
                }

                var trueLikeBase = !ProbeOracle.Compare(baseA, t, unstable).Differs;
                var falseDiffers = ProbeOracle.Compare(t, f, unstable).Differs;
                consistent = trueLikeBase && falseDiffers;
            }

            if (consistent && truePayload != null && falsePayload != null)
            {
                return new Outcome(new Hit("random-boolean", falsePayload, truePayload,
                    $"'{truePayload}' matched the normal response and '{falsePayload}' did not, in two rounds with random operands.",
                    requests), requests, "confirmed");
            }
        }

        return new Outcome(null, requests, "no differential held in both rounds");
    }

    /// <summary>
    /// ORDER BY check, used to verify a signal another mechanism found: <c>value ORDER BY 1</c> must behave like
    /// the baseline and <c>value ORDER BY &lt;huge&gt;</c> must not, in two rounds with the order swapped.
    /// A parser that drops the suffix (parseInt) or rejects any suffix fails one side, so neither can pass.
    /// </summary>
    public static async Task<Outcome> RunOrderByAsync(
        Sender send, string baselineValue, CancellationToken ct, Random? rng = null)
    {
        rng ??= Rng;
        var requests = 0;

        async Task<ResponseModel> Send(string v)
        {
            requests++;
            return await send(v, ct);
        }

        var baseA = await Send(baselineValue);
        var baseB = await Send(baselineValue);
        var unstable = ProbeOracle.UnstableAttributes(baseA, baseB);
        if (ProbeOracle.NothingStable(unstable))
            return new Outcome(null, requests, "responses are too unstable to compare");

        var styles = int.TryParse(baselineValue, out _)
            ? new[] { ("{0} ORDER BY {1}", "num"), ("{0}' ORDER BY {1}-- -", "quote") }
            : new[] { ("{0}' ORDER BY {1}-- -", "quote"), ("{0}\" ORDER BY {1}-- -", "dquote") };
        foreach (var (format, _) in styles)
        {
            var holds = true;
            string low = "", high = "";
            for (var round = 0; round < 2 && holds; round++)
            {
                low = string.Format(System.Globalization.CultureInfo.InvariantCulture, format, baselineValue, 1);
                high = string.Format(System.Globalization.CultureInfo.InvariantCulture, format, baselineValue, Next(rng, 9001, 9999));
                ResponseModel l, h;
                if (round == 0)
                {
                    l = await Send(low);
                    h = await Send(high);
                }
                else
                {
                    h = await Send(high);
                    l = await Send(low);
                }
                holds = !ProbeOracle.Compare(baseA, l, unstable).Differs
                        && ProbeOracle.Compare(baseA, h, unstable).Differs
                        && ProbeOracle.Compare(l, h, unstable).Differs;
            }

            if (holds)
            {
                return new Outcome(new Hit("order-by", high, low,
                    $"'{low}' returned the normal response and '{high}' did not, in two rounds; the value is inside a SQL query.",
                    requests), requests, "confirmed");
            }
        }

        return new Outcome(null, requests, "ORDER BY did not behave like SQL");
    }

    /// <summary>Sleep payloads per database; {0} is the original value, {1} the sleep length in seconds.</summary>
    internal static readonly (string Dbms, string Format)[] SleepFamilies =
    [
        ("mysql", "{0}' AND SLEEP({1})-- -"),
        ("mysql", "{0} AND SLEEP({1})"),
        ("postgres", "{0}';SELECT pg_sleep({1})-- -"),
        ("postgres", "{0} AND 1=(SELECT 1 FROM pg_sleep({1}))"),
        ("mssql", "{0}';WAITFOR DELAY '0:0:{1}'-- -"),
        ("mssql", "{0};WAITFOR DELAY '0:0:{1}'-- -"),
        ("oracle", "{0}' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('t',{1})-- -")
    ];

    /// <summary>
    /// Time-based SQLi through <see cref="TimingEngine.DelayDependenceAsync"/>: one family at a time, each
    /// refuted by its first short request unless the database really sleeps. <paramref name="sendTimed"/>
    /// returns the measured seconds for a value.
    /// </summary>
    public static async Task<Outcome> RunTimeBasedAsync(
        Func<string, CancellationToken, Task<double>> sendTimed, string baselineValue, double highSeconds,
        IReadOnlyList<string>? dbmsFirst, CancellationToken ct)
    {
        var requests = 0;
        var families = SleepFamilies
            .OrderBy(f => dbmsFirst != null && dbmsFirst.Contains(f.Dbms, StringComparer.OrdinalIgnoreCase) ? 0 : 1)
            .ToList();
        foreach (var (dbms, format) in families)
        {
            ct.ThrowIfCancellationRequested();
            string Payload(double s) => string.Format(System.Globalization.CultureInfo.InvariantCulture, format, baselineValue, (int)s);
            var verdict = await TimingEngine.DelayDependenceAsync(async (s, c) =>
            {
                requests++;
                return await sendTimed(Payload(s), c);
            }, new TimingEngine.Options { HighSeconds = highSeconds }, ct);
            if (verdict.Dependent)
            {
                return new Outcome(new Hit("time-based", Payload(highSeconds), Payload(1),
                    $"{dbms} sleep: the {verdict.Why}.", requests), requests, "confirmed");
            }
        }
        return new Outcome(null, requests, "no sleep payload made the response time follow the requested delay");
    }
}
