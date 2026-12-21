namespace Trowser.Security.Probing;

/// <summary>
/// Probe once, route many: one baseline and one canary (a random token plus the metacharacters every
/// injection class cares about) per insertion point. The answer says whether the input comes back at all,
/// whether the canary broke something, and which error family it provoked, so a check without a reason to
/// run on this point can be skipped.
/// </summary>
public static class RoutingProbe
{
    public sealed record Result(
        string Token,
        bool Reflected,
        int ReflectionCount,
        bool Changed,
        int BaselineStatus,
        int Status,
        IReadOnlyList<string> ErrorFamilies,
        string ChangedWhy);

    public delegate Task<(int Status, string? ContentType, string Body)> Sender(string value, CancellationToken ct);

    /// <summary>The canary; the token is lowercase alphanumeric so every encoding leaves it readable.</summary>
    public static string Canary(string token) => $"trowser{token}'\"`<>{{}}$%\\()|;";

    public static string NewToken() => Guid.NewGuid().ToString("N")[..8];

    public static async Task<Result> RunAsync(Sender send, string? originalValue, CancellationToken ct, string? token = null)
    {
        token ??= NewToken();
        var baseline = await send(string.IsNullOrEmpty(originalValue) ? "trowser-route-baseline" : originalValue, ct);
        var probe = await send(Canary(token), ct);
        return Analyze(token, baseline, probe);
    }

    public static Result Analyze(
        string token, (int Status, string? ContentType, string Body) baseline, (int Status, string? ContentType, string Body) probe)
    {
        var body = probe.Body ?? "";
        var needle = "trowser" + token;
        var count = 0;
        for (var i = body.IndexOf(needle, StringComparison.OrdinalIgnoreCase); i >= 0;
             i = body.IndexOf(needle, i + needle.Length, StringComparison.OrdinalIgnoreCase))
            count++;

        var families = new List<string>();
        if (ResponseBodySecurityHeuristics.DetectSqlErrorSignatures(body).Count > 0
            && ResponseBodySecurityHeuristics.DetectSqlErrorSignatures(baseline.Body).Count == 0)
            families.Add("sql");
        if (SstiScanner.DetectTemplateError(baseline.Body ?? "", body, out _))
            families.Add("template");

        var verdict = ProbeOracle.Compare(
            ResponseModel.Build(baseline.Status, baseline.ContentType, baseline.Body),
            ResponseModel.Build(probe.Status, probe.ContentType, body, Canary(token), needle));
        return new Result(token, count > 0, count, verdict.Differs, baseline.Status, probe.Status, families, verdict.Why);
    }

    /// <summary>
    /// Reflected XSS needs the input back in the response, in any encoding. A canary answered with a different
    /// status (an input filter rejecting one of its characters) is inconclusive, so the check still runs.
    /// </summary>
    public static bool WorthXss(Result r, out string why)
    {
        var worth = r.Reflected || r.Status != r.BaselineStatus;
        why = worth ? "" : "the routing canary was not reflected in any form";
        return worth;
    }

    /// <summary>
    /// Rendered SSTI needs the input back; error-based SSTI shows a template error or a different status.
    /// </summary>
    public static bool WorthSsti(Result r, out string why)
    {
        var worth = r.Reflected || r.ErrorFamilies.Contains("template") || r.Status != r.BaselineStatus;
        why = worth ? "" : "the routing canary was not reflected and caused no template error or status change";
        return worth;
    }
}
