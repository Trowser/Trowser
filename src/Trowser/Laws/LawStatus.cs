using System.Text;

namespace Trowser.Laws;

/// <summary>How a Law is doing this session, in tester words (Laws tab, status chip).</summary>
public enum LawHealth
{
    NeverExercised,
    Holding,
    Violated,
    Intermittent,
    Error
}

/// <summary>Counts for the Laws status chip: <c>Laws ✓14 ✗1 · 3 unexercised</c>.</summary>
public readonly record struct LawStatusCounts(int Holding, int Violated, int Unexercised, int Total)
{
    public string ChipText =>
        $"Laws ✓{Holding} ✗{Violated}" + (Unexercised > 0 ? $" · {Unexercised} unexercised" : "");
}

public static class LawStatus
{
    public static LawHealth Health(LawDefinition law)
    {
        if (law.LastVerdict == LawVerdict.Error)
            return LawHealth.Error;
        if (law.PassCount > 0 && law.FailCount > 0)
            return LawHealth.Intermittent;
        if (law.LastVerdict == LawVerdict.Fail || law.FailCount > 0)
            return LawHealth.Violated;
        if (law.PassCount > 0)
            return LawHealth.Holding;
        return LawHealth.NeverExercised;
    }

    /// <summary>"holding (12)", "violated", "intermittent (3 pass, 1 fail)", "never exercised (When guard 31×)", "error".</summary>
    public static string HealthLabel(LawDefinition law) => Health(law) switch
    {
        LawHealth.Holding => $"holding ({law.PassCount})",
        LawHealth.Violated => "violated",
        LawHealth.Intermittent => $"intermittent ({law.PassCount} pass, {law.FailCount} fail)",
        LawHealth.Error => "error",
        _ => law.TopNotApplicableReason is { } top
            ? $"never exercised ({top.Reason} {top.Count}×)"
            : "never exercised"
    };

    /// <summary>
    /// Holding: passed and the last verdict is not a failure. Violated: the last verdict is a failure.
    /// Unexercised: neither passed nor failed yet.
    /// </summary>
    public static LawStatusCounts Count(IEnumerable<LawDefinition> laws)
    {
        int holding = 0, violated = 0, unexercised = 0, total = 0;
        foreach (var law in laws)
        {
            total++;
            if (law.LastVerdict == LawVerdict.Fail)
                violated++;
            else if (law.PassCount > 0)
                holding++;
            else if (law.FailCount == 0)
                unexercised++;
        }
        return new LawStatusCounts(holding, violated, unexercised, total);
    }

    /// <summary>
    /// Markdown bug report for a violated Law: name, URL, evidence and (after an explore run) the steps.
    /// Page-derived text is put in fenced blocks or inline code so it cannot turn into Markdown links or HTML.
    /// </summary>
    public static string BugReportMarkdown(LawDefinition law)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"## Law violated: {InlineCode(law.Name)}");
        sb.AppendLine();
        if (!string.IsNullOrWhiteSpace(law.LastFailUrl))
            sb.AppendLine($"- **URL:** {InlineCode(law.LastFailUrl!)}");
        sb.AppendLine($"- **Severity:** {law.Severity}");
        sb.AppendLine($"- **When:** {law.TriggerLabel}");
        sb.AppendLine($"- **Seen:** {law.PassCount} pass, {law.FailCount} fail this session");
        if (!string.IsNullOrWhiteSpace(law.SourceFile))
            sb.AppendLine($"- **Law source:** {InlineCode(law.SourceFile!)}");
        sb.AppendLine();

        if (law.LastReproSteps.Count > 0)
        {
            sb.AppendLine("### Steps to reproduce");
            sb.AppendLine();
            var i = 1;
            foreach (var step in law.LastReproSteps)
                sb.AppendLine($"{i++}. {InlineCode(step)}");
            sb.AppendLine();
        }

        sb.AppendLine("### Evidence");
        sb.AppendLine();
        sb.AppendLine(Fenced(string.IsNullOrWhiteSpace(law.LastFailDetail) ? "(no detail captured)" : law.LastFailDetail!));
        if (!string.IsNullOrWhiteSpace(law.LastReproPath))
        {
            sb.AppendLine();
            sb.AppendLine($"Repro script: {InlineCode(law.LastReproPath!)}");
        }

        return sb.ToString();
    }

    internal static string InlineCode(string s)
    {
        s = s.Replace("\r", " ").Replace("\n", " ");
        var longest = LongestRun(s, '`');
        var fence = new string('`', longest + 1);
        return longest > 0 ? $"{fence} {s} {fence}" : $"{fence}{s}{fence}";
    }

    internal static string Fenced(string s)
    {
        var fence = new string('`', Math.Max(3, LongestRun(s, '`') + 1));
        return fence + Environment.NewLine + s.TrimEnd() + Environment.NewLine + fence;
    }

    private static int LongestRun(string s, char c)
    {
        int best = 0, run = 0;
        foreach (var ch in s)
        {
            run = ch == c ? run + 1 : 0;
            if (run > best) best = run;
        }
        return best;
    }
}
