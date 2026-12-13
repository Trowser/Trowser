using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;

namespace Trowser.Laws;

/// <summary>Turns C# compile errors in Law files into messages a tester can act on.</summary>
internal static class LawDiagnosticHints
{
    private static readonly string[] ResponseMembers = ["Json", "Status", "Header", "Cookie", "Body", "RequestJson", "RequestBody", "RequestHeader", "DurationMs", "FromCache", "Truncated", "Method"];
    private static readonly string[] PageMembers = ["Text", "Exists", "Visible", "Count", "Attr", "Value", "Texts", "Number", "Money", "Numbers", "Amounts", "Every", "Any", "None", "Title", "Path"];

    public static string Format(Diagnostic d, string? fileLabel)
    {
        var span = d.Location.GetLineSpan();
        var where = d.Location.IsInSource
            ? $"({span.StartLinePosition.Line + 1},{span.StartLinePosition.Character + 1})"
            : "";
        var text = $"{fileLabel}{where}: {d.Id}: {d.GetMessage(System.Globalization.CultureInfo.InvariantCulture)}";
        var hint = Hint(d.GetMessage(System.Globalization.CultureInfo.InvariantCulture));
        return hint == null ? text : $"{text} — Hint: {hint}";
    }

    internal static string? Hint(string message)
    {
        var missing = Regex.Match(message, @"'(\w+)' does not contain a definition for '(\w+)'");
        if (missing.Success)
        {
            var (type, member) = (missing.Groups[1].Value, missing.Groups[2].Value);
            if (type == "PageFacts" && ResponseMembers.Contains(member))
                return $"'{member}' is a response fact. Put .OnResponse(\"GET /api/...\") before .Expect, " +
                       $"or read it from the page's own traffic: p.Response(\"GET /api/...\").{member}.";
            if (type == "ResponseFacts" && PageMembers.Contains(member))
                return $"'{member}' reads the page (DOM). Response Laws see only the response; use a page Law " +
                       "with p.Response(\"...\") to compare the page with an API answer.";
            if (type == "ConsoleFacts")
                return "Console Laws see c.Level, c.Message and c.Url only.";
            if (type == "LawBuilder" && member == "FromAnyHost")
                return "FromAnyHost() is for response Laws: call it after .OnResponse(...).";
            if (type is "PageLaw" or "ResponseLaw" or "ConsoleLaw" && member is "OnPage" or "OnResponse" or "OnConsole" or "OnDemand" or "OnAction" or "OnTimer")
                return "Pick the trigger right after Law(\"...\"), before .When/.Expect/.Forbid. A Law has one trigger.";
        }

        if (message.Contains("Cannot convert lambda expression", StringComparison.Ordinal)
            && message.Contains("parameter types do not match", StringComparison.Ordinal))
            return "The lambda's parameter type does not match the trigger: page Laws get PageFacts, OnResponse gets ResponseFacts, " +
                   "OnConsole gets ConsoleFacts. Leave the type out (p => ...) and pick the trigger first.";

        if (message.Contains("Cannot implicitly convert type 'double' to 'bool'", StringComparison.Ordinal)
            || message.Contains("Cannot implicitly convert type 'int' to 'bool'", StringComparison.Ordinal)
            || message.Contains("Cannot implicitly convert type 'string' to 'bool'", StringComparison.Ordinal))
            return "Expect/Forbid need a true/false condition, e.g. p.Number(\"#qty\") > 0 or Must.Equal(a, b).";

        return null;
    }
}
