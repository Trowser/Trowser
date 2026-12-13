using System.Text;
using Trowser.Recording;
using Trowser.Security;

namespace Trowser.Laws;

/// <summary>Scaffold Law .csx from UI context (point-and-declare, Shadow findings).</summary>
public static class LawCodeGenerator
{
    public static string FromElement(ContextMenuElementInfo el, Uri? pageUrl, bool forScriptConsoleRun = true)
    {
        var host = string.IsNullOrWhiteSpace(pageUrl?.Host) ? "*" : pageUrl!.Host;
        var path = "*";
        if (pageUrl != null && !string.IsNullOrWhiteSpace(pageUrl.AbsolutePath) && pageUrl.AbsolutePath != "/")
            path = pageUrl.AbsolutePath.TrimEnd('/') + "*";

        var name = !string.IsNullOrWhiteSpace(el.Label) ? el.Label.Trim()
            : !string.IsNullOrWhiteSpace(el.Text) ? Truncate(el.Text.Trim(), 48)
            : $"{el.Tag} element".Trim();

        var expect = BuildPageExpect(el);
        var sb = new StringBuilder();
        if (!forScriptConsoleRun)
            sb.AppendLine($"// @title {Truncate(name, 60)}");
        sb.AppendLine("// Point-and-declare — edit Site, OnPage, and Expect as needed");
        sb.AppendLine($"Site(\"{Escape(host)}\");");
        sb.AppendLine();
        sb.AppendLine($"Law(\"{Escape(name)}\")");
        sb.AppendLine($"    .OnPage(\"{Escape(path)}\")");
        sb.AppendLine($"    .Expect(p => {expect});");
        if (forScriptConsoleRun)
        {
            sb.AppendLine();
            sb.AppendLine("await CheckLaws();");
        }

        return sb.ToString();
    }

    private static string BuildPageExpect(ContextMenuElementInfo el)
    {
        if (!string.IsNullOrWhiteSpace(el.Selector))
        {
            var sel = Escape(el.Selector);
            if (!string.IsNullOrWhiteSpace(el.Text))
            {
                var fragment = Escape(Truncate(el.Text.Trim(), 80));
                return $"p.Exists(\"{sel}\") && p.Text(\"{sel}\").Contains(\"{fragment}\")";
            }

            return $"p.Exists(\"{sel}\") && p.Visible(\"{sel}\")";
        }

        if (!string.IsNullOrWhiteSpace(el.Text))
            return $"p.Title.Contains(\"{Escape(Truncate(el.Text.Trim(), 80))}\")";

        return "!string.IsNullOrWhiteSpace(p.Title)";
    }

    private static string? TryGetHost(string url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return null;
        return Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : null;
    }

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..max].TrimEnd() + "…";

    /// <summary>C# string literal (quoted) for any page-derived value: quotes, backslashes and newlines escaped.</summary>
    private static string Lit(string s) => ScriptRecorder.Escape(s);

    /// <summary>Default subject for a Law name: the element's label, text, or selector.</summary>
    public static string DefaultSubject(ContextMenuElementInfo el)
    {
        var s = !string.IsNullOrWhiteSpace(el.Label) ? el.Label.Trim()
            : !string.IsNullOrWhiteSpace(el.Text) ? el.Text.Trim()
            : !string.IsNullOrWhiteSpace(el.Selector) ? el.Selector.Trim()
            : $"{el.Tag} element".Trim();
        return Truncate(OneLine(s), 48);
    }

    private static string OneLine(string s) =>
        string.Join(' ', s.Split(['\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries)).Trim();

    /// <summary>The Law name a template gets for <paramref name="subject"/>.</summary>
    public static string TemplateLawName(LawTemplateKind kind, string subject, LawTemplateOptions? options = null)
    {
        options ??= new LawTemplateOptions();
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        return kind switch
        {
            LawTemplateKind.AlwaysVisible => $"{subject} is always visible",
            LawTemplateKind.NonNegativeNumber => $"{subject} is not negative",
            LawTemplateKind.NumberInRange => $"{subject} is between {options.Min.ToString(inv)} and {options.Max.ToString(inv)}",
            LawTemplateKind.MatchesFormat => $"{subject} looks like {FormatLabel(options.Format)}",
            LawTemplateKind.SameAfterReload => $"{subject} stays the same after reload",
            LawTemplateKind.IncrementsOnClick => $"{subject} goes up by one on click",
            _ => subject
        };
    }

    public static string FormatLabel(LawTemplateFormat format) => format switch
    {
        LawTemplateFormat.Email => "an email address",
        LawTemplateFormat.Date => "a date",
        LawTemplateFormat.Money => "a money amount",
        _ => format.ToString()
    };

    /// <summary>Regular expression a <see cref="LawTemplateKind.MatchesFormat"/> Law checks.</summary>
    public static string FormatPattern(LawTemplateFormat format) => format switch
    {
        LawTemplateFormat.Email => @"^\s*[^@\s]+@[^@\s]+\.[^@\s]+\s*$",
        LawTemplateFormat.Date => @"^\s*(\d{4}-\d{1,2}-\d{1,2}|\d{1,2}[./-]\d{1,2}[./-]\d{2,4}|\d{1,2}\.? [A-Za-z]{3,9}\.? \d{4}|[A-Za-z]{3,9}\.? \d{1,2},? \d{4})\s*$",
        LawTemplateFormat.Money => @"^\s*[-+−]?\s*\D{0,4}\s*\d{1,3}([ ,.'\u00A0\u202F]?\d{3})*([.,]\d{1,2})?\s*\D{0,4}\s*$",
        _ => ".*"
    };

    /// <summary>
    /// Point-and-declare: a Law from a template for one element. Every page-derived value (selector, URL, names)
    /// goes through <see cref="ScriptRecorder.Escape"/>, so a hostile selector cannot break out of its string.
    /// </summary>
    /// <param name="selector">Element selector; defaults to <see cref="ContextMenuElementInfo.Selector"/>.</param>
    public static string FromTemplate(
        LawTemplateKind kind,
        ContextMenuElementInfo el,
        Uri? pageUrl,
        LawTemplateOptions? options = null,
        bool forScriptConsoleRun = true)
    {
        options ??= new LawTemplateOptions();
        var selector = OneLine(!string.IsNullOrWhiteSpace(options.Selector) ? options.Selector : el.Selector);
        if (string.IsNullOrWhiteSpace(selector))
            selector = string.IsNullOrWhiteSpace(el.Tag) ? "body" : OneLine(el.Tag);
        var subject = !string.IsNullOrWhiteSpace(options.Subject) ? OneLine(options.Subject) : DefaultSubject(el);
        var name = !string.IsNullOrWhiteSpace(options.Name) ? OneLine(options.Name) : TemplateLawName(kind, subject, options);

        var host = string.IsNullOrWhiteSpace(pageUrl?.Host) ? "*" : pageUrl!.Host;
        var path = "*";
        if (pageUrl != null && !string.IsNullOrWhiteSpace(pageUrl.AbsolutePath) && pageUrl.AbsolutePath != "/")
            path = pageUrl.AbsolutePath.TrimEnd('/') + "*";

        var sel = Lit(selector);
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        var min = Math.Min(options.Min, options.Max);
        var max = Math.Max(options.Min, options.Max);
        var clickSelector = string.IsNullOrWhiteSpace(options.ClickSelector) ? selector : OneLine(options.ClickSelector);

        var body = kind switch
        {
            LawTemplateKind.AlwaysVisible => $"    .Expect(p => Must.Hold(p.Visible({sel}), {Lit(selector + " is visible")}));",
            LawTemplateKind.NonNegativeNumber => $"    .Expect(p => Must.AtLeast(p.Number({sel}), 0));",
            LawTemplateKind.NumberInRange =>
                $"    .Expect(p => Must.Between(p.Number({sel}), {NumberLiteral(min, inv)}, {NumberLiteral(max, inv)}));",
            LawTemplateKind.MatchesFormat => $"    .Expect(p => Must.Matches(p.Text({sel}), {Lit(FormatPattern(options.Format))}));",
            LawTemplateKind.SameAfterReload =>
                $"    .Across(Transition.Reload)" + Environment.NewLine
                + $"    .Expect((b, a) => Must.Equal(a.Text({sel}), b.Text({sel})));",
            LawTemplateKind.IncrementsOnClick =>
                $"    .After(LawAction.Click({Lit(clickSelector)}))" + Environment.NewLine
                + $"    .Expect((b, a) => Must.ApproxEqual(a.Number({sel}), b.Number({sel}) + 1));",
            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };

        var sb = new StringBuilder();
        if (!forScriptConsoleRun)
            sb.AppendLine($"// @title {Truncate(name, 60).Replace('\r', ' ').Replace('\n', ' ')}");
        sb.AppendLine("// Point-and-declare — edit Site, OnPage, and Expect as needed");
        sb.AppendLine($"Site({Lit(host)});");
        sb.AppendLine();
        sb.AppendLine($"Law({Lit(name)})");
        sb.AppendLine($"    .OnPage({Lit(path)})");
        sb.AppendLine(body);
        if (forScriptConsoleRun)
        {
            sb.AppendLine();
            sb.AppendLine(IsTransitionTemplate(kind) ? "await CheckTransitionLaws();" : "await CheckLaws();");
        }

        return sb.ToString();
    }

    public static bool IsTransitionTemplate(LawTemplateKind kind) =>
        kind is LawTemplateKind.SameAfterReload or LawTemplateKind.IncrementsOnClick;

    private static string NumberLiteral(double value, IFormatProvider inv) =>
        double.IsFinite(value) ? value.ToString("R", inv) : "0";

    private static string Escape(string s) =>
        s.Replace("\\", "\\\\").Replace("\"", "\\\"");

    /// <summary>Scaffold a Law .csx from a Shadow finding (scan, audit, or prior Law failure).</summary>
    public static string FromFinding(ShadowFinding finding, bool forScriptConsoleRun = false)
    {
        var host = ShadowFinding.TryGetDomain(finding.Url) ?? "*";
        var path = DefaultPagePattern(finding.Url);
        var title = Truncate(finding.Title.Trim(), 72);
        var desc = finding.Description?.Trim() ?? "";

        var sb = new StringBuilder();
        if (!forScriptConsoleRun)
            sb.AppendLine($"// @title {Truncate(title, 60)}");
        sb.AppendLine($"// From finding #{finding.Id} ({finding.Audit}): {Escape(desc)}");
        sb.AppendLine($"Site(\"{Escape(host)}\"{(path != "*" ? $", \"{Escape(path)}\"" : "")});");
        sb.AppendLine();

        if (TryWriteKnownFindingLaw(sb, finding, title))
        {
            if (forScriptConsoleRun)
            {
                sb.AppendLine();
                sb.AppendLine("await CheckLaws();");
            }
            return sb.ToString();
        }

        sb.AppendLine($"Law(\"{Escape(title)}\")");
        sb.AppendLine($"    .OnPage(\"{Escape(path)}\")");
        sb.AppendLine($"    // {StubMarker} from the finding above");
        sb.AppendLine("    .Expect(p => !string.IsNullOrWhiteSpace(p.Title));");
        if (forScriptConsoleRun)
        {
            sb.AppendLine();
            sb.AppendLine("await CheckLaws();");
        }

        return sb.ToString();
    }

    /// <summary>
    /// Marks a placeholder Law whose check always passes until a person writes the real one.
    /// Authoring endpoints report such code as a stub, not as a valid Law.
    /// </summary>
    public const string StubMarker = "TODO: replace with a concrete invariant";

    /// <summary>True for generated placeholder code (<see cref="StubMarker"/>) that would pass on any page.</summary>
    public static bool IsStub(string? code) =>
        !string.IsNullOrEmpty(code) && code.Contains(StubMarker, StringComparison.Ordinal);

    private const string HtmlDocumentWhen =
        "    .When(r => r.Status >= 200 && r.Status < 400 && r.ContentType.Contains(\"html\", StringComparison.OrdinalIgnoreCase))";

    private static void AppendHeaderLaw(StringBuilder sb, string lawName, string extraWhen, string expect, string severity)
    {
        sb.AppendLine($"Law(\"{Escape(lawName)}\")");
        sb.AppendLine("    .OnResponse(\"GET *\")");
        sb.AppendLine(extraWhen.Length == 0 ? HtmlDocumentWhen : HtmlDocumentWhen[..^1] + " && " + extraWhen + ")");
        sb.AppendLine($"    .Expect(r => {expect})");
        sb.AppendLine($"    .Severity(Severity.{severity})");
        sb.AppendLine("    .Tags(\"security\", \"headers\", \"from-finding\");");
    }

    private static bool TryWriteKnownFindingLaw(StringBuilder sb, ShadowFinding finding, string lawName)
    {
        var blob = (finding.Title + " " + finding.Description).ToLowerInvariant();

        if (blob.Contains("noopener") || blob.Contains("tabnabbing") || blob.Contains("target=_blank"))
        {
            sb.AppendLine($"Law(\"{Escape(lawName)}\")");
            sb.AppendLine("    .OnPage(\"*\")");
            sb.AppendLine("    .Expect(p => p.Count(\"a[target=_blank]:not([rel*=noopener]):not([rel*=noreferrer])\") == 0)");
            sb.AppendLine("    .Severity(Severity.Medium)");
            sb.AppendLine("    .Tags(\"security\", \"from-finding\");");
            return true;
        }

        if (blob.Contains("h1") || (blob.Contains("heading") && blob.Contains("multiple")))
        {
            sb.AppendLine($"Law(\"{Escape(lawName)}\")");
            sb.AppendLine("    .OnPage(\"*\")");
            sb.AppendLine("    .Expect(p => p.Count(\"h1\") == 1)");
            sb.AppendLine("    .Severity(Severity.Low)");
            sb.AppendLine("    .Tags(\"a11y\", \"from-finding\");");
            return true;
        }

        if (blob.Contains("clickjacking") || blob.Contains("x-frame-options") || blob.Contains("frame-ancestors"))
        {
            sb.AppendLine($"Law(\"{Escape(lawName)}\")");
            sb.AppendLine("    .OnResponse(\"GET *\")");
            sb.AppendLine("    .When(r => r.Status >= 200 && r.Status < 400 && (r.ContentType.Contains(\"html\", StringComparison.OrdinalIgnoreCase) || r.ContentType.Contains(\"text/\", StringComparison.OrdinalIgnoreCase)))");
            sb.AppendLine("    .Expect(r => !string.IsNullOrEmpty(r.Header(\"X-Frame-Options\")) || (r.Header(\"Content-Security-Policy\") ?? \"\").Contains(\"frame-ancestors\", StringComparison.OrdinalIgnoreCase))");
            sb.AppendLine("    .Severity(Severity.Medium)");
            sb.AppendLine("    .Tags(\"security\", \"headers\", \"from-finding\");");
            return true;
        }

        if (blob.Contains("x-content-type-options") || blob.Contains("nosniff"))
        {
            AppendHeaderLaw(sb, lawName, "",
                "string.Equals((r.Header(\"X-Content-Type-Options\") ?? \"\").Trim(), \"nosniff\", StringComparison.OrdinalIgnoreCase)", "Low");
            return true;
        }

        if (blob.Contains("strict-transport-security") || System.Text.RegularExpressions.Regex.IsMatch(blob, @"\bhsts\b"))
        {
            AppendHeaderLaw(sb, lawName, "r.Url.StartsWith(\"https://\", StringComparison.OrdinalIgnoreCase)",
                "(r.Header(\"Strict-Transport-Security\") ?? \"\").Contains(\"max-age\", StringComparison.OrdinalIgnoreCase)", "Medium");
            return true;
        }

        if (blob.Contains("referrer-policy"))
        {
            AppendHeaderLaw(sb, lawName, "", "!string.IsNullOrWhiteSpace(r.Header(\"Referrer-Policy\"))", "Low");
            return true;
        }

        if (blob.Contains("content-security-policy") || System.Text.RegularExpressions.Regex.IsMatch(blob, @"\bcsp\b"))
        {
            // A weak policy is a different finding than a missing one: check for what the finding names.
            var weak = new[] { "unsafe-inline", "unsafe-eval" }.Where(blob.Contains).ToList();
            var expect = "!string.IsNullOrWhiteSpace(r.Header(\"Content-Security-Policy\"))"
                         + string.Concat(weak.Select(w => $" && !(r.Header(\"Content-Security-Policy\") ?? \"\").Contains(\"'{w}'\", StringComparison.OrdinalIgnoreCase)"));
            AppendHeaderLaw(sb, lawName, "", expect, "Medium");
            return true;
        }

        return false;
    }

    private static string DefaultPagePattern(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return "*";
        if (string.IsNullOrWhiteSpace(uri.AbsolutePath) || uri.AbsolutePath == "/")
            return "*";
        return uri.AbsolutePath.TrimEnd('/') + "*";
    }

    /// <summary>Remove Script Console runner lines before persisting Law source (Save as Law / MCP add).</summary>
    public static string StripConsoleRunnerLines(string code)
    {
        var kept = new List<string>();
        foreach (var line in code.Replace("\r\n", "\n").Split('\n'))
        {
            var t = line.Trim();
            if (t.StartsWith("await CheckLaws", StringComparison.OrdinalIgnoreCase))
                continue;
            if (t.StartsWith("await AssertLaws", StringComparison.OrdinalIgnoreCase))
                continue;
            if (t.StartsWith("await CheckTransitionLaws", StringComparison.OrdinalIgnoreCase))
                continue;
            if (t.StartsWith("await AssertTransitionLaws", StringComparison.OrdinalIgnoreCase))
                continue;
            if (t.Contains("Evaluates page Laws after declare", StringComparison.OrdinalIgnoreCase))
                continue;
            if (t.Contains("Checks Laws declared above in this Run only", StringComparison.OrdinalIgnoreCase))
                continue;
            kept.Add(line);
        }

        var trimmed = string.Join(Environment.NewLine, kept).TrimEnd();
        return string.IsNullOrEmpty(trimmed) ? trimmed : trimmed + Environment.NewLine;
    }
}

/// <summary>Point-and-declare templates (<see cref="LawCodeGenerator.FromTemplate"/>).</summary>
public enum LawTemplateKind
{
    AlwaysVisible,
    NonNegativeNumber,
    NumberInRange,
    MatchesFormat,
    SameAfterReload,
    IncrementsOnClick
}

public enum LawTemplateFormat
{
    Email,
    Date,
    Money
}

public sealed class LawTemplateOptions
{
    /// <summary>Selector of the element the Law reads; defaults to the right-clicked element.</summary>
    public string? Selector { get; init; }

    /// <summary>What the element is, in tester words, for the Law name; defaults to its label or text.</summary>
    public string? Subject { get; init; }

    /// <summary>Full Law name; overrides the generated one.</summary>
    public string? Name { get; init; }

    public double Min { get; init; }
    public double Max { get; init; } = 100;
    public LawTemplateFormat Format { get; init; } = LawTemplateFormat.Email;

    /// <summary><see cref="LawTemplateKind.IncrementsOnClick"/>: what to click.</summary>
    public string? ClickSelector { get; init; }
}