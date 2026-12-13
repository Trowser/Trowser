using System.IO;
using System.Globalization;
using System.Text;
using System.Xml;
using Trowser.Security;

namespace Trowser.Laws;

/// <summary>One Law in a report: overall status plus its per-location outcomes.</summary>
public sealed class LawReportEntry
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public Severity Severity { get; init; }
    public string? SourceFile { get; init; }
    public string Trigger { get; init; } = "";

    /// <summary>"fail", "error", "pass" or "not-exercised".</summary>
    public required string Status { get; init; }

    public int Passed { get; init; }
    public int Failed { get; init; }
    public int Errors { get; init; }
    public int NotApplicable { get; init; }

    /// <summary>Why the Law never ran, when <see cref="Status"/> is "not-exercised".</summary>
    public string? NotExercisedReason { get; init; }

    public IReadOnlyList<LawOutcomeCell> Locations { get; init; } = [];
}

/// <summary>
/// The Laws section of a session: what held, what broke and where, and what never ran.
/// Built from recorded verdicts (<see cref="LawOutcomeLedger"/>); rendered as JSON, Markdown, HTML or JUnit XML.
/// </summary>
public sealed class LawReport
{
    public DateTime GeneratedUtc { get; init; } = DateTime.UtcNow;
    public IReadOnlyList<LawReportEntry> Laws { get; init; } = [];

    /// <summary>Law × location cells not kept because the ledger was full.</summary>
    public int DroppedLocations { get; init; }

    public int FailedCount => Laws.Count(l => l.Status == "fail");
    public int ErrorCount => Laws.Count(l => l.Status == "error");
    public int PassedCount => Laws.Count(l => l.Status == "pass");
    public int NotExercisedCount => Laws.Count(l => l.Status == "not-exercised");

    public string SummaryLine =>
        $"Laws: {PassedCount} held, {FailedCount} violated, {ErrorCount} error(s), {NotExercisedCount} never exercised";

    public static readonly string[] Formats = ["json", "markdown", "html", "junit"];

    public static LawReport Build(IEnumerable<LawDefinition> laws, IReadOnlyList<LawOutcomeCell> cells, int dropped = 0)
    {
        var byLaw = cells.GroupBy(c => c.LawId, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
        var entries = new List<LawReportEntry>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var law in laws)
        {
            if (!seen.Add(law.Id))
                continue;
            byLaw.TryGetValue(law.Id, out var lawCells);
            entries.Add(Entry(law.Id, law.Name, law.Severity, law.SourceFile, law.TriggerLabel, lawCells ?? [],
                law.NotApplicableCount, law.TopNotApplicableReason is { } top ? $"{top.Reason} {top.Count}×" : null));
        }

        // Laws that ran this session but are no longer loaded (reloaded file, finished script) still report.
        foreach (var (id, lawCells) in byLaw)
        {
            if (!seen.Add(id))
                continue;
            var first = lawCells[0];
            entries.Add(Entry(id, first.LawName, first.Severity, first.SourceFile, "", lawCells, 0, null));
        }

        return new LawReport
        {
            Laws = entries
                .OrderBy(e => StatusRank(e.Status))
                .ThenByDescending(e => e.Severity)
                .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                .ToList(),
            DroppedLocations = dropped
        };
    }

    private static LawReportEntry Entry(
        string id, string name, Severity severity, string? source, string trigger,
        List<LawOutcomeCell> cells, int notApplicable, string? naReason)
    {
        int passed = cells.Sum(c => c.Passed), failed = cells.Sum(c => c.Failed), errors = cells.Sum(c => c.Errors);
        var status = failed > 0 ? "fail" : errors > 0 ? "error" : passed > 0 ? "pass" : "not-exercised";
        return new LawReportEntry
        {
            Id = id,
            Name = name,
            Severity = severity,
            SourceFile = source,
            Trigger = trigger,
            Status = status,
            Passed = passed,
            Failed = failed,
            Errors = errors,
            NotApplicable = notApplicable,
            NotExercisedReason = status == "not-exercised" ? naReason ?? "no matching page, response or action" : null,
            Locations = cells
                .OrderByDescending(c => c.Failed)
                .ThenByDescending(c => c.Errors)
                .ThenBy(c => c.Location, StringComparer.OrdinalIgnoreCase)
                .ToList()
        };
    }

    private static int StatusRank(string status) => status switch
    {
        "fail" => 0,
        "error" => 1,
        "pass" => 2,
        _ => 3
    };

    public string Render(string? format) => (format ?? "json").Trim().ToLowerInvariant() switch
    {
        "md" or "markdown" => ToMarkdown(),
        "html" => ToHtml(),
        "junit" or "xml" => ToJUnit(),
        _ => ToJson()
    };

    public static bool IsKnownFormat(string? format) =>
        (format ?? "json").Trim().ToLowerInvariant() is "json" or "md" or "markdown" or "html" or "junit" or "xml";

    public object ToPayload() => new
    {
        generatedUtc = GeneratedUtc,
        summary = SummaryLine,
        passed = PassedCount,
        failed = FailedCount,
        errors = ErrorCount,
        notExercised = NotExercisedCount,
        droppedLocations = DroppedLocations,
        laws = Laws.Select(l => new
        {
            id = l.Id,
            name = l.Name,
            severity = l.Severity.ToString(),
            source = l.SourceFile,
            trigger = l.Trigger,
            status = l.Status,
            passed = l.Passed,
            failed = l.Failed,
            errors = l.Errors,
            notApplicable = l.NotApplicable,
            notExercisedReason = l.NotExercisedReason,
            locations = l.Locations.Select(c => new
            {
                location = c.Location,
                passed = c.Passed,
                failed = c.Failed,
                errors = c.Errors,
                lastFail = c.LastFailMessage,
                lastFailUrl = c.LastFailUrl,
                lastError = c.LastErrorMessage
            })
        })
    };

    public string ToJson() =>
        System.Text.Json.JsonSerializer.Serialize(ToPayload(), new System.Text.Json.JsonSerializerOptions { WriteIndented = true });

    public string ToMarkdown()
    {
        var sb = new StringBuilder();
        sb.AppendLine("## Laws");
        sb.AppendLine();
        sb.AppendLine(SummaryLine);
        if (Laws.Count == 0)
        {
            sb.AppendLine();
            sb.AppendLine("No Laws loaded.");
            return sb.ToString();
        }

        AppendMarkdownGroup(sb, "Violated", Laws.Where(l => l.Status == "fail"), withFailures: true);
        AppendMarkdownGroup(sb, "Errors", Laws.Where(l => l.Status == "error"), withFailures: true);
        AppendMarkdownGroup(sb, "Held", Laws.Where(l => l.Status == "pass"), withFailures: false);

        var never = Laws.Where(l => l.Status == "not-exercised").ToList();
        if (never.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("### Never exercised");
            sb.AppendLine();
            foreach (var l in never)
                sb.AppendLine($"- {LawStatus.InlineCode(l.Name)} — {OneLine(l.NotExercisedReason)}");
        }

        if (DroppedLocations > 0)
        {
            sb.AppendLine();
            sb.AppendLine($"_{DroppedLocations} further Law × location outcomes were not kept (ledger full)._");
        }
        return sb.ToString();
    }

    private static void AppendMarkdownGroup(StringBuilder sb, string title, IEnumerable<LawReportEntry> laws, bool withFailures)
    {
        var list = laws.ToList();
        if (list.Count == 0)
            return;
        sb.AppendLine();
        sb.AppendLine($"### {title}");
        sb.AppendLine();
        foreach (var l in list)
        {
            sb.AppendLine($"- {LawStatus.InlineCode(l.Name)} ({l.Severity}) — {l.Passed} passed, {l.Failed} failed, {l.Errors} error(s) at {l.Locations.Count} location(s)");
            if (!withFailures)
                continue;
            foreach (var c in l.Locations.Where(c => c.Failed > 0 || c.Errors > 0).Take(10))
            {
                var detail = c.Failed > 0 ? c.LastFailMessage : c.LastErrorMessage;
                sb.AppendLine($"  - {LawStatus.InlineCode(c.Location)}: {c.Failed} failed, {c.Errors} error(s)"
                              + (string.IsNullOrWhiteSpace(detail) ? "" : " — " + LawStatus.InlineCode(Trim(OneLine(detail), 300))));
            }
        }
    }

    /// <summary>A self-contained HTML section (no page chrome), safe to embed in other reports.</summary>
    public string ToHtml()
    {
        static string E(string? s) => HtmlExportText.Encode(s);
        var sb = new StringBuilder();
        sb.AppendLine("<section class=\"trowser-laws\">");
        sb.AppendLine("<h2>Laws</h2>");
        sb.AppendLine($"<p>{E(SummaryLine)}</p>");
        if (Laws.Count == 0)
        {
            sb.AppendLine("<p>No Laws loaded.</p>");
            sb.AppendLine("</section>");
            return sb.ToString();
        }

        sb.AppendLine("<table><thead><tr><th>Status</th><th>Law</th><th>Severity</th><th>Passed</th><th>Failed</th><th>Errors</th><th>Where / why</th></tr></thead><tbody>");
        foreach (var l in Laws)
        {
            var color = l.Status switch
            {
                "fail" => "#c72e2e",
                "error" => "#c77a00",
                "pass" => "#2e7d32",
                _ => "#777777"
            };
            string where;
            if (l.Status == "not-exercised")
                where = E(l.NotExercisedReason);
            else
            {
                var items = l.Locations
                    .Where(c => l.Status == "pass" || c.Failed > 0 || c.Errors > 0)
                    .Take(10)
                    .Select(c =>
                    {
                        var detail = c.Failed > 0 ? c.LastFailMessage : c.Errors > 0 ? c.LastErrorMessage : null;
                        return "<li><code>" + E(c.Location) + "</code>"
                               + (c.Failed + c.Errors > 0 ? $" ({c.Failed} failed, {c.Errors} error(s))" : $" ({c.Passed} passed)")
                               + (string.IsNullOrWhiteSpace(detail) ? "" : "<br><small>" + E(Trim(detail, 500)) + "</small>")
                               + "</li>";
                    });
                where = "<ul>" + string.Concat(items) + "</ul>";
            }

            sb.Append("<tr>")
                .Append($"<td style=\"color:{color};font-weight:600\">{E(l.Status)}</td>")
                .Append($"<td>{E(l.Name)}</td>")
                .Append($"<td>{E(l.Severity.ToString())}</td>")
                .Append($"<td>{l.Passed}</td><td>{l.Failed}</td><td>{l.Errors}</td>")
                .Append($"<td>{where}</td>")
                .AppendLine("</tr>");
        }
        sb.AppendLine("</tbody></table>");
        if (DroppedLocations > 0)
            sb.AppendLine($"<p><small>{DroppedLocations} further Law × location outcomes were not kept (ledger full).</small></p>");
        sb.AppendLine("</section>");
        return sb.ToString();
    }

    /// <summary>
    /// JUnit XML: one testsuite per Law, one testcase per location. A Law that never ran is one skipped testcase.
    /// </summary>
    public string ToJUnit()
    {
        var settings = new XmlWriterSettings
        {
            Indent = true,
            Encoding = new UTF8Encoding(false),
            CheckCharacters = true,
            OmitXmlDeclaration = false
        };
        using var stream = new MemoryStream();
        using (var w = XmlWriter.Create(stream, settings))
        {
            w.WriteStartDocument();
            w.WriteStartElement("testsuites");
            w.WriteAttributeString("name", "Trowser Laws");
            w.WriteAttributeString("tests", Laws.Sum(l => Math.Max(1, l.Locations.Count)).ToString(CultureInfo.InvariantCulture));
            w.WriteAttributeString("failures", Laws.Sum(l => l.Locations.Count(c => c.Failed > 0)).ToString(CultureInfo.InvariantCulture));
            w.WriteAttributeString("errors", Laws.Sum(l => l.Locations.Count(c => c.Failed == 0 && c.Errors > 0)).ToString(CultureInfo.InvariantCulture));
            w.WriteAttributeString("skipped", NotExercisedCount.ToString(CultureInfo.InvariantCulture));
            w.WriteAttributeString("timestamp", GeneratedUtc.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture));

            foreach (var l in Laws)
            {
                var suiteName = Xml(l.Name);
                w.WriteStartElement("testsuite");
                w.WriteAttributeString("name", suiteName);
                w.WriteAttributeString("tests", Math.Max(1, l.Locations.Count).ToString(CultureInfo.InvariantCulture));
                w.WriteAttributeString("failures", l.Locations.Count(c => c.Failed > 0).ToString(CultureInfo.InvariantCulture));
                w.WriteAttributeString("errors", l.Locations.Count(c => c.Failed == 0 && c.Errors > 0).ToString(CultureInfo.InvariantCulture));
                w.WriteAttributeString("skipped", l.Locations.Count == 0 ? "1" : "0");
                if (!string.IsNullOrWhiteSpace(l.SourceFile))
                {
                    w.WriteStartElement("properties");
                    w.WriteStartElement("property");
                    w.WriteAttributeString("name", "source");
                    w.WriteAttributeString("value", Xml(l.SourceFile));
                    w.WriteEndElement();
                    w.WriteStartElement("property");
                    w.WriteAttributeString("name", "severity");
                    w.WriteAttributeString("value", l.Severity.ToString());
                    w.WriteEndElement();
                    w.WriteEndElement();
                }

                if (l.Locations.Count == 0)
                {
                    w.WriteStartElement("testcase");
                    w.WriteAttributeString("classname", suiteName);
                    w.WriteAttributeString("name", "(never exercised)");
                    w.WriteStartElement("skipped");
                    w.WriteAttributeString("message", Xml("never exercised: " + l.NotExercisedReason));
                    w.WriteEndElement();
                    w.WriteEndElement();
                }

                foreach (var c in l.Locations)
                {
                    w.WriteStartElement("testcase");
                    w.WriteAttributeString("classname", suiteName);
                    w.WriteAttributeString("name", Xml(c.Location));
                    if (c.Failed > 0)
                    {
                        w.WriteStartElement("failure");
                        w.WriteAttributeString("message", Xml(Trim(OneLine(c.LastFailMessage ?? "Law violated"), 500)));
                        w.WriteAttributeString("type", "LawViolation");
                        w.WriteString(Xml(
                            $"{c.Failed} failed, {c.Passed} passed" + Environment.NewLine
                            + (string.IsNullOrWhiteSpace(c.LastFailUrl) ? "" : "URL: " + c.LastFailUrl + Environment.NewLine)
                            + (c.LastFailMessage ?? "")));
                        w.WriteEndElement();
                    }
                    else if (c.Errors > 0)
                    {
                        w.WriteStartElement("error");
                        w.WriteAttributeString("message", Xml(Trim(OneLine(c.LastErrorMessage ?? "Law error"), 500)));
                        w.WriteAttributeString("type", "LawError");
                        w.WriteString(Xml(c.LastErrorMessage ?? ""));
                        w.WriteEndElement();
                    }
                    w.WriteEndElement();
                }
                w.WriteEndElement();
            }
            w.WriteEndElement();
            w.WriteEndDocument();
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    /// <summary>Drops characters XML 1.0 cannot carry (control characters, lone surrogates).</summary>
    internal static string Xml(string? s)
    {
        if (string.IsNullOrEmpty(s))
            return "";
        var sb = new StringBuilder(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            var ch = s[i];
            if (char.IsHighSurrogate(ch) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                sb.Append(ch).Append(s[++i]);
                continue;
            }
            if (XmlConvert.IsXmlChar(ch))
                sb.Append(ch);
        }
        return sb.ToString();
    }

    private static string OneLine(string? s) =>
        string.IsNullOrEmpty(s) ? "" : s.Replace("\r", " ").Replace("\n", " ");

    private static string Trim(string s, int max) => s.Length <= max ? s : s[..(max - 3)] + "...";
}
