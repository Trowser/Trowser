namespace Trowser.Layout;

internal static class LayoutApiPayload
{
    public static object FromResult(LayoutResult result, bool includeReport = true) => new
    {
        isClean = result.IsClean,
        isCleanIgnoringLow = result.IsCleanIgnoringLow,
        highCount = result.HighCount,
        mediumCount = result.MediumCount,
        lowCount = result.LowCount,
        infoCount = result.InfoCount,
        summary = result.Summary,
        url = result.Url,
        title = result.Title,
        controlsTested = result.ControlsTested,
        durationMs = result.DurationMs,
        passes = result.Passes.Select(p => new
        {
            name = p.Name,
            kind = p.Kind,
            viewport = $"{p.ViewportWidth}x{p.ViewportHeight}",
            status = p.Status,
            error = p.Error,
            findings = p.Findings,
            controlsTested = p.ControlsTested,
            durationMs = p.DurationMs
        }).ToList(),
        breakpointWidths = result.BreakpointWidthsTested,
        warnings = result.Warnings,
        findings = result.Findings.Select(f => new
        {
            kind = f.Kind.ToString(),
            severity = f.Severity.ToString(),
            confidence = f.Confidence.ToString(),
            title = f.Title,
            description = f.Description,
            hint = f.Hint,
            selector = f.Selector,
            @ref = f.Ref,
            text = f.Text,
            related = f.Related,
            pixels = f.Pixels,
            count = f.Count,
            examples = f.Examples,
            passes = f.Passes,
            presentAtCurrent = f.PresentAtCurrent,
            wcag = f.Wcag,
            evidencePath = f.EvidencePath
        }).ToList(),
        report = includeReport ? result.Format(includeDetails: true) : null
    };
}
