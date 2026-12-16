using System.Text.RegularExpressions;

namespace Trowser.Security;

/// <summary>
/// Rewrites client-surface <c>followUp</c> lines for GUI quicktest output (Script Console / Play).
/// API and MCP responses keep REST-oriented strings from <see cref="ClientSurfaceRiskPlanner"/>.
/// </summary>
public static class ClientSurfaceQuicktestFollowUp
{
    private static readonly Dictionary<string, string> RestSegmentToQuicktest =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["client-surface"] = "2 Client Surface",
            ["xs-leaks"] = "3 Xs Leaks",
            ["dom-xss-audit"] = "A05 Injection",
            ["postmessage"] = "PrintPostMessageAuditReport (no menu quicktest)",
            ["client-prototype-pollution"] = "A05 Injection",
            ["gadget-chains"] = "A05 Injection",
            ["dom-flows"] = "3 Dom Flows",
            ["csti-scan"] = "A05 Injection",
            ["storage"] = "2 Indexed Db Dump",
            ["service-worker-audit"] = "RunServiceWorkerAuditAsync (Script Console — no menu quicktest)",
            ["clickjack-test"] = "1 Security Scan",
            ["cors"] = "A02 Misconfiguration",
            ["websocket-audit"] = "A14 Other",
            ["trace-input"] = "A05 Injection",
            ["xssi-scan"] = "3 Xssi Scan",
        };

    private static readonly Dictionary<string, string> McpToolToQuicktest =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["browser_security_xssi_scan"] = "3 Xssi Scan",
            ["browser_dom_xss_audit"] = "A05 Injection",
            ["browser_dom_flows"] = "3 Dom Flows",
            ["browser_postmessage_audit"] = "PrintPostMessageAuditReport (no menu quicktest)",
            ["browser_security_gadget_chains"] = "A05 Injection",
            ["browser_gadget_radar"] = "A05 Injection",
            ["browser_security_storage"] = "2 Indexed Db Dump",
            ["browser_security_xs_leaks"] = "3 Xs Leaks",
            ["browser_security_csti_scan"] = "A05 Injection",
            ["browser_security_clickjack_test"] = "1 Security Scan",
            ["browser_security_service_worker_audit"] = "RunServiceWorkerAuditAsync (Script Console — no menu quicktest)",
            ["browser_trace_input"] = "A05 Injection",
            ["browser_client_surface"] = "2 Client Surface",
        };

    private static readonly Regex PostSecurity =
        new(@"POST\s+/api/security/([\w-]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex McpParen =
        new(@"\s*\(MCP:\s*[^)]+\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex GadgetRadarRest =
        new(@"POST\s+/api/security/gadget-radar\s*\{[^}]*\}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static string? ForGui(string? followUp)
    {
        if (string.IsNullOrWhiteSpace(followUp)) return followUp;

        var s = followUp.Trim();

        if (s.StartsWith("browser_security_xssi_scan", StringComparison.OrdinalIgnoreCase))
        {
            var tail = s.Contains('—', StringComparison.Ordinal)
                ? s[s.IndexOf('—', StringComparison.Ordinal)..]
                : " — confirm script-includable response";
            return "3 Xssi Scan" + tail;
        }

        s = GadgetRadarRest.Replace(s, "A05 Injection");

        s = PostSecurity.Replace(s, m =>
            RestSegmentToQuicktest.TryGetValue(m.Groups[1].Value, out var qt) ? qt : m.Value);

        foreach (var (tool, qt) in McpToolToQuicktest)
        {
            if (!s.Contains(tool, StringComparison.OrdinalIgnoreCase)) continue;
            s = Regex.Replace(s, Regex.Escape(tool), qt, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }

        s = McpParen.Replace(s, "");
        s = Regex.Replace(s, @"\s*REST:\s*POST\s+/api/security/[\w-]+", "", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        s = Regex.Replace(s, @"\s{2,}", " ", RegexOptions.CultureInvariant).Trim();

        return s;
    }
}