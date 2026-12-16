using Trowser.Security;
using Xunit;

namespace Trowser.Tests.Security;

public class ClientSurfaceQuicktestFollowUpTests
{
    [Fact]
    public void Dom_xss_audit_maps_to_a05_playbook()
    {
        AssertQuicktestLabel(SecurityNextActions.DomXssAudit, "A05 Injection");
    }

    [Fact]
    public void Dom_flows_maps_to_dom_flows_quicktest()
    {
        AssertQuicktestLabel(SecurityNextActions.DomFlowsObserve, "3 Dom Flows");
    }

    [Fact]
    public void Storage_maps_to_indexed_db_dump_quicktest()
    {
        AssertQuicktestLabel(SecurityNextActions.StorageAudit, "2 Indexed Db Dump");
    }

    [Fact]
    public void Xs_leaks_maps_to_xs_leaks_quicktest()
    {
        AssertQuicktestLabel(SecurityNextActions.XsLeaks, "3 Xs Leaks");
    }

    private static void AssertQuicktestLabel(string api, string quicktestPrefix)
    {
        var gui = ClientSurfaceQuicktestFollowUp.ForGui(api);
        Assert.NotNull(gui);
        Assert.StartsWith(quicktestPrefix, gui, StringComparison.Ordinal);
        Assert.DoesNotContain("/api/security/", gui, StringComparison.Ordinal);
        Assert.DoesNotContain("browser_", gui, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Xssi_mcp_only_line_maps_to_xssi_quicktest()
    {
        var gui = ClientSurfaceQuicktestFollowUp.ForGui(
            "browser_security_xssi_scan — confirm the array or assignment and missing nosniff.");
        Assert.StartsWith("3 Xssi Scan", gui, StringComparison.Ordinal);
        Assert.Contains("nosniff", gui!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Trace_input_follow_up_keeps_param_hints()
    {
        var api =
            "POST /api/security/trace-input (source url-query, queryParam 'email', monitorSinks true). "
            + "Params read from location: email. Navigate once with a canary and diff the request.";
        var gui = ClientSurfaceQuicktestFollowUp.ForGui(api);
        Assert.StartsWith("A05 Injection", gui, StringComparison.Ordinal);
        Assert.Contains("email", gui!, StringComparison.Ordinal);
        Assert.DoesNotContain("/api/security/", gui, StringComparison.Ordinal);
    }

    [Fact]
    public void Manual_hand_inspection_lines_are_unchanged()
    {
        const string manual = "Inspect route guards by hand when the app hides admin or other-user actions in the client.";
        Assert.Equal(manual, ClientSurfaceQuicktestFollowUp.ForGui(manual));
    }

    [Fact]
    public void Postmessage_points_to_dedicated_script_not_full_site_playbook()
    {
        var gui = ClientSurfaceQuicktestFollowUp.ForGui(SecurityNextActions.PostMessageAudit);
        Assert.StartsWith("PrintPostMessageAuditReport", gui, StringComparison.Ordinal);
        Assert.DoesNotContain("A00", gui!, StringComparison.Ordinal);
        Assert.Contains("audit message listeners", gui!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Gadget_radar_read_maps_to_injection_playbook()
    {
        var gui = ClientSurfaceQuicktestFollowUp.ForGui(SecurityNextActions.GadgetRadarRead);
        Assert.StartsWith("A05 Injection", gui, StringComparison.Ordinal);
        Assert.DoesNotContain("gadget-radar", gui!, StringComparison.OrdinalIgnoreCase);
    }
}