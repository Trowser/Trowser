using Trowser.Security;
using Trowser.Security.ActiveScan;
using Xunit;
using Finding = Trowser.Security.AutoScanPipeline.AutoScanFinding;

namespace Trowser.Tests;

public class ActiveScanPolicyTests
{
    private static Finding F(string scanner, string title, string severity = "high", string detail = "",
        string endpoint = "https://app.test/api/items?q=1", string method = "GET", string evidence = "") =>
        new()
        {
            Scanner = scanner, Title = title, Severity = severity, Detail = detail,
            Endpoint = endpoint, Method = method, Evidence = evidence
        };

    [Fact]
    public void Sqli_needs_two_independent_techniques_to_fail()
    {
        var one = new List<Finding> { F("sqli", "SQL injection (error-based) via 'q'") };
        ActiveScanPolicy.Apply(one);
        Assert.Equal(SecurityConfidence.Likely, one[0].Confidence);
        Assert.Equal(ActiveScanPolicy.VerdictLead, one[0].Verdict);

        var error = F("sqli", "SQL injection (error-based) via 'q'");
        var blind = F("sqli", "SQL injection (blind-boolean-confirmed) via 'q'", endpoint: "https://app.test/api/items?q=2");
        ActiveScanPolicy.Apply([error], [blind]);
        Assert.Equal(SecurityConfidence.Confirmed, error.Confidence);
        Assert.Equal(ActiveScanPolicy.VerdictFail, error.Verdict);
    }

    [Fact]
    public void Sqli_union_variants_count_as_one_technique()
    {
        var a = F("sqli", "SQL injection (union-based) via 'q'");
        var b = F("sqli", "SQL injection (union-leak-suspected) via 'q'");
        ActiveScanPolicy.Apply([a, b]);
        Assert.Equal(SecurityConfidence.Likely, a.Confidence);
    }

    [Theory]
    [InlineData("indicator: etc-passwd-pattern.", SecurityConfidence.Confirmed)]
    [InlineData("indicator: resolved-path-echo.", SecurityConfidence.Tentative)]
    [InlineData("indicator: size-delta.", SecurityConfidence.Likely)]
    public void Path_traversal_is_confirmed_only_by_file_content(string detail, string expected)
    {
        var f = F("path-traversal", "Path traversal via 'file'", detail: detail);
        ActiveScanPolicy.Classify(f);
        Assert.Equal(expected, f.Confidence);
    }

    [Theory]
    [InlineData("script", ActiveScanPolicy.VerdictFail)]
    [InlineData("html-attribute-unquoted", ActiveScanPolicy.VerdictFail)]
    [InlineData("html-attribute-double", ActiveScanPolicy.VerdictLead)]
    [InlineData("json", ActiveScanPolicy.VerdictLead)]
    public void Xss_fails_only_in_an_executable_context(string context, string verdict)
    {
        var f = F("xss", $"Reflected XSS via 'q' ({context})");
        ActiveScanPolicy.Classify(f);
        Assert.Equal(verdict, f.Verdict);
    }

    [Fact]
    public void Idor_and_csrf_never_fail_and_low_severity_stays_a_lead()
    {
        var idor = F("idor", "IDOR on /api/users/{id}", severity: "critical");
        var csrf = F("csrf", "Missing CSRF token", severity: "high", method: "POST");
        var low = F("sqli", "SQL injection (error-based) via 'q'", severity: "low");
        ActiveScanPolicy.Apply([idor, csrf, low], [F("sqli", "SQL injection (union-based) via 'q'")]);
        Assert.Equal(ActiveScanPolicy.VerdictLead, idor.Verdict);
        Assert.Equal(ActiveScanPolicy.VerdictLead, csrf.Verdict);
        Assert.Equal(ActiveScanPolicy.VerdictLead, low.Verdict);
    }

    [Fact]
    public void Min_confidence_likely_promotes_single_technique_sqli()
    {
        var f = F("sqli", "SQL injection (error-based) via 'q'");
        ActiveScanPolicy.Apply([f], minConfidence: SecurityConfidence.Likely);
        Assert.Equal(ActiveScanPolicy.VerdictFail, f.Verdict);
    }

    [Fact]
    public void Id_is_stable_across_object_ids_query_and_severity()
    {
        var a = F("sqli", "SQL injection (error-based) via 'q'", endpoint: "https://app.test/api/users/123/orders?q=1");
        var b = F("sqli", "SQL injection (error-based) via 'q'", severity: "medium",
            endpoint: "https://APP.test/api/users/456/orders?q=zzz");
        var other = F("sqli", "SQL injection (error-based) via 'name'", endpoint: "https://app.test/api/users/123/orders?q=1");
        Assert.Equal(ActiveScanPolicy.Fingerprint(a), ActiveScanPolicy.Fingerprint(b));
        Assert.NotEqual(ActiveScanPolicy.Fingerprint(a), ActiveScanPolicy.Fingerprint(other));
        Assert.StartsWith("as-", ActiveScanPolicy.Fingerprint(a));
    }

    [Fact]
    public void Repro_is_single_quoted_so_shell_syntax_in_the_url_does_not_run()
    {
        var f = F("xss", "Reflected XSS via 'q' (script)", endpoint: "https://app.test/s?q=$(id)'x");
        ActiveScanPolicy.Classify(f);
        Assert.NotNull(f.Repro);
        Assert.StartsWith("curl -i '", f.Repro);
        Assert.Equal(2, f.Repro!.Count(c => c == '\''));

        var post = F("xss", "Reflected XSS via 'q' (script)", method: "POST");
        ActiveScanPolicy.Classify(post);
        Assert.Null(post.Repro);
    }
}

public class ProbeGateTests
{
    private const string Url = "https://app.test/api/items?q=1";

    [Fact]
    public void Budget_throws_after_max_requests()
    {
        var gate = new ProbeGate(new ProbeGateOptions { MaxRequests = 2 });
        gate.Admit("GET", Url, 10_000);
        gate.Admit("GET", Url, 10_000);
        Assert.True(gate.BudgetExhausted);
        var ex = Assert.Throws<ProbeBudgetExhaustedException>(() => gate.Admit("GET", Url, 10_000));
        Assert.IsAssignableFrom<OperationCanceledException>(ex);
    }

    [Fact]
    public void Three_timeouts_in_a_row_skip_the_endpoint_but_500s_do_not()
    {
        var gate = new ProbeGate(new ProbeGateOptions());
        for (var i = 0; i < 3; i++)
            gate.Observe("GET", Url, 500, 20, null);
        gate.Admit("GET", Url, 10_000);

        for (var i = 0; i < 3; i++)
            gate.Observe("GET", Url, 0, 10_000, "The request timed out");
        Assert.Throws<ProbeGateRefusedException>(() => gate.Admit("GET", "https://app.test/api/items?q=other", 10_000));
        gate.Admit("GET", "https://app.test/api/other", 10_000);
        var stats = gate.Snapshot();
        Assert.Equal(3, stats.Timeouts);
        Assert.Single(stats.SkippedEndpoints);
    }

    [Fact]
    public void Rate_limit_delays_the_next_request_and_honours_retry_after()
    {
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var gate = new ProbeGate(new ProbeGateOptions(), () => now, seed: 1);
        gate.Observe("GET", Url, 429, 10, null, retryAfter: "5");
        var admission = gate.Admit("GET", Url, 10_000);
        Assert.InRange(admission.DelayMs, 5000, 5250);
        Assert.True(gate.Snapshot().GentleMode);
    }

    [Fact]
    public void Waf_blocks_skip_an_endpoint_only_after_the_host_answered_normally()
    {
        var gate = new ProbeGate(new ProbeGateOptions());
        for (var i = 0; i < 3; i++)
            gate.Observe("GET", Url, 403, 10, null, wafMarker: true);
        gate.Admit("GET", Url, 10_000);

        gate.Observe("GET", "https://app.test/", 200, 10, null);
        for (var i = 0; i < 3; i++)
            gate.Observe("GET", Url, 403, 10, null, wafMarker: true);
        Assert.Throws<ProbeGateRefusedException>(() => gate.Admit("GET", Url, 10_000));
    }

    [Fact]
    public void Adaptive_timeout_never_drops_below_the_floor_or_above_the_request()
    {
        var gate = new ProbeGate(new ProbeGateOptions { AdaptiveTimeouts = true });
        for (var i = 0; i < 6; i++)
            gate.Observe("GET", Url, 200, 40, null);
        Assert.Equal(8_000, gate.Admit("GET", Url, 15_000).TimeoutMs);
        Assert.Equal(5_000, gate.Admit("GET", Url, 5_000).TimeoutMs);

        var off = new ProbeGate(new ProbeGateOptions { AdaptiveTimeouts = false });
        for (var i = 0; i < 6; i++)
            off.Observe("GET", Url, 200, 40, null);
        Assert.Equal(15_000, off.Admit("GET", Url, 15_000).TimeoutMs);
    }
}

public class ActiveScanEndpointPlanTests
{
    private static AttackSurfaceEndpoint Ep(string url, string method = "GET", string priority = "medium", params string[] query)
    {
        var ep = new AttackSurfaceEndpoint { Url = url, UrlTemplate = url, TestPriority = priority };
        ep.Methods.Add(method);
        ep.Parameters.Query.AddRange(query);
        return ep;
    }

    [Fact]
    public void Ranks_login_and_search_before_static_and_caps_the_rest()
    {
        var eps = new List<AttackSurfaceEndpoint>
        {
            Ep("https://app.test/health"),
            Ep("https://app.test/static/app.js"),
            Ep("https://app.test/rest/products/search", query: "q"),
            Ep("https://app.test/rest/user/login", method: "POST"),
        };
        var plan = ActiveScanEndpointPlan.Build(eps, maxEndpoints: 2);
        Assert.Equal(2, plan.Selected.Count);
        Assert.Contains(plan.Selected, e => e.Url.Contains("login"));
        Assert.Contains(plan.Selected, e => e.Url.Contains("search"));
        Assert.All(plan.Entries.Where(e => !e.Selected), e => Assert.Contains("maxEndpoints", e.SkipReason));
    }

    [Fact]
    public void Same_shape_endpoints_are_tested_once()
    {
        var eps = new List<AttackSurfaceEndpoint>
        {
            Ep("https://app.test/api/users/1", query: "fields"),
            Ep("https://app.test/api/users/2", query: "fields"),
        };
        var plan = ActiveScanEndpointPlan.Build(eps, maxEndpoints: 10);
        Assert.Single(plan.Selected);
        Assert.StartsWith("same shape", plan.Entries.Single(e => !e.Selected).SkipReason);
    }

    [Fact]
    public void Scope_and_skip_paths_filter_before_the_cap()
    {
        var eps = new List<AttackSurfaceEndpoint>
        {
            Ep("https://app.test/api/search", query: "q"),
            Ep("https://app.test/admin/search", query: "q"),
            Ep("https://app.test/blog", query: "page"),
        };
        var plan = ActiveScanEndpointPlan.Build(eps, maxEndpoints: 10, includePaths: ["/api/*", "/admin/*"], excludePaths: ["/admin/*"]);
        Assert.Single(plan.Selected);
        Assert.Contains("/api/search", plan.Selected[0].Url);
        Assert.Equal(2, plan.Entries.Count(e => e.SkipReason?.StartsWith("outside scope") == true));
    }
}

public class ActiveScanDefaultsTests
{
    [Fact]
    public void Standard_default_sends_no_writes_and_no_guessed_paths()
    {
        var o = ActiveScanDefaults.ToAutoScanOptions(new ActiveScanOptions());
        Assert.False(o.IncludeXssStored || o.IncludeSstiStored || o.IncludeMassAssignment || o.IncludeBflaAdminProbe
                     || o.IncludePrototypePollution || o.IncludeFileUploadScan || o.IncludeJsonApiProbing
                     || o.IncludeIdorMutatingProbes);
        Assert.True(o.IdorReadOnlyProbes);
        Assert.False(o.AllowGenericScaffold || o.IncludeRestScaffold || o.AllowAutoRestScaffoldOnSparseSurface);
        Assert.True(o.IncludeSqli && o.IncludeXss && o.IncludeCsrf);
        Assert.Equal(180, o.MaxStepSeconds);
        Assert.Equal(1000, o.Gate!.MaxRequests);
        Assert.Equal(12, o.MaxEndpoints);
    }

    [Fact]
    public void Allow_writes_and_check_lists_are_applied()
    {
        var o = ActiveScanDefaults.ToAutoScanOptions(new ActiveScanOptions { AllowWrites = true, SkipChecks = ["csrf"] });
        Assert.True(o.IncludeXssStored && o.IncludeMassAssignment && o.IncludeJsonApiProbing);
        Assert.False(o.IncludeCsrf);

        var only = ActiveScanDefaults.ToAutoScanOptions(new ActiveScanOptions { OnlyChecks = ["sqli"] });
        Assert.True(only.IncludeSqli);
        Assert.False(only.IncludeXss || only.IncludeIdor || only.IncludeNosql);

        Assert.Throws<ArgumentException>(() =>
            ActiveScanDefaults.ToAutoScanOptions(new ActiveScanOptions { OnlyChecks = ["nope"] }));
    }
}

public class AutoScanBudgetCoverageTests
{
    [Fact]
    public void BudgetStop_ListsEveryUnrunCheck_AndMarksTheInterruptedOne()
    {
        var options = new AutoScanPipeline.AutoScanOptions();
        options.DisableAllScanners();
        options.IncludeIdor = options.IncludeCsrf = options.IncludeSsti = options.IncludeSqli = true;
        options.CurrentScanner = "csrf";
        var result = new AutoScanPipeline.AutoScanResult();
        result.ScannersRun.AddRange(["idor", "csrf"]);
        result.ScannersSkipped.Add("csrf (error)");
        result.Errors.Add("csrf: The operation was canceled.");

        AutoScanPipeline.NoteUnrunScanners(options, result);

        Assert.Contains("csrf (cut short by budget)", result.ScannersSkipped);
        Assert.Contains("ssti (budget)", result.ScannersSkipped);
        Assert.Contains("sqli (budget)", result.ScannersSkipped);
        Assert.DoesNotContain("csrf (error)", result.ScannersSkipped);
        Assert.DoesNotContain(result.ScannersSkipped, s => s.StartsWith("idor") || s.StartsWith("xss"));
        Assert.Empty(result.Errors);

        var report = ActiveScanReport.Build(result, details: false).Select(l => l.Text);
        Assert.Contains(report, l => l.Contains("NOT TESTED") && l.Contains("ssti") && l.Contains("csrf (partly)"));
    }
}

public class ActiveScanMemoryTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "trowser-asm-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
    }

    private static Finding F(string scanner, string endpoint, string verdict = "fail", string id = "")
    {
        var f = new Finding
        {
            Scanner = scanner, Title = "t " + scanner, Severity = "high", Endpoint = endpoint, Method = "GET", Verdict = verdict
        };
        f.Id = id == "" ? "as-" + scanner : id;
        return f;
    }

    private static AutoScanPipeline.AutoScanResult R(IEnumerable<Finding> findings, params string[] ran)
    {
        var r = new AutoScanPipeline.AutoScanResult();
        r.Findings.AddRange(findings);
        r.ScannersRun.AddRange(ran);
        return r;
    }

    [Fact]
    public void Second_run_reports_new_and_fixed()
    {
        var mem = new ActiveScanMemory(_dir);
        var first = mem.Record("app.test", R([F("sqli", "https://app.test/api/a?q=1")], "sqli", "xss"));
        Assert.Equal(0, first.PreviousRuns);
        Assert.Single(first.NewIds);

        var second = mem.Record("app.test", R([F("xss", "https://app.test/api/b?q=1")], "sqli", "xss"));
        Assert.Equal(1, second.PreviousRuns);
        Assert.Equal(["as-xss"], second.NewIds);
        Assert.Equal(["as-sqli"], second.Fixed.Select(e => e.Id));
    }

    [Fact]
    public void Fixed_needs_the_check_to_have_run_and_a_complete_scan()
    {
        var mem = new ActiveScanMemory(_dir);
        mem.Record("app.test", R([F("sqli", "https://app.test/api/a?q=1")], "sqli"));

        Assert.Empty(mem.Record("app.test", R([], "xss")).Fixed);
        var partial = R([], "sqli");
        partial.Partial = true;
        Assert.Empty(mem.Record("app.test", partial).Fixed);
        var untested = R([], "sqli");
        Assert.Empty(mem.Record("app.test", untested).Fixed);
        var complete = R([], "sqli");
        complete.EndpointsScanned = 2;
        Assert.Single(mem.Record("app.test", complete).Fixed);
    }

    [Fact]
    public void Accepted_findings_become_info_and_retest_plan_uses_open_ones()
    {
        var mem = new ActiveScanMemory(_dir);
        mem.Record("app.test", R([F("command-injection", "https://app.test/api/ping/{id}"), F("idor", "https://app.test/api/u/1", "lead")], "cmd-canary", "idor"));
        Assert.True(mem.Accept("app.test", "as-idor", "public by design"));
        Assert.False(mem.Accept("app.test", "as-missing"));

        var plan = mem.RetestPlan("app.test");
        Assert.NotNull(plan);
        Assert.Equal(["cmd"], plan!.Value.Checks);
        Assert.Equal(["/api/ping/*"], plan.Value.Paths);

        var again = R([F("idor", "https://app.test/api/u/1", "lead")], "idor");
        var since = mem.Record("app.test", again);
        Assert.Equal(["as-idor"], since.AcceptedIds);
        Assert.Equal(ActiveScanPolicy.VerdictInfo, again.Findings[0].Verdict);
    }

    [Fact]
    public void Check_names_map_from_scanner_names()
    {
        Assert.Equal("cmd", ActiveScanDefaults.CheckForScanner("cmd-canary"));
        Assert.Equal("sqli-login", ActiveScanDefaults.CheckForScanner("sqli-login-sweep"));
        Assert.Equal("jwt", ActiveScanDefaults.CheckForScanner("jwt-acceptance-sweep"));
        Assert.Null(ActiveScanDefaults.CheckForScanner("correlation"));
    }
}

public class ActiveScanExtraCheckTests
{
    private static Finding F(string scanner, string title, string severity = "high") =>
        new() { Scanner = scanner, Title = title, Severity = severity, Endpoint = "https://app.test/api/me", Method = "GET" };

    [Fact]
    public void Random_expression_confirms_ssti_and_crlf_fails()
    {
        var ssti = F("ssti", "SSTI (random-expression confirmed) via 'name'");
        var crlf = F("crlf", "CRLF injection in parameter 'next'", "medium");
        ActiveScanPolicy.Classify(ssti);
        ActiveScanPolicy.Classify(crlf);
        Assert.Equal(SecurityConfidence.Confirmed, ssti.Confidence);
        Assert.Equal(ActiveScanPolicy.VerdictFail, ssti.Verdict);
        Assert.Equal(ActiveScanPolicy.VerdictFail, crlf.Verdict);
    }

    [Fact]
    public void Auth_enforcement_is_a_lead_not_a_fail()
    {
        var f = F("auth-enforcement", "Private-looking response is served without credentials");
        ActiveScanPolicy.Classify(f);
        Assert.Equal(ActiveScanPolicy.VerdictLead, f.Verdict);
    }

    [Fact]
    public void New_checks_are_default_on_and_nameable()
    {
        Assert.Contains("auth-enforcement", ActiveScanDefaults.DefaultChecks("quick", false));
        Assert.DoesNotContain("crlf", ActiveScanDefaults.DefaultChecks("quick", false));
        Assert.Contains("crlf", ActiveScanDefaults.DefaultChecks("standard", false));
        Assert.Contains("host-header", ActiveScanDefaults.DefaultChecks("standard", false));
        Assert.Equal("host-header", ActiveScanDefaults.CheckForScanner("host-header"));
    }

    [Fact]
    public void WithParam_replaces_only_the_named_value()
    {
        var url = ActiveScanExtraChecks.WithParam("https://app.test/go?next=%2Fhome&a=1", "next", "x%0d%0aH:%201");
        Assert.Equal("https://app.test/go?next=x%0d%0aH:%201&a=1", url);
    }

    [Fact]
    public void SameBody_ignores_surrounding_whitespace_but_not_empty()
    {
        Assert.True(ActiveScanExtraChecks.SameBody("{\"a\":1}\n", " {\"a\":1}"));
        Assert.False(ActiveScanExtraChecks.SameBody("", ""));
        Assert.False(ActiveScanExtraChecks.SameBody("{\"a\":1}", "{\"a\":2}"));
    }
}

public class ActiveScanFollowUpTests
{
    [Fact]
    public void Xss_with_browser_proof_is_confirmed_even_in_text_context()
    {
        var f = new Finding
        {
            Scanner = "xss", Severity = "high", Title = "Reflected XSS via 'q' (html-text)",
            Endpoint = "https://app.test/a?q=1", Method = "GET",
            Detail = "Payload: <script>alert(1)</script>. HTTP 200. " + ActiveScanPolicy.BrowserProofMarker
        };
        ActiveScanPolicy.Apply([f]);
        Assert.Equal(ActiveScanPolicy.VerdictFail, f.Verdict);
    }

    [Fact]
    public void DropOtherHosts_removes_findings_from_unrelated_hosts()
    {
        var options = new AutoScanPipeline.AutoScanOptions { Host = "www.saucedemo.com" };
        var result = new AutoScanPipeline.AutoScanResult();
        result.Findings.Add(new Finding { Scanner = "csrf", Endpoint = "https://zero.webappsecurity.com/sendFeedback.html" });
        result.Findings.Add(new Finding { Scanner = "csrf", Endpoint = "https://www.saucedemo.com/login" });

        AutoScanPipeline.DropOtherHosts(options, result);

        Assert.Single(result.Findings);
        Assert.Contains("saucedemo", result.Findings[0].Endpoint);
    }

    [Theory]
    [InlineData("/abc123/newsnippet2", false)]
    [InlineData("/news/items", false)]
    [InlineData("/ws", true)]
    [InlineData("/socket.io/", true)]
    [InlineData("/app/__webpack_hmr", true)]
    public void Noise_filter_matches_whole_segments_not_substrings(string path, bool noise) =>
        Assert.Equal(noise, AutoScanPipeline.IsNoiseEndpoint(new AttackSurfaceEndpoint { Url = "https://a.test" + path, UrlTemplate = path }));

    [Theory]
    [InlineData("https://app.test/?q=trwR_985710347b", false)]
    [InlineData("https://open-redirect-probe.trowser.test/x", true)]
    public void Dom_open_redirect_needs_the_page_to_land_on_the_probe_host(string documentUrl, bool expected) =>
        Assert.Equal(expected, OpenRedirectClientDomProbe.LandedOnProbeHost(new InputTraceResult { DocumentUrl = documentUrl }));

    [Fact]
    public void Verdict_is_not_tested_when_no_endpoint_was_reached()
    {
        var empty = new AutoScanPipeline.AutoScanResult();
        Assert.StartsWith("NOT TESTED", ActiveScanReport.Verdict(empty));

        var tested = new AutoScanPipeline.AutoScanResult { EndpointsScanned = 3 };
        Assert.StartsWith("PASS", ActiveScanReport.Verdict(tested));
    }

    [Fact]
    public void Probe_gate_counts_distinct_endpoints_not_requests()
    {
        var gate = new ProbeGate(new ProbeGateOptions { MaxRequests = 50 });
        gate.Admit("GET", "https://a.test/x?q=1", 5000);
        gate.Admit("GET", "https://a.test/x?q=2", 5000);
        gate.Admit("GET", "https://a.test/y", 5000);
        var s = gate.Snapshot();
        Assert.Equal(3, s.Requests);
        Assert.Equal(2, s.EndpointsTested);
    }

    [Fact]
    public void Union_ladder_without_database_evidence_is_only_suspected()
    {
        var row = new HttpSecurityProbes.SqliScanRow {         Payload = "' UNION SELECT NULL,NULL--" };
                var (severity, prefix) = AutoScanPipeline.ResolveSqliSeverityForType("union-based", row);
                Assert.Equal("medium", severity);
                Assert.Equal("Suspected ", prefix);
            }

            [Theory]
            [InlineData("https://probe.test/", false)]
    [InlineData("//probe.test/", false)]
    [InlineData("javascript:alert(1)", true)]
    [InlineData("https://example.com%00https://probe.test/", true)]
    [InlineData("///probe.test/", true)]
    public void Open_redirect_bypass_payloads_are_held_back_until_a_plain_probe_is_filtered(string payload, bool bypassOnly) =>
        Assert.Equal(bypassOnly, RedirectParamDiscovery.IsBypassOnlyPayload(payload));
}