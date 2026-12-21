using Trowser.Security;
using Trowser.Security.ActiveScan;
using Trowser.Security.Probing;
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
        var union = F("sqli", "SQL injection (union-based) via 'q'", endpoint: "https://app.test/api/users/123/orders?q=1");
        Assert.NotEqual(ActiveScanPolicy.Fingerprint(a), ActiveScanPolicy.Fingerprint(union));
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
    public void Fingerprint_is_remembered_per_host()
    {
        var mem = new ActiveScanMemory(_dir);
        Assert.Null(mem.LoadProfile("app.test"));
        var tech = new TechProfile();
        tech.AddDatabase("mysql");
        tech.SetOs(TechProfile.Unix);
        tech.AddTemplate("jinja2");
        tech.SetWaf("cloudflare");
        tech.RecordTechnique("sqli", "error");
        var r = R([]);
        r.Tech = tech;
        mem.Record("app.test", r);

        var loaded = new ActiveScanMemory(_dir).LoadProfile("APP.test");
        Assert.NotNull(loaded);
        Assert.Equal(["mysql"], loaded!.Databases);
        Assert.Equal(TechProfile.Unix, loaded.Os);
        Assert.Equal(["jinja2"], loaded.Templates);
        Assert.Equal("cloudflare", loaded.Waf);
        Assert.Contains("sqli:error", loaded.Techniques);

        // A run without a fingerprint keeps the remembered one.
        mem.Record("app.test", R([]));
        Assert.Equal("cloudflare", mem.LoadProfile("app.test")!.Waf);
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
    public void Trigger_gated_checks_run_from_standard_and_are_selectable()
    {
        Assert.DoesNotContain("graphql", ActiveScanDefaults.DefaultChecks("quick", false));
        Assert.Contains("graphql", ActiveScanDefaults.DefaultChecks("standard", false));
        Assert.DoesNotContain("http-methods", ActiveScanDefaults.DefaultChecks("standard", false));
        Assert.Contains("http-methods", ActiveScanDefaults.DefaultChecks("thorough", false));
        Assert.DoesNotContain("missing-parameter", ActiveScanDefaults.DefaultChecks("thorough", false));
        Assert.DoesNotContain("swaggering", ActiveScanDefaults.DefaultChecks("standard", true));
        Assert.Contains("missing-parameter", ActiveScanDefaults.DefaultChecks("thorough", true));
        Assert.Contains("swaggering", ActiveScanDefaults.DefaultChecks("thorough", true));

        var o = ActiveScanDefaults.ToAutoScanOptions(new ActiveScanOptions { OnlyChecks = ["cors", "sse"] });
        Assert.Equal(["cors", "sse"], o.IntakeChecks.Order().ToArray());
        var skipped = ActiveScanDefaults.ToAutoScanOptions(new ActiveScanOptions { SkipChecks = ["graphql"] });
        Assert.DoesNotContain("graphql", skipped.IntakeChecks);
        Assert.Contains("websocket", skipped.IntakeChecks);
    }

    [Fact]
    public void Report_lists_checks_whose_trigger_was_not_seen()
    {
        var r = new Trowser.Security.AutoScanPipeline.AutoScanResult();
        r.Triggers.Add(new ActiveScanTrigger { Check = "graphql", Signal = "a /graphql URL", Fired = false });
        var text = string.Join("\n", ActiveScanReport.Build(r).Select(l => l.Text));
        Assert.Contains("graphql (needs a /graphql URL)", text);
    }

    [Fact]
    public void WithParam_replaces_only_the_named_value()
    {
        var url = ActiveScanExtraChecks.WithParam("https://app.test/go?next=%2Fhome&a=1", "next", "x%0d%0aH:%201");
        Assert.Equal("https://app.test/go?next=x%0d%0aH:%201&a=1", url);
    }

    [Fact]
    public void Collaborator_url_needs_canary_placeholder_and_http_scheme()
    {
        Assert.Null(Trowser.Security.AutoScanPipeline.ValidateCollaboratorUrl(" "));
        Assert.Equal("https://{canary}.oast.example",
            Trowser.Security.AutoScanPipeline.ValidateCollaboratorUrl("https://{canary}.oast.example"));
        Assert.Throws<ArgumentException>(() => Trowser.Security.AutoScanPipeline.ValidateCollaboratorUrl("https://oast.example/x"));
        Assert.Throws<ArgumentException>(() => Trowser.Security.AutoScanPipeline.ValidateCollaboratorUrl("ftp://{canary}.oast.example"));

        var a = Trowser.Security.AutoScanPipeline.NewOobCanary();
        Assert.NotEqual(a, Trowser.Security.AutoScanPipeline.NewOobCanary());
        Assert.Matches("^[a-z][a-z0-9]{12}$", a);
        Assert.Equal($"https://oob.example/{a}", Trowser.Security.AutoScanPipeline.CollaboratorUrlFor("https://oob.example/{canary}", a));
    }

    [Fact]
    public void Crlf_form_posts_skip_secret_forms_and_splice_encoded_values()
    {
        Trowser.Automation.NetworkEntry Post(string url, string body) => new()
        {
            Url = url, Method = "POST", StatusCode = 302, RequestBody = body, ResourceType = "Document",
            RequestHeaders = new Dictionary<string, string> { ["Content-Type"] = "application/x-www-form-urlencoded" }
        };
        var entries = new[]
        {
            Post("https://app.test/login", "user=a&password=b"),
            Post("https://app.test/shipping", "shipping+name=a&return=%2Fcart&csrf_token=x")
        };
        var posts = ActiveScanExtraChecks.CandidateFormPosts(entries, "app.test", [], []);
        Assert.Equal("https://app.test/shipping", Assert.Single(posts).Url);
        Assert.Equal(["shipping name", "return"], ActiveScanExtraChecks.FormFieldNames(posts[0].RequestBody!));
        Assert.Equal("shipping+name=a&return=x%0d%0aH:%201&csrf_token=x",
            ActiveScanExtraChecks.WithFormField(posts[0].RequestBody!, "return", "x%0d%0aH:%201"));
    }

    [Fact]
    public void SameResponse_ignores_timestamps_but_not_empty_or_shape()
    {
        Assert.True(ActiveScanExtraChecks.SameResponse(200, "application/json", "{\"a\":1,\"t\":\"2024-01-01T10:00:00Z\"}",
            200, "application/json", "{\"a\":1,\"t\":\"2025-06-02T11:30:05Z\"}"));
        Assert.False(ActiveScanExtraChecks.SameResponse(200, "application/json", "", 200, "application/json", ""));
        Assert.False(ActiveScanExtraChecks.SameResponse(200, "application/json", "{\"a\":1}",
            200, "application/json", "{\"b\":[1,2],\"c\":\"long text here\"}"));
    }

    [Fact]
    public void ParseFetchJsonFull_reads_content_type_header()
    {
        var r = HttpSecurityProbes.ParseFetchJsonFull("{\"status\":200,\"headers\":{\"Content-Type\":\"application/json\"},\"body\":\"{}\"}");
        Assert.Equal("application/json", r.ContentType);
    }

    [Fact]
    public void XssProofFormFields_only_for_form_encoded_bodies()
    {
        var fields = AutoScanPipeline.XssProofFormFields(null, "a=1&q=%C2%A7xss%C2%A7".Replace("%C2%A7", "\u00A7"), "<b>x</b>");
        Assert.NotNull(fields);
        Assert.Equal("<b>x</b>", fields!.Single(f => f.Key == "q").Value);
        Assert.Equal("1", fields.Single(f => f.Key == "a").Value);
        Assert.Null(AutoScanPipeline.XssProofFormFields(
            new Dictionary<string, string> { ["Content-Type"] = "application/json" }, "{\"q\":\"\u00A7xss\u00A7\"}", "x"));
    }

    [Fact]
    public void Csti_random_arithmetic_needs_the_product_not_49()
    {
        var (payload, token) = CstiDomOracle.RandomArithmetic(new Random(5));
        Assert.DoesNotContain(token, payload);
        var baseline = new CstiDomOracle.DomSnapshot { VisibleText = "Items: 49, price 1,234.50" };
        Assert.True(CstiDomOracle.DetectToken(baseline, new CstiDomOracle.DomSnapshot { VisibleText = "Hello " + token }, token));
        Assert.False(CstiDomOracle.DetectToken(baseline, new CstiDomOracle.DomSnapshot { VisibleText = "Hello 49 " + payload }, token));
    }

    [Fact]
    public async Task Nosql_pair_replay_drops_flaky_differences()
    {
        static LoginInjectionHelpers.LoginProbeResponse R(string body) => new() { Status = 200, Body = body };
        var list = "<ul>" + string.Concat(Enumerable.Repeat("<li>user row</li>", 6)) + "</ul>";
        var none = "<p>No results found for this search.</p>";

        // Real injection: the true payload always lists rows, the false one never does.
        var real = await NosqlScanProbe.PairReplayHoldsAsync(
            v => Task.FromResult(R(v == "T" ? list : none)), R(none), R(none), R(list), "F", "T");
        Assert.True(real);

        // Flaky backend: the first pair differed by chance; on replay both sides return the same page.
        var flaky = await NosqlScanProbe.PairReplayHoldsAsync(
            _ => Task.FromResult(R(none)), R(none), R(none), R(list), "F", "T");
        Assert.False(flaky);
    }

    [Fact]
    public async Task SqliOrderBy_verifies_sql_sort_but_not_parseint_or_strict_validation()
    {
        var page = "<ul>" + string.Concat(Enumerable.Repeat("<li>product row</li>", 8)) + "</ul>";
        ResponseModel Sql(string v)
        {
            var m = System.Text.RegularExpressions.Regex.Match(v, @"^1 ORDER BY (\d+)$");
            if (v == "1" || (m.Success && int.Parse(m.Groups[1].Value) <= 3))
                return ResponseModel.Build(200, "text/html", page);
            return ResponseModel.Build(500, "text/html", "<p>Unknown column in order clause</p>");
        }
        var sql = await SqliDifferentialProbe.RunOrderByAsync((v, _) => Task.FromResult(Sql(v)), "1", default, new Random(3));
        Assert.Equal("order-by", sql.Hit?.Mechanism);

        // parseInt: every suffix is ignored, so the huge ORDER BY looks like the baseline.
        var parseInt = await SqliDifferentialProbe.RunOrderByAsync(
            (_, _) => Task.FromResult(ResponseModel.Build(200, "text/html", page)), "1", default, new Random(3));
        Assert.Null(parseInt.Hit);

        // Strict validation: any suffix is rejected, so ORDER BY 1 differs from the baseline too.
        var strict = await SqliDifferentialProbe.RunOrderByAsync((v, _) => Task.FromResult(v == "1"
            ? ResponseModel.Build(200, "text/html", page)
            : ResponseModel.Build(400, "text/html", "<p>bad id</p>")), "1", default, new Random(3));
        Assert.Null(strict.Hit);
    }

    [Fact]
    public void Verified_finding_is_confirmed_and_projected_why()
    {
        var f = new AutoScanPipeline.AutoScanFinding
        {
            Scanner = "sqli", Severity = "high", Endpoint = "https://app.test/p?id=1", Method = "GET",
            Title = "SQL injection (error-based) via 'id'", Detail = "x",
            Verified = true, Verification = "ORDER BY check held."
        };
        var (confidence, _, why) = ActiveScanPolicy.Judge(f, null);
        Assert.Equal("confirmed", confidence);
        Assert.Contains("ORDER BY", why);
    }

    [Fact]
    public async Task SqliDifferential_confirms_expression_on_numeric_lookup()
    {
        var o = await SqliDifferentialProbe.RunAsync(
            (v, _) => Task.FromResult(FakeLookup(v, evaluates: true)), "1", "2", default, new Random(7));
        Assert.Equal("expression-based", o.Hit?.Mechanism);
    }

    [Fact]
    public async Task SqliDifferential_ignores_hardened_and_inert_parameters()
    {
        // Hardened: the value is a literal id, so arithmetic finds no record (same not-found page for all).
        var hardened = await SqliDifferentialProbe.RunAsync(
            (v, _) => Task.FromResult(FakeLookup(v, evaluates: false)), "1", "2", default, new Random(7));
        Assert.Null(hardened.Hit);

        var inert = await SqliDifferentialProbe.RunAsync(
            (_, _) => Task.FromResult(ResponseModel.Build(200, "text/html", "<p>same page</p>")), "1", "2", default, new Random(7));
        Assert.Null(inert.Hit);
    }

    [Fact]
    public async Task SqliDifferential_confirms_random_boolean_without_arithmetic()
    {
        var o = await SqliDifferentialProbe.RunAsync((v, _) =>
        {
            var m = System.Text.RegularExpressions.Regex.Match(v, @"^(\d+) AND (\d+)=(\d+)$");
            if (m.Success && m.Groups[2].Value != m.Groups[3].Value)
                return Task.FromResult(ResponseModel.Build(200, "text/html", "<p>no rows</p>"));
            var id = m.Success ? m.Groups[1].Value : v;
            return Task.FromResult(id == "1" || id == "2"
                ? ResponseModel.Build(200, "text/html", $"<ul><li>row {id}</li><li>another row for {id}</li><li>third {id} record</li>{string.Concat(Enumerable.Repeat("<li>extra entry</li>", int.Parse(id) * 3))}</ul>")
                : ResponseModel.Build(404, "text/html", "<p>not found</p>"));
        }, "1", "2", default, new Random(7));
        Assert.Equal("random-boolean", o.Hit?.Mechanism);
    }

    private static ResponseModel FakeLookup(string value, bool evaluates)
    {
        var id = value;
        if (evaluates && value.Contains('-'))
        {
            var p = value.Split('-');
            id = (int.Parse(p[0]) - int.Parse(p[1])).ToString();
        }

        return id is "1" or "2"
            ? ResponseModel.Build(200, "text/html", $"<ul><li>item {id}</li><li>details for {id}</li><li>more text {id}</li>{string.Concat(Enumerable.Repeat("<li>extra entry</li>", int.Parse(id) * 3))}</ul>")
            : ResponseModel.Build(404, "text/html", "<p>not found</p>");
    }

    [Fact]
    public void SstiRandomProbe_matches_only_delimited_product()
    {
        var p = SstiRandomProbe.Create(SstiRandomProbe.Formats[0]);
        var product = (p.A * p.B).ToString();
        Assert.False(SstiRandomProbe.Evaluated(p, "", "echo " + p.Payload));
        Assert.True(SstiRandomProbe.Evaluated(p, "", p.Open + product + p.Close));
        Assert.False(SstiRandomProbe.Evaluated(p, p.Open + product + p.Close, p.Open + product + p.Close));
    }

    [Fact]
    public void ResponseModel_oracle_detects_status_and_ignores_reflection()
    {
        var a = ResponseModel.Build(200, "text/html", "<p>hello zzz</p>", "zzz");
        var b = ResponseModel.Build(200, "text/html", "<p>hello zzz</p>", "zzz");
        Assert.False(ProbeOracle.Compare(a, b).Differs);
        Assert.True(ProbeOracle.Compare(a, ResponseModel.Build(404, "text/html", "<p>hello zzz</p>", "zzz")).Differs);
    }
}

public class TimingEngineTests
{
    [Fact]
    public async Task Sleeping_parameter_tracks_requested_delay()
    {
        var jitter = new Random(5);
        var calls = 0;
        var v = await TimingEngine.DelayDependenceAsync((s, _) =>
        {
            calls++;
            return Task.FromResult(0.15 + s + jitter.NextDouble() * 0.1);
        });
        Assert.True(v.Dependent, v.Why);
        Assert.InRange(calls, 4, 6);
        Assert.InRange(v.Slope, 0.8, 1.2);
    }

    [Fact]
    public async Task Fast_parameter_is_refuted_by_first_request()
    {
        var calls = 0;
        var v = await TimingEngine.DelayDependenceAsync((_, _) =>
        {
            calls++;
            return Task.FromResult(0.2);
        });
        Assert.False(v.Dependent);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Uniformly_slow_server_is_refuted()
    {
        // Every response takes 7 s whatever is asked: always above the requested delay, but no dependence.
        var v = await TimingEngine.DelayDependenceAsync((_, _) => Task.FromResult(7.0));
        Assert.False(v.Dependent);
        Assert.True(v.Requests <= 6);
    }

    [Fact]
    public async Task Fixed_slowdown_that_ignores_the_number_is_refuted()
    {
        // A WAF tarpit adds 5 s to any payload: the slope is near 0, not 1.
        var noise = new Random(9);
        var v = await TimingEngine.DelayDependenceAsync((_, _) => Task.FromResult(6.0 + noise.NextDouble() * 0.05));
        Assert.False(v.Dependent);
    }

    [Fact]
    public async Task Consistent_slowdown_needs_every_attack_slower_than_every_control()
    {
        var attacks = new Queue<double>([4.0, 4.2]);
        var controls = new Queue<double>([0.2, 0.3]);
        var ok = await TimingEngine.ConsistentSlowdownAsync(
            _ => Task.FromResult(controls.Dequeue()), _ => Task.FromResult(attacks.Dequeue()), 3.0);
        Assert.True(ok.Dependent);
        Assert.Equal(4, ok.Requests);

        var spike = new Queue<double>([4.0, 0.3]);
        var calm = new Queue<double>([0.2, 0.2]);
        var once = await TimingEngine.ConsistentSlowdownAsync(
            _ => Task.FromResult(calm.Dequeue()), _ => Task.FromResult(spike.Dequeue()), 3.0);
        Assert.False(once.Dependent);
    }

    [Fact]
    public async Task Time_based_sqli_finds_the_sleeping_dbms_family_only()
    {
        // Postgres pg_sleep is honoured; every other family returns at once.
        Task<double> Pg(string v, CancellationToken _)
        {
            var m = System.Text.RegularExpressions.Regex.Match(v, @"pg_sleep\((\d+)\)");
            return Task.FromResult(0.1 + (m.Success ? int.Parse(m.Groups[1].Value) : 0));
        }
        var hit = await SqliDifferentialProbe.RunTimeBasedAsync(Pg, "shirt", 5, null, default);
        Assert.NotNull(hit.Hit);
        Assert.Contains("postgres", hit.Hit!.Detail);
        Assert.Equal("time-based", hit.Hit.Mechanism);

        var none = await SqliDifferentialProbe.RunTimeBasedAsync((_, _) => Task.FromResult(0.1), "shirt", 5, null, default);
        Assert.Null(none.Hit);
        Assert.Equal(SqliDifferentialProbe.SleepFamilies.Length, none.Requests);
    }

    [Fact]
    public void Applicability_and_high_delay_fit_the_timeout()
    {
        Assert.False(TimingEngine.Applicable(2.5, false, out _));
        Assert.False(TimingEngine.Applicable(0.2, true, out _));
        Assert.True(TimingEngine.Applicable(0.2, false, out _));
        Assert.Equal(6, TimingEngine.HighSecondsFor(15000));
        Assert.Equal(3, TimingEngine.HighSecondsFor(5000));
        Assert.Equal(0, TimingEngine.HighSecondsFor(4000));
    }

    [Fact]
    public void Gate_keeps_requested_timeout_for_timing_probes()
    {
        var gate = new ProbeGate(new ProbeGateOptions { AdaptiveTimeouts = true, MinTimeoutMs = 500 });
        for (var i = 0; i < 6; i++)
        {
            gate.Admit("GET", "https://trowser-regression.test/a", 15000);
            gate.Observe("GET", "https://trowser-regression.test/a", 200, 100, null);
        }
        Assert.True(gate.Admit("GET", "https://trowser-regression.test/a", 15000).TimeoutMs < 15000);
        Assert.Equal(15000, gate.Admit("GET", "https://trowser-regression.test/a", 15000, timingProbe: true).TimeoutMs);
    }
}

public class InsertionPointTests
{
    [Fact]
    public void Json_leaves_include_nested_and_numeric_fields_strings_first()
    {
        var leaves = JsonInsertionPoints.Enumerate("""{"id":42,"filter":{"q":"shirt","page":{"size":20}},"tags":[{"name":"red"}],"ok":true}""");
        Assert.Equal(["filter.q", "tags[0].name", "id", "filter.page.size"], leaves.Select(l => l.Path));
        Assert.Equal("42", leaves.Single(l => l.Path == "id").Value);
        Assert.True(leaves.Single(l => l.Path == "id").Numeric);
    }

    [Fact]
    public void Json_marker_replaces_exactly_one_leaf()
    {
        const string body = """{"id":42,"filter":{"q":"shirt"},"tags":[{"name":"red"},{"name":"blue"}]}""";
        Assert.Equal("""{"id":"§sqli§","filter":{"q":"shirt"},"tags":[{"name":"red"},{"name":"blue"}]}""",
            JsonInsertionPoints.WithMarker(body, "id"));
        Assert.Equal("""{"id":42,"filter":{"q":"§sqli§"},"tags":[{"name":"red"},{"name":"blue"}]}""",
            JsonInsertionPoints.WithMarker(body, "filter.q"));
        Assert.Equal("""{"id":42,"filter":{"q":"shirt"},"tags":[{"name":"§sqli§"},{"name":"blue"}]}""",
            JsonInsertionPoints.WithMarker(body, "tags[0].name"));
        Assert.Null(JsonInsertionPoints.WithMarker(body, "filter.missing"));
        Assert.Null(JsonInsertionPoints.WithMarker(body, "filter"));
    }

    [Fact]
    public void Path_segments_with_ids_become_templates()
    {
        var segs = PathInsertionPoints.Enumerate("https://trowser-regression.test/api/orders/42/items/3f2504e0-4f89-11d3-9a0c-0305e82c3301?x=1");
        Assert.Equal(2, segs.Count);
        Assert.Equal("orders/{id}", segs[0].Name);
        Assert.Equal("42", segs[0].Value);
        Assert.Equal("https://trowser-regression.test/api/orders/§sqli§/items/3f2504e0-4f89-11d3-9a0c-0305e82c3301?x=1", segs[0].UrlTemplate);
        Assert.Equal("items/{id}", segs[1].Name);
        Assert.Empty(PathInsertionPoints.Enumerate("https://trowser-regression.test/api/v2/products"));
    }

    [Fact]
    public void Classifier_uses_the_leaf_name()
    {
        Assert.Equal("q", InsertionPoint.LeafName("filter.q"));
        Assert.Equal("id", InsertionPoint.LeafName("orders/{id}"));
        Assert.Equal("name", InsertionPoint.LeafName("tags[0].name"));
        Assert.Equal(InjectionParamClassifier.Classify("q"), InjectionParamClassifier.Classify("filter.q"));
        Assert.Equal(InjectionParamClassifier.Classify("id"), InjectionParamClassifier.Classify("orders/{id}"));
        Assert.Equal(ValueShape.Integer, InsertionPoint.ShapeOf("42"));
        Assert.Equal(ValueShape.Guid, InsertionPoint.ShapeOf("3f2504e0-4f89-11d3-9a0c-0305e82c3301"));
        Assert.Equal(ValueShape.Free, InsertionPoint.ShapeOf("shirt"));
    }
}

public class RoutingProbeTests
{
    private const string Token = "ab12cd34";

    private static RoutingProbe.Result Route(int baseStatus, string baseBody, int status, string body) =>
        RoutingProbe.Analyze(Token, (baseStatus, "text/html", baseBody), (status, "text/html", body));

    [Fact]
    public void Reflected_canary_routes_to_xss_and_ssti()
    {
        var r = Route(200, "<p>results for shirt</p>", 200, "<p>results for trowserab12cd34&#39;&quot;</p>");
        Assert.True(r.Reflected);
        Assert.True(RoutingProbe.WorthXss(r, out _));
        Assert.True(RoutingProbe.WorthSsti(r, out _));
    }

    [Fact]
    public void Inert_parameter_skips_xss_and_ssti()
    {
        var r = Route(200, "<ul><li>a</li><li>b</li></ul>", 200, "<ul><li>a</li><li>b</li></ul>");
        Assert.False(r.Reflected);
        Assert.False(r.Changed);
        Assert.False(RoutingProbe.WorthXss(r, out var why));
        Assert.Contains("not reflected", why);
        Assert.False(RoutingProbe.WorthSsti(r, out _));
    }

    [Fact]
    public void Status_change_or_template_error_keeps_the_checks()
    {
        var rejected = Route(200, "<p>ok</p>", 400, "<p>bad request</p>");
        Assert.True(RoutingProbe.WorthXss(rejected, out _));
        Assert.True(RoutingProbe.WorthSsti(rejected, out _));

        var template = Route(200, "<p>ok</p>", 200, "<p>jinja2.exceptions.TemplateSyntaxError: unexpected '}'</p>");
        Assert.Contains("template", template.ErrorFamilies);
        Assert.True(RoutingProbe.WorthSsti(template, out _));
        Assert.False(RoutingProbe.WorthXss(template, out _));
    }

    [Fact]
    public void Canary_carries_token_and_metacharacters()
    {
        var c = RoutingProbe.Canary(Token);
        Assert.StartsWith("trowser" + Token, c);
        foreach (var ch in "'\"`<>{}$%\\()|;")
            Assert.Contains(ch, c);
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
    [InlineData("/cdn-cgi/challenge-platform/h/g/cmg/1", true)]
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
    public void Report_lists_per_check_request_time_and_findings()
    {
        var r = new AutoScanPipeline.AutoScanResult
        {
            EndpointsScanned = 2,
            ScanDepth = "quick",
            ElapsedMs = 5000,
            ScannersRun = ["sqli", "cmd-canary"],
            ScannerCosts =
            [
                new AutoScanPipeline.ScannerCost { Scanner = "sqli", ElapsedMs = 1200, Requests = 18 },
                new AutoScanPipeline.ScannerCost { Scanner = "cmd-canary", ElapsedMs = 400, Requests = 6 },
                new AutoScanPipeline.ScannerCost { Scanner = "sqli", ElapsedMs = 300, Requests = 2 },
                new AutoScanPipeline.ScannerCost { Scanner = "nextjs-rsc-scan", ElapsedMs = 90, Requests = 25 },
            ],
            Findings =
            [
                new AutoScanPipeline.AutoScanFinding { Scanner = "sqli", Title = "a" },
                new AutoScanPipeline.AutoScanFinding { Scanner = "command-injection", Title = "b" },
                new AutoScanPipeline.AutoScanFinding { Scanner = "sqli", Title = "c" },
            ],
            Fingerprint = "mysql; WAF: cloudflare (from previous run)"
        };

        var spend = ActiveScanCheckCosts.PerCheck(r);
        Assert.Equal(["nextjs-rsc", "sqli", "cmd"], spend.Select(s => s.Check));
        var sqli = spend.Single(s => s.Check == "sqli");
        Assert.Equal((20, 1500, 2), (sqli.Requests!.Value, sqli.ElapsedMs, sqli.Findings));
        Assert.Equal(1, spend.Single(s => s.Check == "cmd").Findings);
        Assert.True(spend.Single(s => s.Check == "nextjs-rsc").OverWorst);
        Assert.False(sqli.OverWorst);

        var lines = ActiveScanReport.Build(r).ToList();
        Assert.Contains(lines, l => l.Text == "Fingerprint: mysql; WAF: cloudflare (from previous run)");
        Assert.Contains(lines, l => System.Text.RegularExpressions.Regex.IsMatch(l.Text, @"^\s+sqli\s+20\s+1500\s+2\s+150/600$"));
        Assert.Contains(lines, l => l.Text.Contains("nextjs-rsc") && l.Text.EndsWith("over worst case") && l.Kind == ActiveScanLineKind.Lead);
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
public class SqliPayloadTailoringTests
{
    [Fact]
    public void Detected_database_goes_first_and_other_families_keep_one_payload()
    {
        string[] payloads =
        [
            "1' AND SLEEP(2)--", "1' AND extractvalue(1,1)--", "1; SELECT pg_sleep(2)--", "1' AND pg_sleep(2)--",
            "1'; WAITFOR DELAY '0:0:2'--", "1) WAITFOR DELAY '0:0:2'--", "1 AND 1=1--"
        ];
        var ordered = HttpSecurityProbes.OrderSqliPayloadsByDbms(payloads, ["postgres"]);

        Assert.Equal(["1; SELECT pg_sleep(2)--", "1' AND pg_sleep(2)--", "1 AND 1=1--"], ordered.Take(3));
        Assert.Single(ordered, p => HttpSecurityProbes.SqliPayloadDbms(p) == "mysql");
        Assert.Single(ordered, p => HttpSecurityProbes.SqliPayloadDbms(p) == "mssql");
    }

    [Fact]
    public void Unknown_database_keeps_every_payload_in_order()
    {
        string[] payloads = ["1' AND SLEEP(2)--", "1 AND 1=1--", "1'; WAITFOR DELAY '0:0:2'--"];
        Assert.Equal(payloads, HttpSecurityProbes.OrderSqliPayloadsByDbms(payloads, []));
    }

    [Theory]
    [InlineData("1' AND updatexml(1,concat(0x7e,1),1)--", "mysql")]
    [InlineData("admin' #", "mysql")]
    [InlineData("' AND 1=CONVERT(int,(SELECT @@version))--", "mssql")]
    [InlineData("1' AND pg_sleep(2)--", "postgres")]
    [InlineData("' OR '1'='1'--", null)]
    public void Payload_family_is_read_from_its_syntax(string payload, string? family) =>
        Assert.Equal(family, HttpSecurityProbes.SqliPayloadDbms(payload));

    [Fact]
    public void Profile_merge_keeps_this_runs_evidence_first()
    {
        var now = new TechProfile();
        now.AddDatabase("mysql");
        var previous = new TechProfile();
        previous.AddDatabase("postgresql");
        previous.AddTemplate("Jinja2");
        previous.RecordTechnique("sqli", "error-based");

        now.MergeFrom(previous);

        Assert.Equal(["mysql", "postgres"], now.Databases);
        Assert.Equal(["jinja2"], now.Templates);
        Assert.Contains("sqli:error-based", now.Techniques);
    }
}

public class LdapProbeShapeTests
{
    [Fact]
    public void InferShape_json_finds_email_and_password_fields_and_keeps_extras()
    {
        var s = LdapScanProbe.InferShape("{\"email\":\"a@b.c\",\"pwd\":\"x\",\"tenant\":\"t1\"}", "application/json");
        Assert.Equal("email", s.UserField);
        Assert.Equal("pwd", s.PassField);
        Assert.False(s.Form);
        Assert.Equal("t1", s.Extra["tenant"]);
    }

    [Fact]
    public void InferShape_form_body()
    {
        var s = LdapScanProbe.InferShape("login=bob&password=p%40ss&csrf=abc", "application/x-www-form-urlencoded");
        Assert.Equal("login", s.UserField);
        Assert.True(s.Form);
        Assert.Equal("abc", s.Extra["csrf"]);
    }

    [Fact]
    public void NewErrorSignature_ignores_text_already_in_baseline()
    {
        Assert.Equal("javax.naming.", LdapScanProbe.NewErrorSignature("denied", "boom javax.naming.NameException"));
        Assert.Null(LdapScanProbe.NewErrorSignature("javax.naming.x", "javax.naming.x"));
    }
}

public class XssSourceAndStoredPlanningTests
{
    [Fact]
    public void DiscoverRuntimeSources_finds_window_name_message_and_storage_keys()
    {
        var js = "var a = window.name; window.addEventListener('message', f); x = localStorage.getItem('draft'); y = sessionStorage['prefs'];";
        var sources = Trowser.Security.XssScanRunner.DiscoverRuntimeSources(js);
        Assert.Contains(sources, s => s.Source == Trowser.Security.TraceSourceType.WindowName);
        Assert.Contains(sources, s => s.Source == Trowser.Security.TraceSourceType.PostMessage);
        Assert.Contains(sources, s => s.Source == Trowser.Security.TraceSourceType.Storage && s.Key == "draft");
        Assert.Contains(sources, s => s.Source == Trowser.Security.TraceSourceType.Storage && s.Key == "prefs");
    }

    [Fact]
    public void DiscoverRuntimeSources_ignores_window_name_assignment_only()
    {
        var sources = Trowser.Security.XssScanRunner.DiscoverRuntimeSources("window.name = 'x';");
        Assert.Empty(sources);
    }

    [Fact]
    public void PlanWrites_uses_observed_json_write_and_keeps_other_fields()
    {
        var entries = new[]
        {
            new Trowser.Automation.NetworkEntry
            {
                Method = "POST", Url = "https://trowser-regression.test/api/notes", StatusCode = 201,
                RequestHeaders = new() { ["Content-Type"] = "application/json", ["Authorization"] = "Bearer t" },
                RequestBody = "{\"userId\":5,\"comment\":\"hi\",\"captchaId\":\"3\"}"
            }
        };
        var plans = Trowser.Security.XssStoredScanProbe.PlanWrites(entries, "https://trowser-regression.test", 8);
        var plan = Assert.Single(plans);
        Assert.Equal("comment", plan.Field);
        Assert.Equal("Bearer t", plan.Headers["Authorization"]);
        var body = Trowser.Security.XssStoredScanProbe.FillTemplate(plan, "<b>x</b>");
        var doc = System.Text.Json.JsonDocument.Parse(body).RootElement;
        Assert.Equal("<b>x</b>", doc.GetProperty("comment").GetString());
        Assert.Equal(5, doc.GetProperty("userId").GetInt32());
    }

    [Fact]
    public void PlanWrites_skips_cross_origin_and_generated_requests()
    {
        var entries = new[]
        {
            new Trowser.Automation.NetworkEntry { Method = "POST", Url = "https://other.test/api/c", StatusCode = 200,
                RequestHeaders = new() { ["Content-Type"] = "application/json" }, RequestBody = "{\"text\":\"a\"}" },
            new Trowser.Automation.NetworkEntry { Method = "POST", Url = "https://trowser-regression.test/api/c", StatusCode = 200,
                IsTrowserGenerated = true,
                RequestHeaders = new() { ["Content-Type"] = "application/json" }, RequestBody = "{\"text\":\"a\"}" }
        };
        Assert.Empty(Trowser.Security.XssStoredScanProbe.PlanWrites(entries, "https://trowser-regression.test", 8));
    }

    [Fact]
    public void FormSlots_replace_only_text_fields()
    {
        var slots = Trowser.Security.XssStoredScanProbe.FormSlots("csrf_token=abc&message=hello&email=a%40b.c");
        var slot = Assert.Single(slots);
        Assert.Equal("message", slot.Field);
        Assert.StartsWith("csrf_token=abc&message=", slot.Template);
    }
}
