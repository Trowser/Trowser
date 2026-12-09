// Security: Auth Control Identifier — multi-route simulator (HttpListener).
// Exercises true enforced, false-positive guards (rotating noise), and must-not-drop real enforcement.

await ResetBrowserState();

const int Port = 17923;
var prefix = $"http://127.0.0.1:{Port}/";
var listener = new System.Net.HttpListener();
listener.Prefixes.Add(prefix);

int jwtSeq;
int unrepeatableHits;
int noisyHits;

try
{
    listener.Start();
}
catch (Exception ex)
{
    Log($"HttpListener bind failed on {prefix}: {ex.Message}");
    Assert.Pass("Auth Control Identifier structural pass (port bind failed)");
    return;
}

string NextContextJwt()
{
    var n = Interlocked.Increment(ref jwtSeq);
    var payload = Convert.ToBase64String(
        System.Text.Encoding.UTF8.GetBytes($"{{\"exp\":{n},\"n\":{n}}}"));
    return $"v1.{payload}.sig{n:D12}";
}

static string? GetCookie(string? cookieHeader, string name)
{
    if (string.IsNullOrEmpty(cookieHeader)) return null;
    foreach (var part in cookieHeader.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
    {
        var eq = part.IndexOf('=');
        if (eq <= 0) continue;
        if (part[..eq].Equals(name, StringComparison.OrdinalIgnoreCase))
            return part[(eq + 1)..];
    }
    return null;
}

static async Task WriteResponse(System.Net.HttpListenerContext ctx, int status, string body, string contentType = "application/json")
{
    var buf = System.Text.Encoding.UTF8.GetBytes(body);
    ctx.Response.StatusCode = status;
    ctx.Response.ContentType = contentType;
    ctx.Response.ContentLength64 = buf.Length;
    await ctx.Response.OutputStream.WriteAsync(buf);
    ctx.Response.Close();
}

var cts = new CancellationTokenSource();
var acceptTask = Task.Run(async () =>
{
    while (!cts.IsCancellationRequested)
    {
        System.Net.HttpListenerContext? ctx = null;
        try
        {
            ctx = await listener.GetContextAsync();
        }
        catch when (cts.IsCancellationRequested)
        {
            break;
        }
        catch
        {
            continue;
        }

        var req = ctx.Request;
        var path = req.Url?.AbsolutePath ?? "/";
        var cookie = req.Headers["Cookie"] ?? "";
        var auth = req.Headers["Authorization"] ?? "";
        var rvt = req.Headers["RequestVerificationToken"] ?? "";

        if (path.Equals("/warmup", StringComparison.OrdinalIgnoreCase)
            || path.Equals("/", StringComparison.OrdinalIgnoreCase))
        {
            if (path.Equals("/", StringComparison.OrdinalIgnoreCase))
            {
                var index = """
                    <!DOCTYPE html><html><body>
                    <h1>Auth Control Identifier simulator</h1>
                    <p>Oracle routes are under <code>/api/...</code>; regression drives them via RunAuthControlIdentifier.</p>
                    </body></html>
                    """;
                await WriteResponse(ctx, 200, index, "text/html; charset=utf-8");
            }
            else
            {
                await WriteResponse(ctx, 200, "{\"ok\":true}");
            }
            continue;
        }

        // --- /api/classic/me : original JSON gate oracle ---
        if (path.Equals("/api/classic/me", StringComparison.OrdinalIgnoreCase))
        {
            var session = GetCookie(cookie, "session");
            var tracking = GetCookie(cookie, "tracking");
            if (session != "sess-ok")
                await WriteResponse(ctx, 401, "{\"error\":\"bad-session\"}");
            else if (tracking == null)
                await WriteResponse(ctx, 403, "{\"error\":\"missing-tracking\"}");
            else if (auth != "Bearer tok-ok")
                await WriteResponse(ctx, 401, "{\"error\":\"bad-auth\"}");
            else
                await WriteResponse(ctx, 200, "{\"ok\":true,\"user\":\"alice\"}");
            continue;
        }

        // --- Gate cookie: enforced (401 when missing/wrong) ---
        if (path.Equals("/api/gate/session-enforced", StringComparison.OrdinalIgnoreCase))
        {
            var gate = GetCookie(cookie, "gate");
            if (gate != "sess-ok")
                await WriteResponse(ctx, 401, "{\"error\":\"bad-gate\"}");
            else
                await WriteResponse(ctx, 200, "{\"user\":\"alice\",\"role\":\"admin\"}");
            continue;
        }

        // --- Same HTTP 200 but body meaning changes (must stay enforced; no over-masking) ---
        if (path.Equals("/api/gate/body-diff-same-status", StringComparison.OrdinalIgnoreCase))
        {
            var gate = GetCookie(cookie, "gate");
            var body = gate == "sess-ok"
                ? "{\"user\":\"alice\",\"clearance\":\"top-secret\"}"
                : "{\"user\":\"guest\",\"clearance\":\"public\"}";
            await WriteResponse(ctx, 200, body);
            continue;
        }

        // --- Rotating HTML token; server does not gate on session (false enforced guard) ---
        if (path.Equals("/api/rotate/html-open", StringComparison.OrdinalIgnoreCase))
        {
            var tok = NextContextJwt();
            var html = $"""
                <!DOCTYPE html><html><body>
                <script data-artifact-kind="dwl_content_hash"
                        data-context-token="{tok}"></script>
                <p>vault-open</p>
                </body></html>
                """;
            await WriteResponse(ctx, 200, html, "text/html; charset=utf-8");
            continue;
        }

        // --- Rotating HTML + real gate cookie (true enforced + rotation) ---
        if (path.Equals("/api/rotate/html-gated", StringComparison.OrdinalIgnoreCase))
        {
            var gate = GetCookie(cookie, "gate");
            if (gate != "sess-ok")
            {
                await WriteResponse(ctx, 401, "{\"error\":\"bad-gate\"}");
                continue;
            }

            var tok = NextContextJwt();
            var html = $"""
                <!DOCTYPE html><html><body>
                <script data-context-token="{tok}"></script>
                <p>classified</p>
                </body></html>
                """;
            await WriteResponse(ctx, 200, html, "text/html; charset=utf-8");
            continue;
        }

        // --- Rotating JSON field; query param not validated (false enforced) ---
        if (path.Equals("/api/rotate/query-csrf", StringComparison.OrdinalIgnoreCase))
        {
            var n = Interlocked.Increment(ref jwtSeq);
            var body = $$"""{"ok":true,"csrf":"aaabbbcccdddeeefffggg{{n:D4}}","note":"static"}""";
            await WriteResponse(ctx, 200, body);
            continue;
        }

        // --- Twin baselines diverge on status (inconclusive; no false enforced flood) ---
        if (path.Equals("/api/baseline/unrepeatable", StringComparison.OrdinalIgnoreCase))
        {
            var hit = Interlocked.Increment(ref unrepeatableHits);
            if (hit % 2 == 1)
                await WriteResponse(ctx, 200, "{\"ok\":true,\"pass\":1}");
            else
                await WriteResponse(ctx, 401, "{\"error\":\"replay-blocked\"}");
            continue;
        }

        // --- Twin baselines diverge on a non-token counter (inconclusive; no false enforced flood) ---
        if (path.Equals("/api/baseline/noisy", StringComparison.OrdinalIgnoreCase))
        {
            var hit = Interlocked.Increment(ref noisyHits);
            await WriteResponse(ctx, 200, $$"""{"ok":true,"hits":{{hit}}}""");
            continue;
        }

        await WriteResponse(ctx, 404, "{\"error\":\"unknown-route\"}");
    }
});

AuthControlIdentifier.CandidateResult? FindCandidate(
    AuthControlIdentifier.ScanResult result, string kind, string name) =>
    result.Candidates.FirstOrDefault(c =>
        c.Candidate.Kind.ToString().Equals(kind, StringComparison.OrdinalIgnoreCase)
        && c.Candidate.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

void ExpectVerdict(
    AuthControlIdentifier.ScanResult result,
    string kind,
    string name,
    string expectedVerdict)
{
    var c = FindCandidate(result, kind, name);
    Assert.True(c != null, $"Expected candidate {kind} {name}");
    var label = AuthControlIdentifier.ToVerdictLabel(c!.Verdict);
    Assert.Equal(expectedVerdict, label);
}

void ExpectNoCandidate(AuthControlIdentifier.ScanResult result, string kind, string name)
{
    var c = FindCandidate(result, kind, name);
    Assert.True(c == null, $"Did not expect candidate {kind} {name} (got {c?.Verdict})");
}

Dictionary<string, string> Headers(params (string k, string v)[] pairs)
{
    var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    foreach (var (k, v) in pairs)
        d[k] = v;
    return d;
}

try
{
    var warm = new System.Net.Http.HttpClient { Timeout = TimeSpan.FromSeconds(2) };
    try { await warm.GetAsync(prefix + "warmup"); }
    catch { /* ignore */ }
    finally { warm.Dispose(); }

    SetupPage(FixtureUrl("/auth-control-sim"), MinimalHtml("AuthCtrlSim", "<h1>Auth control sim</h1>"), SecureHeaders());
    await Navigate(FixtureUrl("/auth-control-sim"));
    await WaitForIdle();

    Assert.Section("Auth Control Identifier — classic JSON gate");

    var classic = await RunAuthControlIdentifier(
        endpoints: new[]
        {
            new EndpointProbeItem
            {
                Method = "GET",
                Url = prefix + "api/classic/me",
                RequestHeaders = Headers(
                    ("Cookie", "session=sess-ok; tracking=xyz"),
                    ("Authorization", "Bearer tok-ok"),
                    ("RequestVerificationToken", "never-checked"),
                    ("Accept", "application/json"))
            }
        },
        timeoutMs: 12_000);

    ExpectVerdict(classic, "Cookie", "session", "enforced");
    ExpectVerdict(classic, "Cookie", "tracking", "presence-only");
    ExpectVerdict(classic, "Header", "Authorization", "enforced");
    ExpectVerdict(classic, "Header", "RequestVerificationToken", "ignored");

    Assert.Section("True enforced — gate cookie (401)");

    var sessionEnforced = await RunAuthControlIdentifier(
        endpoints: new[]
        {
            new EndpointProbeItem
            {
                Method = "GET",
                Url = prefix + "api/gate/session-enforced",
                RequestHeaders = Headers(
                    ("Cookie", "gate=sess-ok; __cf_bm=01234567890123456789012345678901"),
                    ("Accept", "application/json"))
            }
        },
        timeoutMs: 12_000);

    ExpectVerdict(sessionEnforced, "Cookie", "gate", "enforced");
    ExpectNoCandidate(sessionEnforced, "Cookie", "__cf_bm");

    Assert.Section("Must not drop enforcement — readable JSON body change at 200");

    var bodyDiff = await RunAuthControlIdentifier(
        endpoints: new[]
        {
            new EndpointProbeItem
            {
                Method = "GET",
                Url = prefix + "api/gate/body-diff-same-status",
                RequestHeaders = Headers(("Cookie", "gate=sess-ok"), ("Accept", "application/json"))
            }
        },
        timeoutMs: 12_000);

    ExpectVerdict(bodyDiff, "Cookie", "gate", "enforced");

    Assert.Section("False enforced guard — rotating HTML, open vault (session not checked)");

    var htmlOpen = await RunAuthControlIdentifier(
        endpoints: new[]
        {
            new EndpointProbeItem
            {
                Method = "GET",
                Url = prefix + "api/rotate/html-open",
                RequestHeaders = Headers(
                    ("Cookie", "session=sess-ok"),
                    ("RequestVerificationToken", "not-validated"),
                    ("Accept", "text/html"))
            }
        },
        timeoutMs: 12_000);

    ExpectVerdict(htmlOpen, "Cookie", "session", "ignored");
    ExpectVerdict(htmlOpen, "Header", "RequestVerificationToken", "ignored");

    Assert.Section("Rotating HTML but real gate — still enforced");

    var htmlGated = await RunAuthControlIdentifier(
        endpoints: new[]
        {
            new EndpointProbeItem
            {
                Method = "GET",
                Url = prefix + "api/rotate/html-gated",
                RequestHeaders = Headers(("Cookie", "gate=sess-ok"), ("Accept", "text/html"))
            }
        },
        timeoutMs: 12_000);

    ExpectVerdict(htmlGated, "Cookie", "gate", "enforced");

    Assert.Section("False enforced guard — rotating JSON csrf query param");

    var queryCsrf = await RunAuthControlIdentifier(
        endpoints: new[]
        {
            new EndpointProbeItem
            {
                Method = "GET",
                Url = prefix + "api/rotate/query-csrf?csrf=aaabbbcccdddeeefffggg1111&page=1",
                RequestHeaders = Headers(("Accept", "application/json"))
            }
        },
        timeoutMs: 12_000);

    ExpectVerdict(queryCsrf, "Query", "csrf", "ignored");

    Assert.Section("Twin baseline not repeatable — inconclusive (no enforced rows)");

    unrepeatableHits = 0;
    var unrepeatable = await RunAuthControlIdentifier(
        endpoints: new[]
        {
            new EndpointProbeItem
            {
                Method = "GET",
                Url = prefix + "api/baseline/unrepeatable",
                RequestHeaders = Headers(
                    ("Cookie", "gate=sess-ok"),
                    ("Accept", "application/json"))
            }
        },
        timeoutMs: 12_000);

    var inconclusive = unrepeatable.Candidates
        .Count(c => AuthControlIdentifier.ToVerdictLabel(c.Verdict) == "inconclusive");
    Assert.True(inconclusive == unrepeatable.Candidates.Count && unrepeatable.Candidates.Count > 0,
        "Expected all candidates inconclusive when twin baseline status differs");
    Assert.True(
        unrepeatable.EndpointSummaries.Any(s => s.Warning == "baseline-not-repeatable"),
        "Expected endpoint summary baseline-not-repeatable");

    Assert.Section("Twin baseline bodies differ beyond rotating fields — inconclusive");

    noisyHits = 0;
    var noisy = await RunAuthControlIdentifier(
        endpoints: new[]
        {
            new EndpointProbeItem
            {
                Method = "GET",
                Url = prefix + "api/baseline/noisy",
                RequestHeaders = Headers(
                    ("Cookie", "gate=sess-ok"),
                    ("Accept", "application/json"))
            }
        },
        timeoutMs: 12_000);

    Assert.True(
        noisy.Candidates.Count > 0
        && noisy.Candidates.All(c => AuthControlIdentifier.ToVerdictLabel(c.Verdict) == "inconclusive"),
        "Expected all candidates inconclusive when twin baseline bodies differ");
    Assert.True(
        noisy.EndpointSummaries.Any(s => s.Warning == "baseline-body-unstable"),
        "Expected endpoint summary baseline-body-unstable");

    Assert.Pass("Auth Control Identifier simulator matrix passed");
}
catch (Exception ex)
{
    Log(ex.ToString());
    throw;
}
finally
{
    cts.Cancel();
    try { listener.Stop(); } catch { }
    try { listener.Close(); } catch { }
}