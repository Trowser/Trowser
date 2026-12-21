using System.Diagnostics;
using System.Text.Json;
using Trowser.Automation;

namespace Trowser.Security;

/// <summary>
/// Stored XSS probe — POST comment/message fields, then GET readback for unencoded payload persistence.
/// </summary>
public sealed class XssStoredScanProbe
{
    public const string Marker = "trowser-xss-stored";
    public const string DefaultPayload = "<iframe src=\"javascript:alert('" + Marker + "')\"></iframe>";

    private readonly AutomationContext _ctx;
    private readonly Action<string, string> _log;

    public XssStoredScanProbe(AutomationContext context, Action<string, string> log)
    {
        _ctx = context;
        _log = log;
    }

    public sealed class XssStoredScanOptions
    {
        public int MaxCandidates { get; set; } = 8;
        public int TimeoutMs { get; set; } = 15000;
    }

    public sealed class XssStoredFinding
    {
        public string Category { get; init; } = "xss-stored";
        public string Severity { get; init; } = "high";
        public string PostUrl { get; init; } = "";
        public string ReadUrl { get; init; } = "";
        public string FieldName { get; init; } = "";
        public string Payload { get; init; } = DefaultPayload;
        public string Detail { get; init; } = "";
        public string Evidence { get; init; } = "";
        public string Source { get; init; } = "scaffold";
    }

    public sealed class XssStoredScanResult
    {
        public string Message { get; init; } = "";
        public int CandidatesProbed { get; init; }
        public int ElapsedMs { get; init; }
        public List<XssStoredFinding> Findings { get; init; } = [];
        public bool HasFindings => Findings.Count > 0;
    }

    /// <summary>Fallback write paths, used only when the network log holds no same-origin JSON or form writes.</summary>
    public static readonly string[] DefaultPostPaths =
    [
        "/api/feedback",
        "/api/reviews",
        "/api/comments",
        "/api/messages"
    ];

    public static readonly string[] TextFields =
    [
        "comment", "message", "text", "body", "content", "review", "feedback", "description",
        "title", "name", "subject", "note", "bio", "summary"
    ];

    private static readonly System.Text.RegularExpressions.Regex NonTextFieldRx = new(
        @"(^|_|-)(id|uuid|token|csrf|xsrf|password|passwd|pass|email|date|time|captcha|otp|code|key|secret|hash|url|uri)s?($|_|-)|Id$",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    private static readonly System.Text.RegularExpressions.Regex StaticAssetRx = new(
        @"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|mp4|webm)($|\?)",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>One observed write request with one text field to carry the payload.</summary>
    public sealed record StoredWritePlan(
        string Url, string Method, string ContentType, string Field, string BodyTemplate,
        Dictionary<string, string> Headers, string Source);

    public const string PayloadSlot = "\u0000trowser-xss-slot\u0000";

    public static string PayloadFor(string token) => "<iframe src=\"javascript:alert('" + token + "')\"></iframe>";

    /// <summary>
    /// Writes the user already made (same-origin POST/PUT/PATCH with a JSON object or form body) become the stored-XSS
    /// candidates: every other field keeps its recorded value, so server-side validation sees a realistic request.
    /// </summary>
    internal static List<StoredWritePlan> PlanWrites(IEnumerable<NetworkEntry> entries, string origin, int max)
    {
        var plans = new List<StoredWritePlan>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in entries.Reverse())
        {
            if (plans.Count >= max) break;
            if (e.IsTrowserGenerated || string.IsNullOrEmpty(e.RequestBody)) continue;
            if (e.Method is not ("POST" or "PUT" or "PATCH")) continue;
            if (e.StatusCode is < 200 or >= 400) continue;
            if (!Uri.TryCreate(e.Url, UriKind.Absolute, out var u)
                || !string.Equals(u.GetLeftPart(UriPartial.Authority), origin, StringComparison.OrdinalIgnoreCase))
                continue;

            var ct = e.RequestHeaders.FirstOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value ?? "";
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in e.RequestHeaders)
                if (h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)
                    || h.Key.StartsWith("X-", StringComparison.OrdinalIgnoreCase))
                    headers[h.Key] = h.Value;

            var body = e.RequestBody!.Trim();
            List<(string Field, string Template)> slots;
            if (ct.Contains("json", StringComparison.OrdinalIgnoreCase) || (ct.Length == 0 && body.StartsWith('{')))
            {
                slots = JsonSlots(body);
                ct = "application/json";
            }
            else if (ct.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
                slots = FormSlots(body);
            else
                continue;

            var path = u.GetLeftPart(UriPartial.Path);
            foreach (var (field, template) in slots.OrderByDescending(s => TextFields.Contains(s.Field, StringComparer.OrdinalIgnoreCase)).Take(2))
            {
                if (!seen.Add($"{e.Method}|{path}|{field}")) continue;
                headers["Content-Type"] = ct;
                plans.Add(new StoredWritePlan(e.Url, e.Method, ct, field, template,
                    new Dictionary<string, string>(headers, StringComparer.OrdinalIgnoreCase), "network-log"));
                if (plans.Count >= max) break;
            }
        }
        return plans;
    }

    private static bool IsTextField(string name, string value) =>
        !NonTextFieldRx.IsMatch(name) && !value.StartsWith("http", StringComparison.OrdinalIgnoreCase);

    internal static List<(string Field, string Template)> JsonSlots(string body)
    {
        var slots = new List<(string, string)>();
        System.Text.Json.Nodes.JsonObject? obj;
        try { obj = System.Text.Json.Nodes.JsonNode.Parse(body) as System.Text.Json.Nodes.JsonObject; }
        catch (JsonException) { return slots; }
        if (obj == null) return slots;
        foreach (var (name, node) in obj.ToList())
        {
            if (node is not System.Text.Json.Nodes.JsonValue v || !v.TryGetValue<string>(out var s)) continue;
            if (!IsTextField(name, s)) continue;
            var clone = (System.Text.Json.Nodes.JsonObject)obj.DeepClone();
            clone[name] = PayloadSlot;
            slots.Add((name, clone.ToJsonString()));
        }
        return slots;
    }

    internal static List<(string Field, string Template)> FormSlots(string body)
    {
        var slots = new List<(string, string)>();
        var pairs = body.Split('&');
        for (var i = 0; i < pairs.Length; i++)
        {
            var eq = pairs[i].IndexOf('=');
            if (eq <= 0) continue;
            var name = Uri.UnescapeDataString(pairs[i][..eq].Replace('+', ' '));
            var value = Uri.UnescapeDataString(pairs[i][(eq + 1)..].Replace('+', ' '));
            if (!IsTextField(name, value)) continue;
            var copy = (string[])pairs.Clone();
            copy[i] = pairs[i][..eq] + "=" + PayloadSlot;
            slots.Add((name, string.Join('&', copy)));
        }
        return slots;
    }

    internal static string FillTemplate(StoredWritePlan plan, string payload) =>
        plan.ContentType.Contains("json", StringComparison.OrdinalIgnoreCase)
            ? plan.BodyTemplate.Replace(JsonSerializer.Serialize(PayloadSlot), JsonSerializer.Serialize(payload), StringComparison.Ordinal)
            : plan.BodyTemplate.Replace(PayloadSlot, Uri.EscapeDataString(payload), StringComparison.Ordinal);

    /// <summary>Readback URLs: the write's collection URL, then same-origin GET documents and API responses the app loaded.</summary>
    internal static List<string> ReadbackUrls(IEnumerable<NetworkEntry> entries, string origin, string writeUrl, int max)
    {
        var urls = new List<string>();
        if (Uri.TryCreate(writeUrl, UriKind.Absolute, out var w))
            urls.Add(w.GetLeftPart(UriPartial.Path));
        var writeSeg = w?.AbsolutePath.Trim('/').Split('/').FirstOrDefault() ?? "";
        var gets = entries
            .Where(e => !e.IsTrowserGenerated && e.Method == "GET" && e.StatusCode is >= 200 and < 300)
            .Where(e => Uri.TryCreate(e.Url, UriKind.Absolute, out var u)
                        && string.Equals(u.GetLeftPart(UriPartial.Authority), origin, StringComparison.OrdinalIgnoreCase)
                        && !StaticAssetRx.IsMatch(u.AbsolutePath))
            .Select(e => e.Url)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(u => writeSeg.Length > 0 && new Uri(u).AbsolutePath.Trim('/').StartsWith(writeSeg, StringComparison.OrdinalIgnoreCase));
        foreach (var u in gets)
        {
            if (urls.Count >= max) break;
            if (!urls.Contains(u, StringComparer.OrdinalIgnoreCase)) urls.Add(u);
        }
        return urls;
    }

    public async Task<XssStoredScanResult> RunAsync(
        XssStoredScanOptions options,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var currentUrl = await _ctx.GetCurrentUrl();
        if (string.IsNullOrEmpty(currentUrl) || !Uri.TryCreate(currentUrl, UriKind.Absolute, out var currentUri))
            throw new InvalidOperationException("Navigate to a page before running xss-stored-scan.");

        var origin = currentUri.GetLeftPart(UriPartial.Authority);
        var findings = new List<XssStoredFinding>();
        var probed = 0;
        var entries = _ctx.Network.Entries.ToList();

        var plans = PlanWrites(entries, origin, options.MaxCandidates);
        if (plans.Count == 0)
        {
            foreach (var path in DefaultPostPaths)
                foreach (var field in TextFields.Take(4))
                    plans.Add(new StoredWritePlan(origin + path, "POST", "application/json", field,
                        JsonSerializer.Serialize(new Dictionary<string, string> { [field] = PayloadSlot }),
                        new Dictionary<string, string> { ["Content-Type"] = "application/json" }, "scaffold"));
        }

        var hitPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var plan in plans)
        {
            ct.ThrowIfCancellationRequested();
            if (probed >= options.MaxCandidates * 2) break;
            var planPath = new Uri(plan.Url).GetLeftPart(UriPartial.Path);
            if (hitPaths.Contains(planPath)) continue;

            probed++;
            var token = Marker + "-" + Guid.NewGuid().ToString("N")[..8];
            var payload = PayloadFor(token);
            var postJson = await _ctx.Fetch(plan.Url, plan.Method, plan.Headers, FillTemplate(plan, payload), options.TimeoutMs);
            var (postStatus, _, _) = HttpSecurityProbes.ParseFetchJson(postJson);
            if (postStatus is < 200 or >= 400) continue;

            foreach (var readUrl in ReadbackUrls(entries, origin, plan.Url, 6))
            {
                ct.ThrowIfCancellationRequested();
                var readParsed = HttpSecurityProbes.ParseFetchJsonFull(await _ctx.Fetch(readUrl, "GET", null, null, options.TimeoutMs));
                var readText = readParsed.Body;
                if (string.IsNullOrEmpty(readText) || !readText.Contains(token, StringComparison.Ordinal)) continue;

                var isJson = (readParsed.ContentType ?? "").Contains("json", StringComparison.OrdinalIgnoreCase);
                var rawInJson = isJson && (readText.Contains(payload, StringComparison.Ordinal)
                                           || readText.Contains(JsonSerializer.Serialize(payload)[1..^1], StringComparison.Ordinal));
                XssReflectionAnalyzer.ReflectionAnalysis? analysis = null;
                foreach (var variant in XssReflectionAnalyzer.GetPayloadReflectionVariants(payload))
                {
                    if (!readText.Contains(variant, StringComparison.OrdinalIgnoreCase)) continue;
                    analysis = XssReflectionAnalyzer.AnalyzeReflection(
                        readText, payload, variant,
                        encoded: !string.Equals(variant, payload, StringComparison.Ordinal),
                        contentType: readParsed.ContentType);
                    if (analysis.Dangerous) break;
                }

                if (analysis?.Dangerous != true && !rawInJson) continue;

                _log($"  FLAG stored XSS: {plan.Field} via {plan.Method} {plan.Url}", "#F44747");
                findings.Add(new XssStoredFinding
                {
                    PostUrl = plan.Url,
                    ReadUrl = readUrl,
                    FieldName = plan.Field,
                    Payload = payload,
                    Severity = analysis?.Dangerous == true ? "high" : "medium",
                    Source = plan.Source,
                    Detail = analysis?.Dangerous == true
                        ? analysis.Reason ?? "Stored payload persisted unencoded in readback response."
                        : "Stored payload returned unencoded in a JSON readback; execution depends on how the client renders it.",
                    Evidence = analysis?.Surrounding ?? ""
                });
                hitPaths.Add(planPath);
                break;
            }
        }

        sw.Stop();
        return new XssStoredScanResult
        {
            Message = findings.Count > 0
                ? $"{findings.Count} stored XSS finding(s)."
                : "No stored XSS indicators.",
            CandidatesProbed = probed,
            Findings = findings,
            ElapsedMs = (int)sw.ElapsedMilliseconds
        };
    }
}