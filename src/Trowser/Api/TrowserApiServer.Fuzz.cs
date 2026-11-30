using System.IO;
using System.Net;
using System.Text.Json;
using Trowser.Robustness;
using Trowser.Security;
using Trowser.Security.Orchestration;

namespace Trowser.Api;

/// <summary>Request fuzzer (<c>/api/fuzz</c>) and payload library (<c>/api/fuzz/payloads*</c>).</summary>
public partial class TrowserApiServer
{
    private Task HandlePostFuzz(HttpListenerRequest request, HttpListenerResponse response) =>
        RespondAsync(request, response, BuildFuzzAsync);

    /// <summary>
    /// <c>POST /api/fuzz</c>, also <c>browser_fuzz</c> with <c>format: "json"</c> or <c>dryRun</c>.
    /// <c>dryRun</c> returns positions, payload counts and the first rendered request without sending anything.
    /// </summary>
    internal async Task<object> BuildFuzzAsync(JsonBody body)
    {
        FuzzerOptions options;
        RequestFuzzer.FuzzPreview preview;
        try
        {
            options = ParseFuzzerOptions(body);
            preview = RequestFuzzer.Preview(options);
        }
        catch (ArgumentException ex)
        {
            throw new ApiCommandException(400, ex.Message);
        }

        if (body.GetBool("dryRun", false))
            return BuildFuzzPreviewResponse(preview);

        var gateError = SafetyGate.RequireActive(body, "Request fuzzer sends many requests with potentially malicious payloads");
        if (gateError != null)
            throw gateError.Value.ToException();

        _ = ShowMessageAsync($"Request Fuzzer starting — {options.AttackType} attack, {preview.Positions.Count} position(s), " +
                             $"{Math.Min(preview.Requests, preview.MaxRequests)} request(s).", "warning", 10000);

        FuzzerResult result;
        try
        {
            result = await _context.RunFuzzerTest(options);
        }
        catch (ArgumentException ex)
        {
            throw new ApiCommandException(400, ex.Message);
        }

        var interestingOnly = string.Equals(body.GetString("resultsView"), "interesting", StringComparison.OrdinalIgnoreCase);
        return BuildFuzzResponse(result, interestingOnly);
    }

    internal static object BuildFuzzPreviewResponse(RequestFuzzer.FuzzPreview p) => new
    {
        dryRun = true,
        totalRequests = p.Requests,
        willSend = Math.Min(p.Requests, p.MaxRequests),
        calibrationRequests = p.CalibrationRequests,
        positions = p.Positions.Select(x => new
        {
            name = x.Name,
            location = x.Location,
            encoding = x.Encoding,
            baseValue = x.BaseValue,
            payloadSet = x.PayloadSet,
            payloadCount = x.PayloadCount,
        }).ToList(),
        notes = p.Notes,
        baselineRequest = new { url = p.BaselineUrl, body = p.BaselineBody },
        firstRequest = p.FirstUrl == null ? null : new { method = p.FirstMethod, url = p.FirstUrl, body = p.FirstBody },
    };

    internal static object BuildFuzzResponse(FuzzerResult result, bool interestingOnly)
    {
        var rows = interestingOnly ? result.Results.Where(r => r.Interesting) : result.Results;
        return new
        {
            attackType = result.AttackType.ToString().ToLowerInvariant(),
            totalRequests = result.TotalRequests,
            completed = result.Completed,
            errors = result.Errors,
            flagged = result.Flagged,
            interesting = result.Interesting,
            stoppedEarly = result.StoppedEarly,
            stopReason = result.StopReason,
            durationSeconds = result.DurationSeconds,
            calibrationRequests = result.CalibrationRequests,
            calibration = result.CalibrationSummary,
            positions = result.Positions.Select(p => new
            {
                name = p.Name,
                location = p.Location,
                encoding = p.Encoding,
                baseValue = p.BaseValue,
                payloadSet = p.PayloadSet,
                payloadCount = p.PayloadCount,
            }).ToList(),
            notes = result.Notes,
            statusDistribution = result.StatusDistribution,
            timing = result.Timing != null ? new
            {
                avgMs = result.Timing.AvgMs,
                minMs = result.Timing.MinMs,
                maxMs = result.Timing.MaxMs,
                p95Ms = result.Timing.P95Ms,
            } : null,
            clusters = result.Clusters.Select(c => new
            {
                id = c.Id,
                category = c.Category,
                severity = c.Severity,
                status = c.Status,
                count = c.Count,
                collapsed = c.Collapsed,
                label = c.Label,
                positions = c.Positions,
                reasons = c.Reasons.Select(FuzzText.Clean).ToList(),
                requestIndices = c.Collapsed ? c.RequestIndices.Take(20).ToList() : c.RequestIndices,
                minLength = c.MinLength,
                maxLength = c.MaxLength,
            }).ToList(),
            resultsView = interestingOnly ? "interesting" : "all",
            results = rows.Select(r => new
            {
                index = r.Index,
                payload = r.Payload,
                payloads = r.Payloads,
                payloadIndices = r.PayloadIndices,
                status = r.Status,
                statusText = r.StatusText,
                durationMs = r.DurationMs,
                responseLength = r.ResponseLength,
                contentType = r.ContentType,
                body = r.Body,
                bodySnippet = r.BodySnippet,
                flagged = r.Flagged,
                flags = r.Flags.ToString(),
                flagDetails = r.FlagDetails,
                category = r.Category,
                interesting = r.Interesting,
                reasons = r.Reasons.Select(FuzzText.Clean).ToList(),
                clusterId = r.ClusterId,
                extract = r.Extract,
                error = r.Error,
                injectedUrl = r.InjectedUrl,
                injectedBody = r.InjectedBody,
                location = r.Location,
            }).ToList(),
            summary = result.Format(includeDetails: false)
        };
    }

    /// <summary>Parse <c>/api/fuzz</c> / <c>browser_fuzz</c> arguments (shared by REST and MCP).</summary>
    internal static FuzzerOptions ParseFuzzerOptions(JsonBody body)
    {
        var requestObj = body.GetObject("request")
            ?? throw new ArgumentException("Missing required field: request");

        var req = new JsonBody(requestObj);
        var url = req.GetString("url");
        if (string.IsNullOrWhiteSpace(url))
            throw new ArgumentException("Missing required field: request.url");

        Dictionary<string, string>? headers = null;
        if (req.RootElement.TryGetProperty("headers", out var hdrs) && hdrs.ValueKind == JsonValueKind.Object)
        {
            headers = new Dictionary<string, string>();
            foreach (var p in hdrs.EnumerateObject())
                headers[p.Name] = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString() ?? "" : p.Value.ToString();
        }

        var template = new FuzzerRequestTemplate
        {
            Url = url,
            Method = req.GetString("method") ?? "GET",
            Headers = headers,
            Body = req.GetString("body"),
            Json = req.HasProperty("json") ? req.GetJsonElement("json") : null,
        };

        var autoMark = body.GetBool("autoMark", false);
        FuzzEncoding? defaultEncoding = body.GetString("encoding") is { } encodingField
            ? ParseEncodingField(encodingField, "encoding")
            : null;
        var pointEncoding = defaultEncoding ?? (autoMark ? FuzzEncoding.Auto : FuzzEncoding.Raw);

        var payloadSets = new Dictionary<string, List<string>>();
        if (body.RootElement.TryGetProperty("payloadSets", out var psEl) && psEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in psEl.EnumerateObject())
            {
                if (prop.Value.ValueKind != JsonValueKind.Array) continue;
                var list = new List<string>();
                foreach (var item in prop.Value.EnumerateArray())
                    if (item.ValueKind == JsonValueKind.String)
                        list.Add(item.GetString()!);
                payloadSets[prop.Name] = list;
            }
        }

        // Top-level payloadSet: default for positions without their own (handy with bare FUZZ markers).
        var (defaultSet, defaultExtra) = ParsePayloadSetIds(body.RootElement, "payloadSet");

        var injectionPoints = new Dictionary<string, FuzzerInjectionPoint>();
        if (body.RootElement.TryGetProperty("injectionPoints", out var ipEl) && ipEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in ipEl.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    injectionPoints[prop.Name] = new FuzzerInjectionPoint { PayloadSet = prop.Value.GetString()!, Encoding = pointEncoding };
                    continue;
                }
                if (prop.Value.ValueKind != JsonValueKind.Object)
                    continue;
                var (set, extra) = ParsePayloadSetIds(prop.Value, "payloadSet");
                var encodingStr = prop.Value.TryGetProperty("encoding", out var encEl) && encEl.ValueKind == JsonValueKind.String ? encEl.GetString() : null;
                injectionPoints[prop.Name] = new FuzzerInjectionPoint
                {
                    // Empty = engine default (same-named inline set, top-level payloadSet, …): RequestFuzzer.DefaultSetFor.
                    PayloadSet = set ?? "",
                    ExtraPayloadSets = set != null ? extra : null,
                    BaseValue = prop.Value.TryGetProperty("baseValue", out var bv) && bv.ValueKind == JsonValueKind.String ? bv.GetString() : null,
                    Encoding = encodingStr != null ? ParseEncodingField(encodingStr, $"injectionPoints.{prop.Name}.encoding") : pointEncoding,
                };
            }
        }

        var attackTypeStr = body.GetString("attackType") ?? "sniper";
        var attackType = attackTypeStr.ToLowerInvariant().Replace("-", "") switch
        {
            "sniper" => FuzzerAttackType.Sniper,
            "batteringram" => FuzzerAttackType.BatteringRam,
            "pitchfork" => FuzzerAttackType.Pitchfork,
            "clusterbomb" => FuzzerAttackType.ClusterBomb,
            _ => throw new ArgumentException($"Unknown attack type: {attackTypeStr}. Use: sniper, battering-ram, pitchfork, cluster-bomb")
        };

        var transport = (body.GetString("transport") ?? "browser").Trim().ToLowerInvariant();
        if (transport is not ("browser" or "direct"))
            throw new ArgumentException($"Unknown transport: {transport}. Use: browser, direct");

        var resultsView = body.GetString("resultsView");
        if (resultsView != null && !resultsView.Equals("all", StringComparison.OrdinalIgnoreCase) &&
            !resultsView.Equals("interesting", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException($"Unknown resultsView: {resultsView}. Use: all, interesting");

        var grepMatch = body.GetString("grepMatch");
        var grepExtract = body.GetString("grepExtract");
        FuzzResponseClassifier.ValidateRegex(grepMatch, "grepMatch");
        FuzzResponseClassifier.ValidateRegex(grepExtract, "grepExtract");

        var availabilitySafe = body.GetBool("availabilitySafeDefaults", false);
        var maxConcurrency = body.HasProperty("maxConcurrency")
            ? body.GetInt("maxConcurrency", 5)
            : availabilitySafe ? 3 : 5;
        var maxRequests = body.HasProperty("maxRequests")
            ? body.GetInt("maxRequests", 1000)
            : availabilitySafe ? 50 : 1000;
        var delayMs = body.HasProperty("delayMs")
            ? body.GetInt("delayMs")
            : availabilitySafe ? 100 : 0;

        return new FuzzerOptions
        {
            Request = template,
            InjectionPoints = injectionPoints,
            PayloadSets = payloadSets,
            PayloadGenerators = ParsePayloadGenerators(body),
            AttackType = attackType,
            MaxConcurrency = maxConcurrency,
            UseBrowserCookies = body.GetBool("useBrowserCookies", true),
            StopOnStatus = body.GetIntList("stopOnStatus"),
            AcceptableResponseStatuses = body.GetIntList("acceptableResponseStatuses"),
            MaxRequests = maxRequests,
            TimeoutMs = body.GetInt("timeoutMs", 10000),
            DelayMs = delayMs,
            BodySnippetLength = body.GetInt("bodySnippetLength", 500),
            MaxResponseBodyLength = body.GetInt("maxResponseBodyLength", 131072),
            Redirect = body.GetString("redirect"),
            PayloadProfile = PayloadProfileExtensions.Parse(body.GetString("payloadProfile")),
            Transport = transport,
            Calibrate = body.GetBool("calibrate", false),
            TimingDeltaMs = body.GetInt("timingDeltaMs", 2000),
            GrepMatch = grepMatch,
            GrepExtract = grepExtract,
            AllowDestructive = SafetyGate.Resolve(body) >= SafetyMode.Aggressive,
            DefaultPayloadSet = defaultSet,
            DefaultExtraPayloadSets = defaultExtra,
            DefaultEncoding = defaultEncoding,
            AutoMark = autoMark,
        };
    }

    private static FuzzEncoding ParseEncodingField(string? value, string field)
    {
        if (value == null) return FuzzEncoding.Raw;
        var v = value.Trim().ToLowerInvariant();
        return v switch
        {
            "raw" => FuzzEncoding.Raw,
            "auto" => FuzzEncoding.Auto,
            _ => throw new ArgumentException($"Unknown {field}: {value}. Use: raw, auto"),
        };
    }

    /// <summary><c>payloadSet</c> as a string or an array of ids (merged in order).</summary>
    private static (string? First, List<string>? Extra) ParsePayloadSetIds(JsonElement obj, string property)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(property, out var el))
            return (null, null);
        if (el.ValueKind == JsonValueKind.String)
            return (el.GetString(), null);
        if (el.ValueKind != JsonValueKind.Array)
            return (null, null);
        var ids = el.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).Where(s => s.Length > 0).ToList();
        return ids.Count == 0 ? (null, null) : (ids[0], ids.Count > 1 ? ids.Skip(1).ToList() : null);
    }

    private static Dictionary<string, List<FuzzerPayloadGenerator>> ParsePayloadGenerators(JsonBody body)
    {
        var result = new Dictionary<string, List<FuzzerPayloadGenerator>>();
        var genObj = body.GetObject("payloadGenerators");
        if (genObj == null) return result;

        foreach (var prop in genObj.RootElement.EnumerateObject())
        {
            if (prop.Value.ValueKind != JsonValueKind.Array) continue;
            var gens = new List<FuzzerPayloadGenerator>();
            foreach (var item in prop.Value.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                var g = new JsonBody(JsonDocument.Parse(item.GetRawText()));
                var encodingsList = g.GetStringList("encodings");
                gens.Add(new FuzzerPayloadGenerator
                {
                    Type = g.GetString("type"),
                    From = g.GetInt("from"),
                    To = g.GetInt("to"),
                    Step = g.GetInt("step", 1),
                    Template = g.GetString("template"),
                    BaseSet = g.GetString("baseSet"),
                    Encodings = encodingsList,
                });
            }
            if (gens.Count > 0)
                result[prop.Name] = gens;
        }
        return result;
    }

    // ─────────────── Payload library ───────────────

    private async Task HandleGetFuzzPayloads(HttpListenerRequest request, HttpListenerResponse response)
    {
        var body = new JsonBody(JsonDocument.Parse(JsonSerializer.Serialize(new
        {
            id = request.QueryString["id"],
            limit = int.TryParse(request.QueryString["limit"], out var l) ? l : (int?)null,
            source = request.QueryString["source"],
        })));
        try
        {
            await WriteSuccess(response, await BuildFuzzPayloadsAsync(body));
        }
        catch (ApiCommandException ex)
        {
            await WriteError(response, ex);
        }
    }

    /// <summary>
    /// List the payload library, or return one set when <c>id</c> is given. Read-only: listing
    /// touches only the user folder, registered extra folders and the corpora root.
    /// </summary>
    internal Task<object> BuildFuzzPayloadsAsync(JsonBody body)
    {
        var id = body.GetString("id");
        if (!string.IsNullOrWhiteSpace(id))
        {
            var limit = Math.Clamp(body.GetInt("limit", 1000), 1, PayloadFileFormat.MaxPayloads);
            try
            {
                var payloads = _context.FuzzPayloads(id);
                var info = _context.PayloadLibrary.Find(id, out _);
                return Task.FromResult<object>(new
                {
                    id = info?.Id ?? id,
                    source = info?.Source,
                    name = info?.Name,
                    description = info?.Description,
                    tags = info?.Tags,
                    editable = info?.Editable ?? false,
                    count = payloads.Length,
                    truncated = payloads.Length > limit,
                    payloads = payloads.Take(limit).ToList(),
                });
            }
            catch (ArgumentException ex)
            {
                throw new ApiCommandException(404, ex.Message);
            }
        }

        var source = body.GetString("source");
        var library = _context.ListFuzzPayloads()
            .Where(s => string.IsNullOrWhiteSpace(source) || s.Source.Equals(source, StringComparison.OrdinalIgnoreCase))
            .Select(s => new
            {
                id = s.Id,
                source = s.Source,
                name = s.Name,
                description = s.Description,
                tags = s.Tags,
                count = s.Count,
                samples = s.Samples,
                editable = s.Editable,
                error = s.Error,
            }).ToList();

        var builtIns = FuzzerPayloads.BuiltIn.ToDictionary(
            kv => kv.Key,
            kv => new { count = kv.Value.Length, samples = kv.Value.Take(5).ToArray() });

        return Task.FromResult<object>(new
        {
            payloadSets = builtIns,
            library,
            userFolder = _context.PayloadLibrary.UserRoot,
            corporaAvailable = PayloadCatalog.CorporaAvailable,
        });
    }

    private Task HandlePostFuzzPayloadsSave(HttpListenerRequest request, HttpListenerResponse response) =>
        RespondAsync(request, response, BuildFuzzPayloadsSaveAsync);

    /// <summary>
    /// Save a payload set into My payloads. Takes the payload text only, never a file path, so
    /// the API cannot be used to read local files.
    /// </summary>
    internal Task<object> BuildFuzzPayloadsSaveAsync(JsonBody body)
    {
        var name = body.GetString("name");
        if (string.IsNullOrWhiteSpace(name))
            throw new ApiCommandException(400, "Missing required field: name");
        if (!body.RootElement.TryGetProperty("payloads", out var arr) || arr.ValueKind != JsonValueKind.Array)
            throw new ApiCommandException(400, "Missing required field: payloads (array of strings)");

        var payloads = arr.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString()! : x.GetRawText()).ToList();
        try
        {
            var info = _context.SaveFuzzPayloads(name, payloads, body.GetString("description"),
                body.GetStringList("tags"), body.GetBool("overwrite", false));
            return Task.FromResult<object>(new
            {
                id = info.Id,
                name = info.Name,
                count = info.Count,
                tags = info.Tags,
                message = $"Saved {info.Count} payload(s) as {info.Id}.",
            });
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidDataException)
        {
            throw new ApiCommandException(400, ex.Message);
        }
    }

    private Task HandlePostFuzzPayloadsDelete(HttpListenerRequest request, HttpListenerResponse response) =>
        RespondAsync(request, response, BuildFuzzPayloadsDeleteAsync);

    /// <summary>Delete a set from My payloads (<c>user/…</c> only).</summary>
    internal Task<object> BuildFuzzPayloadsDeleteAsync(JsonBody body)
    {
        var id = body.GetString("id");
        if (string.IsNullOrWhiteSpace(id))
            throw new ApiCommandException(400, "Missing required field: id");
        if (!_context.DeleteFuzzPayloads(id, out var error))
            throw new ApiCommandException(id.StartsWith("user/", StringComparison.OrdinalIgnoreCase) ? 404 : 400, error ?? "Delete failed.");
        return Task.FromResult<object>(new { id, deleted = true });
    }
}
