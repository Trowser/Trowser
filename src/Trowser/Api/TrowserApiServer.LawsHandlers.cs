using System.IO;
using System.Net;
using Trowser.Laws;

namespace Trowser.Api;

public partial class TrowserApiServer
{
    internal async Task<ShadowHeavyRunReport> RunShadowHeavyOnUiAsync(CancellationToken ct = default)
    {
        var laws = _context.Laws ?? throw new InvalidOperationException("Law service not initialized.");
        Task<ShadowHeavyRunReport>? runTask = null;
        await _dispatcher.InvokeAsync(() => { runTask = laws.RunShadowHeavyAsync(ct); });
        return await runTask!;
    }

    internal async Task<LawCheckSummary> CheckLawsOnUiAsync(
        string? nameFilter,
        LawCheckScope scope,
        bool includeTraffic = false,
        CancellationToken ct = default)
    {
        var laws = _context.Laws ?? throw new InvalidOperationException("Law service not initialized.");
        Task<LawCheckSummary>? runTask = null;
        await _dispatcher.InvokeAsync(() => { runTask = laws.CheckLawsAsync(nameFilter, scope, includeTraffic, ct: ct); });
        return await runTask!;
    }

    internal async Task<LawCheckSummary> CheckTransitionLawsOnUiAsync(
        string? nameFilter,
        string? transition,
        Trowser.Security.Orchestration.SafetyMode safetyMode,
        LawCheckScope scope,
        CancellationToken ct = default)
    {
        var laws = _context.Laws ?? throw new InvalidOperationException("Law service not initialized.");
        Task<LawCheckSummary>? runTask = null;
        await _dispatcher.InvokeAsync(() => { runTask = laws.CheckTransitionLawsAsync(nameFilter, transition, safetyMode, scope, ct: ct); });
        return await runTask!;
    }

    internal async Task<LawExploreReport> ExploreLawsOnUiAsync(LawExploreOptions options, CancellationToken ct = default)
    {
        var laws = _context.Laws ?? throw new InvalidOperationException("Law service not initialized.");
        Task<LawExploreReport>? runTask = null;
        await _dispatcher.InvokeAsync(() => { runTask = laws.ExploreAsync(options, ct); });
        return await runTask!;
    }

    internal static object LawSummaryPayload(LawCheckSummary summary) => new
    {
        passed = summary.Passed,
        failed = summary.Failed,
        notApplicable = summary.NotApplicable,
        errors = summary.Errors,
        skipped = summary.Skipped,
        responseEntriesChecked = summary.ResponseEntriesChecked,
        consoleEntriesChecked = summary.ConsoleEntriesChecked,
        results = summary.Results.Select(LawResultPayload)
    };

    internal static object LawResultPayload(LawCheckResult r) => new
    {
        id = r.LawId,
        name = r.Name,
        verdict = r.Verdict.ToString().ToLowerInvariant(),
        severity = r.Severity.ToString().ToLowerInvariant(),
        detail = r.Detail,
        message = r.Message,
        evidence = r.Evidence,
        sourceFile = r.SourceFile,
        url = r.ContextUrl
    };

    internal static object LawExplorePayload(LawExploreReport report) => new
    {
        message = report.SummaryLine,
        passed = report.Passed,
        seed = report.Seed,
        startUrl = report.StartUrl,
        stepsRun = report.StepsRun,
        lawChecks = report.LawChecks,
        durationSeconds = Math.Round(report.DurationSeconds, 1),
        stopReason = report.StopReason,
        violation = report.Violation == null ? null : LawResultPayload(report.Violation),
        trail = report.Trail.Select(s => s.Label),
        shrunkTrail = report.ShrunkTrail.Select(s => s.Label),
        shrinkReplays = report.ShrinkReplays,
        reproPath = report.ReproPath
    };

    private async Task HandlePostLawsTransitionCheck(HttpListenerRequest request, HttpListenerResponse response)
    {
        if (_context.Laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var scope = body.GetBool("allLoaded", true) ? LawCheckScope.AllLoaded : LawCheckScope.ScriptConsoleDeclared;
        var summary = await CheckTransitionLawsOnUiAsync(
            body.GetString("nameFilter"),
            body.GetString("transition"),
            Trowser.Security.Orchestration.SafetyGate.Resolve(body),
            scope);
        await WriteSuccess(response, LawSummaryPayload(summary));
    }

    private async Task HandlePostLawsExplore(HttpListenerRequest request, HttpListenerResponse response)
    {
        if (_context.Laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var options = new LawExploreOptions
        {
            DurationSeconds = body.HasProperty("durationSeconds") ? body.GetInt("durationSeconds") : 60,
            MaxSteps = body.HasProperty("maxSteps") ? body.GetInt("maxSteps") : 40,
            Seed = body.HasProperty("seed") ? body.GetInt("seed") : null,
            NameFilter = body.GetString("nameFilter"),
            Shrink = body.GetBool("shrink", true),
            Scope = body.GetString("scope"),
            SafetyMode = Trowser.Security.Orchestration.SafetyGate.Resolve(body)
        };
        var report = await ExploreLawsOnUiAsync(options);
        await WriteSuccess(response, LawExplorePayload(report));
    }

    private async Task HandlePostShadowCheck(HttpListenerRequest request, HttpListenerResponse response)
    {
        if (_context.Laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var report = await RunShadowHeavyOnUiAsync();
        var problems = report.Ran
            ? _context.Laws.LastResults
                .Where(r => r.Verdict is not (LawVerdict.Pass or LawVerdict.NotApplicable))
                .OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                .Select(r => new
                {
                    name = r.Name,
                    verdict = r.Verdict.ToString(),
                    severity = r.Severity.ToString(),
                    message = r.Message,
                    evidence = r.Evidence,
                    source = r.SourceFile
                })
                .ToList()
            : [];
        await WriteSuccess(response, new
        {
            message = report.SummaryLine,
            ran = report.Ran,
            skippedReason = report.SkippedReason,
            lawsEvaluated = report.LawsEvaluated,
            lawPasses = report.LawPasses,
            lawFailures = report.LawFailures,
            lawNotApplicable = report.LawNotApplicable,
            lawErrors = report.LawErrors,
            heavyQuicktestsRun = report.HeavyQuicktestsRun,
            pageUrl = report.PageUrl,
            results = problems
        });
    }

    private async Task HandleGetLaws(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var shadow = _context.SecurityShadow;
        await WriteSuccess(response, new
        {
            laws = laws.Registry.All.Select(l => new
            {
                id = l.Id,
                name = l.Name,
                trigger = l.Trigger.ToString().ToLowerInvariant(),
                pattern = l.TriggerPattern,
                severity = l.Severity.ToString().ToLowerInvariant(),
                sourceFile = l.SourceFile,
                sourceActiveForShadow = shadow?.Config.IsLawSourceActive(l.SourceFile) ?? true,
                muted = shadow?.Config.DisabledLaws.Contains(l.Id) ?? false,
                lastVerdict = l.LastVerdict?.ToString().ToLowerInvariant(),
                lastFailDetail = l.LastFailDetail,
                lastFailUrl = l.LastFailUrl,
                passCount = l.PassCount,
                failCount = l.FailCount,
                notApplicableCount = l.NotApplicableCount,
                topNotApplicableReason = l.TopNotApplicableReason is { } top
                    ? new { reason = top.Reason, count = top.Count }
                    : null
            }),
            sessionMemoryKeys = laws.Evaluator.Memory.Count,
            activeLawSources = shadow?.Config.ActiveLawSources?.ToArray(),
            diagnostics = laws.Loader.Diagnostics.Select(d => new { file = d.SourceFile, message = d.Message })
        });
    }

    private async Task HandlePostLawsValidate(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var code = body.GetString("code") ?? "";
        var exclude = body.GetString("fileName") is { } fn && fn.Length > 0
            ? LawService.ResolveUserLawPath(fn)
            : null;
        var (ok, errors) = await laws.Loader.ValidateAgainstRegistryAsync(code, laws.Registry, exclude);
        await WriteSuccess(response, new { valid = ok, errors });
    }

    private async Task HandlePostLawsAdd(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var code = body.GetString("code") ?? "";
        var fileName = body.GetString("fileName") ?? "custom.csx";
        var (ok, error) = await laws.AppendUserLawSourceAsync(fileName, code);
        if (!ok)
        {
            await WriteSuccess(response, new { valid = false, errors = error?.Split("; ") ?? [] });
            return;
        }

        var path = LawService.ResolveUserLawPath(fileName);
        await WriteSuccess(response, new { valid = true, path, message = "Law appended." });
    }

    private async Task HandlePostLawsReplace(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var fileName = body.GetString("fileName") ?? "custom.csx";
        var code = body.GetString("code") ?? "";
        var (ok, errors, path) = await laws.ReplaceUserLawFileAsync(fileName, code);
        if (!ok)
        {
            await WriteSuccess(response, new { valid = false, errors, path });
            return;
        }

        await WriteSuccess(response, new { valid = true, path, message = "Law file replaced." });
    }

    private async Task HandlePostLawsDelete(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var fileName = body.GetString("fileName");
        var path = body.GetString("path");
        var deleted = !string.IsNullOrWhiteSpace(path)
            ? await laws.DeleteUserLawFileAsync(path)
            : !string.IsNullOrWhiteSpace(fileName)
                ? await laws.DeleteUserLawByFileNameAsync(fileName!)
                : false;

        if (!deleted)
        {
            await WriteError(response, 404, "User Law file not found or not deletable.");
            return;
        }

        await WriteSuccess(response, new { message = "Law file deleted." });
    }

    private async Task HandlePostLawsCheck(HttpListenerRequest request, HttpListenerResponse response)
    {
        if (_context.Laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var nameFilter = body.GetString("nameFilter");
        var allLoaded = body.GetBool("allLoaded", true);
        var includeTraffic = body.GetBool("includeTraffic", false);
        if (body.GetBool("resetMemory", false))
            _context.Laws.ResetMemory();
        var scope = allLoaded ? LawCheckScope.AllLoaded : LawCheckScope.ScriptConsoleDeclared;
        var summary = await CheckLawsOnUiAsync(nameFilter, scope, includeTraffic);
        await WriteSuccess(response, LawSummaryPayload(summary));
    }

    private async Task HandleGetLawProposals(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        await WriteSuccess(response, new
        {
            proposals = laws.Proposals.Proposals.Select(LawProposalPayload)
        });
    }

    internal static object LawProposalPayload(LawProposal p) => new
    {
        id = p.Id,
        title = p.Title,
        source = p.Source,
        kind = p.Kind,
        score = p.Score,
        similarityKey = p.SimilarityKey,
        host = p.Host,
        pages = p.Pages,
        observations = p.Observations,
        counterexamples = p.Counterexamples,
        rationale = p.Rationale,
        evidence = p.Evidence,
        code = p.Code
    };

    private async Task HandleGetLawsReport(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var query = ApiQuery(request);
        var format = (query["format"] ?? "json").Trim().ToLowerInvariant();
        if (!LawReport.IsKnownFormat(format))
        {
            await WriteError(response, 400, "format must be json, markdown, html or junit");
            return;
        }

        var report = laws.BuildReport();
        var content = report.Render(format);

        string? savedPath = null;
        var path = query["path"];
        if (!string.IsNullOrWhiteSpace(path))
        {
            if (!ExportPathGuard.TryResolve(path, SafeMode, out var full, out var guardError))
            {
                await WriteError(response, 400, guardError ?? "Export path rejected.");
                return;
            }
            try
            {
                var dir = Path.GetDirectoryName(full);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                await File.WriteAllTextAsync(full, content, new System.Text.UTF8Encoding(false));
                savedPath = full;
            }
            catch (Exception ex)
            {
                await WriteError(response, 400, $"Failed to write report: {ex.Message}");
                return;
            }
        }

        await WriteSuccess(response, new
        {
            format,
            path = savedPath,
            summary = report.SummaryLine,
            passed = report.PassedCount,
            failed = report.FailedCount,
            errors = report.ErrorCount,
            notExercised = report.NotExercisedCount,
            report = format == "json" ? report.ToPayload() : null,
            content = format == "json" ? null : content
        });
    }

    private async Task HandlePostLawsMine(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var minObservations = Math.Clamp(body.GetInt("minObservations", 5), 1, 1000);
        var proposals = laws.MineNow(minObservations);
        await WriteSuccess(response, new
        {
            count = proposals.Count,
            proposals = proposals.Select(LawProposalPayload)
        });
    }

    private async Task HandlePostLawProposalAccept(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var id = body.GetString("id") ?? "";
        Trowser.Security.Severity? severity = null;
        var severityText = body.GetString("severity");
        if (!string.IsNullOrWhiteSpace(severityText))
        {
            if (!Enum.TryParse<Trowser.Security.Severity>(severityText, ignoreCase: true, out var parsed) || !Enum.IsDefined(parsed))
            {
                await WriteError(response, 400, "\"severity\" must be one of: " + string.Join(", ", Enum.GetNames<Trowser.Security.Severity>()));
                return;
            }
            severity = parsed;
        }

        var accepted = await laws.AcceptProposalAsync(id, severity);
        if (accepted == null)
        {
            await WriteError(response, 404, "Proposal not found");
            return;
        }

        await WriteSuccess(response, new { path = accepted.Value.Path, message = "Proposal accepted into user Laws." });
    }

    private async Task HandlePostLawProposalReject(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var id = body.GetString("id") ?? "";
        if (string.IsNullOrWhiteSpace(id))
        {
            await WriteError(response, 400, "Provide \"id\" of the proposal to reject.");
            return;
        }

        if (!laws.Proposals.Reject(id, similar: body.GetBool("similar", false)))
        {
            await WriteError(response, 404, "Proposal not found");
            return;
        }

        await WriteSuccess(response, new { message = body.GetBool("similar", false)
            ? "Proposal rejected; similar proposals will not be offered again."
            : "Proposal rejected." });
    }

    /// <summary>Empties the proposal list without recording accept/reject decisions; mining starts over.</summary>
    private async Task HandlePostLawProposalsClear(HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var cleared = laws.ClearProposals();
        await WriteSuccess(response, new { cleared, message = $"Cleared {cleared} proposal(s). Nothing was recorded as accepted or rejected." });
    }

    private async Task HandlePostLawsAuthor(HttpListenerRequest request, HttpListenerResponse response)
    {
        var laws = _context.Laws;
        if (laws == null)
        {
            await WriteError(response, 500, "Law service not initialized");
            return;
        }

        var body = await ReadJsonBody(request);
        var mode = body.GetString("mode") ?? "author";
        var author = laws.CreateAuthor();

        switch (mode.ToLowerInvariant())
        {
            case "fromfinding":
            {
                if (!body.HasProperty("fromFinding") && !body.HasProperty("findingId"))
                {
                    await WriteError(response, 400, "fromFinding (finding id) is required for mode fromfinding.");
                    return;
                }

                var findingId = body.HasProperty("fromFinding")
                    ? body.GetInt("fromFinding")
                    : body.GetInt("findingId");
                if (findingId <= 0)
                {
                    await WriteError(response, 400, "fromFinding must be a positive finding id.");
                    return;
                }

                var shadow = _context.SecurityShadow;
                if (shadow == null)
                {
                    await WriteError(response, 500, "Shadow is not initialized.");
                    return;
                }

                var finding = shadow.GetFindings().FirstOrDefault(f => f.Id == findingId);
                if (finding == null)
                {
                    await WriteError(response, 404, $"Finding {findingId} not found.");
                    return;
                }

                var code = LawCodeGenerator.FromFinding(finding);
                var (compiles, errors) = await laws.Loader.ValidateAgainstRegistryAsync(code, laws.Registry);
                var stub = LawCodeGenerator.IsStub(code);
                await WriteSuccess(response, new
                {
                    valid = compiles && !stub,
                    compiles,
                    stub,
                    code,
                    errors = StubAwareErrors(errors, stub),
                    findingId = finding.Id,
                    title = finding.Title
                });
                return;
            }
            case "explain":
            {
                var lawName = body.GetString("lawName") ?? body.GetString("name") ?? "Law";
                var detail = body.GetString("detail") ?? body.GetString("failure") ?? body.GetString("text") ?? "";
                var (ok, explanation, error) = await author.ExplainViolationAsync(lawName, detail);
                if (!ok)
                    await WriteError(response, 400, error ?? "Explain failed.");
                else
                    await WriteSuccess(response, new { explanation });
                return;
            }
            case "refine":
            {
                var code = body.GetString("code") ?? "";
                var notes = body.GetString("notes");
                var (ok, refined, errors) = string.IsNullOrWhiteSpace(notes)
                    ? await author.RefineAsync(code)
                    : await author.RefineMinedProposalAsync(code, notes);
                await WriteSuccess(response, new { valid = ok, code = refined, errors });
                return;
            }
            case "context":
            {
                var context = body.GetString("context") ?? body.GetString("text") ?? "";
                var page = body.GetBool("grounded", true) ? await laws.BuildAuthoringContextAsync() : null;
                var (ok, code, errors) = await author.ProposeFromContextAsync(context, page);
                await WriteAuthored(response, ok, code, errors, page != null);
                return;
            }
            default:
            {
                var text = body.GetString("text") ?? body.GetString("prompt") ?? "";
                var page = body.GetBool("grounded", true) ? await laws.BuildAuthoringContextAsync() : null;
                var (ok, code, errors) = await author.AuthorAsync(text, page);
                await WriteAuthored(response, ok, code, errors, page != null);
                return;
            }
        }
    }

    private async Task WriteAuthored(HttpListenerResponse response, bool compiles, string code, IReadOnlyList<string> errors, bool grounded)
    {
        var stub = LawCodeGenerator.IsStub(code);
        await WriteSuccess(response, new
        {
            valid = compiles && !stub,
            compiles,
            stub,
            grounded,
            code,
            errors = StubAwareErrors(errors, stub)
        });
    }

    /// <summary>A placeholder compiles but checks nothing; say so instead of returning an empty error list.</summary>
    private static IReadOnlyList<string> StubAwareErrors(IReadOnlyList<string> errors, bool stub) =>
        stub
            ? [.. errors, "Placeholder Law: it passes on every page until the TODO line is replaced with a real check. Do not accept it as is."]
            : errors;
}
