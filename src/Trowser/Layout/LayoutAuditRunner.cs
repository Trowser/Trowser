using System.Diagnostics;
using System.IO;
using Trowser.Automation;

namespace Trowser.Layout;

/// <summary>
/// Runs layout passes on the active tab: changes viewport, zoom or text (stress), measures with layout-audit.js,
/// and puts everything back afterwards (viewport, zoom, reduced motion, scroll, screen curtain).
/// </summary>
public sealed class LayoutAuditRunner
{
    private readonly AutomationContext _ctx;

    public LayoutAuditRunner(AutomationContext ctx) => _ctx = ctx;

    public async Task<LayoutResult> RunAsync(LayoutOptions options, CancellationToken cancellationToken = default)
    {
        var plan = LayoutPasses.Parse(options.Passes);
        var run = new Run(_ctx, options, plan, cancellationToken);
        return await run.ExecuteAsync();
    }

    private sealed class Run
    {
        private readonly AutomationContext _ctx;
        private readonly LayoutOptions _options;
        private readonly LayoutPassPlan _plan;
        private readonly CancellationToken _ct;
        private readonly LayoutPage _page;
        private readonly Microsoft.Web.WebView2.Wpf.WebView2 _webView;

        private readonly List<string> _warnings = new();
        private readonly List<LayoutPassResult> _passResults = new();
        private readonly List<LayoutFinding> _findings = new();
        private readonly List<string> _passOrder = new();
        private readonly HashSet<string> _silent = new(StringComparer.Ordinal);
        private readonly HashSet<string> _evidenceKeys = new(StringComparer.Ordinal);
        private readonly List<int> _breakpointWidths = new();
        private int _evidenceCount;
        private int _evidenceFailures;
        private int _controlsTested;
        private int _baselineHeight;
        private string _url = "";
        private string _title = "";

        private const int TouchWidth = 768;
        private (int Width, int Height)? _savedViewport;
        private bool _scrollbarsHidden;
        private double _savedZoom = 1.0;
        private string? _savedReducedMotion;
        private bool _curtain;
        private bool _viewportChanged;
        private bool _zoomChanged;
        private bool _motionChanged;
        private bool _focusEmulated;
        private bool _begun;
        private bool _needsRebaseline;

        public Run(AutomationContext ctx, LayoutOptions options, LayoutPassPlan plan, CancellationToken ct)
        {
            _ctx = ctx;
            _options = options;
            _plan = plan;
            _ct = ct;
            _webView = ctx.ActiveTab.WebView;
            _page = new LayoutPage(_webView);
        }

        public async Task<LayoutResult> ExecuteAsync()
        {
            var sw = Stopwatch.StartNew();
            _savedViewport = _ctx.ViewportOverride;
            _savedReducedMotion = _ctx.Emulation.ReducedMotion;
            _savedZoom = await _page.GetZoomFactorAsync();
            _curtain = _ctx.ScreenCurtainEnabled;

            try
            {
                await _ctx.WaitForIdle(500, 5000);
                await PrepareAsync();

                var refs = _ctx.ActiveTab.GetRefSelectorPairs().Where(p => !p.Selector.Contains(">>>", StringComparison.Ordinal));
                var begin = await _page.BeginAsync(refs, _ct);
                _begun = true;
                _url = begin.Url;
                if (!begin.HasBody)
                {
                    _warnings.Add("The page has no body element; nothing was audited.");
                    return Build(sw);
                }

                var passes = new Queue<LayoutPass>(_plan.Passes);
                var baseline = passes.Dequeue();
                if (!_plan.CurrentRequested)
                    _silent.Add(baseline.Name);
                var current = await RunPassAsync(baseline);
                if (current == null)
                    return Build(sw);

                var rest = passes.ToList();
                if (_plan.Breakpoints)
                    rest = LayoutPasses.Order(rest.Concat(await BreakpointPassesAsync(rest, current)));

                foreach (var pass in rest)
                {
                    _ct.ThrowIfCancellationRequested();
                    await RunPassAsync(pass);
                }
            }
            catch (LayoutPageNavigatedException ex)
            {
                _warnings.Add(ex.Message + " Results are from the passes that finished before that.");
            }
            finally
            {
                await RestoreAsync();
            }

            return Build(sw);
        }

        private async Task PrepareAsync()
        {
            if (_curtain)
                await _ctx.ScreenCurtain.RemoveAsync(_webView);
            if (!string.Equals(_savedReducedMotion, "reduce", StringComparison.OrdinalIgnoreCase))
            {
                await _ctx.SetEmulation(new EmulationUpdate { ReducedMotion = "reduce" });
                _motionChanged = true;
            }
            await _page.SetFocusEmulationAsync(true);
            _focusEmulated = true;
        }

        /// <summary>Runs one pass. Returns its measurement, or null when it failed.</summary>
        private async Task<LayoutRawMeasure?> RunPassAsync(LayoutPass pass)
        {
            var psw = Stopwatch.StartNew();
            var stressApplied = false;
            try
            {
                await ApplyAsync(pass);
                if (pass.IsStress)
                {
                    if (_needsRebaseline)
                    {
                        await _page.MeasureAsync(recordBaseline: true, scrollScreens: 0, hits: false, focus: false, _ct);
                        _needsRebaseline = false;
                    }
                    var stress = await _page.ApplyStressAsync(pass.StressName!, _ct);
                    stressApplied = true;
                    if (stress.Changed == 0)
                        _warnings.Add($"The {pass.Name} pass changed nothing on this page.");
                }

                var m = await _page.MeasureAsync(
                    recordBaseline: pass.Kind == LayoutPassKind.Current,
                    ScrollScreensFor(pass), _options.HitTest, _options.FocusCheck, _ct);
                CheckSamePage(m);

                if (pass.Kind == LayoutPassKind.Current)
                    NoteBaseline(m);

                var found = LayoutRules.FromMeasure(m, pass);
                if (_options.Evidence && !string.IsNullOrEmpty(_options.EvidenceDirectory))
                    found = await CaptureEvidenceAsync(found, pass);

                if (stressApplied)
                {
                    stressApplied = false;
                    var restored = await _page.RestoreStressAsync(_ct);
                    foreach (var p in restored.Problems)
                        _warnings.Add($"{pass.Name}: {p}");
                }

                _findings.AddRange(found);
                _passOrder.Add(pass.Name);
                foreach (var w in m.Warnings)
                    AddWarning(w);
                _controlsTested = Math.Max(_controlsTested, m.ControlsTested);

                if (!_silent.Contains(pass.Name))
                {
                    _passResults.Add(new LayoutPassResult
                    {
                        Name = pass.Name,
                        Kind = pass.Kind.ToString(),
                        ViewportWidth = m.ViewportW,
                        ViewportHeight = m.ViewportH,
                        Findings = found.Count,
                        ControlsTested = m.ControlsTested,
                        DurationMs = (int)psw.ElapsedMilliseconds
                    });
                    if (pass.Kind == LayoutPassKind.Breakpoint)
                        _breakpointWidths.Add(pass.Width);
                }
                _ctx.Log($"Layout {pass.Name} ({m.ViewportW}×{m.ViewportH}): {found.Count} raw finding(s), {psw.Elapsed.TotalSeconds:0.0}s");
                return m;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                if (stressApplied)
                {
                    try { await _page.RestoreStressAsync(CancellationToken.None); }
                    catch { /* reported by EndAsync */ }
                }
                var navigated = ex is LayoutPageNavigatedException;
                var message = ex is ArgumentOutOfRangeException a ? a.Message.Split(" (Parameter")[0] : ex.Message;
                _passResults.Add(new LayoutPassResult
                {
                    Name = pass.Name,
                    Kind = pass.Kind.ToString(),
                    ViewportWidth = pass.Width,
                    ViewportHeight = pass.Height,
                    Status = "failed",
                    Error = message,
                    DurationMs = (int)psw.ElapsedMilliseconds
                });
                if (navigated)
                    throw;
                _warnings.Add($"The {pass.Name} pass failed: {message}");
                _ctx.Log($"Layout pass '{pass.Name}' failed: {message}");
                return null;
            }
        }

        private async Task ApplyAsync(LayoutPass pass)
        {
            switch (pass.Kind)
            {
                case LayoutPassKind.Viewport:
                case LayoutPassKind.Breakpoint:
                case LayoutPassKind.Zoom:
                    await RestoreZoomAsync();
                    await SetTouchScrollbarsAsync(pass.Width is > 0 and < TouchWidth);
                    if (pass.Width == 0)
                        await _ctx.ResetViewport();
                    else
                        await _ctx.SetViewport(pass.Width, pass.Height);
                    _viewportChanged = true;
                    _needsRebaseline = true;
                    break;
                case LayoutPassKind.RealZoom:
                    await RestoreViewportAsync();
                    await SetTouchScrollbarsAsync(false);
                    await _page.SetZoomFactorAsync(Math.Max(2.0, _savedZoom * 2));
                    _zoomChanged = true;
                    _needsRebaseline = true;
                    break;
                default:
                    await RestoreViewportAsync();
                    await RestoreZoomAsync();
                    await SetTouchScrollbarsAsync(false);
                    break;
            }
        }

        /// <summary>
        /// Phones and tablets draw overlay scrollbars; a classic 15px scrollbar at 320px would make
        /// layouts built for that width scroll sideways.
        /// </summary>
        private async Task SetTouchScrollbarsAsync(bool hidden)
        {
            if (hidden == _scrollbarsHidden)
                return;
            await _page.SetScrollbarsHiddenAsync(hidden);
            _scrollbarsHidden = hidden;
        }

        /// <summary>
        /// scrollScreens counts screens at the current size; smaller viewports scroll more often so every pass
        /// hit-tests about the same stretch of the page.
        /// </summary>
        private int ScrollScreensFor(LayoutPass pass)
        {
            var screens = Math.Clamp(_options.ScrollScreens, 0, 20);
            if (screens == 0 || _baselineHeight <= 0)
                return screens;
            var height = pass.Kind == LayoutPassKind.RealZoom
                ? _baselineHeight / Math.Max(2.0, _savedZoom * 2) * _savedZoom
                : pass.Height > 0 ? pass.Height : _baselineHeight;
            if (height >= _baselineHeight)
                return screens;
            return Math.Min(20, (int)Math.Ceiling((screens + 1) * (double)_baselineHeight / height) - 1);
        }

        private void NoteBaseline(LayoutRawMeasure m)
        {
            _url = string.IsNullOrEmpty(m.Url) ? _url : m.Url;
            _title = m.Title;
            _baselineHeight = m.ViewportH;
            if (_options.HitTest && m.ControlsUntested > 0)
                _warnings.Add($"{m.ControlsUntested} control(s) further down the page were not hit-tested; raise scrollScreens (now {_options.ScrollScreens}) to include them.");
            if (m.TextNodes == 0)
                _warnings.Add("The page has no text to check: it may be blank, still loading, or drawn in a canvas or iframes.");
            if (m.Iframes > 0)
                _warnings.Add($"{m.Iframes} large iframe(s) on the page were not audited; audit their pages separately.");
        }

        private void CheckSamePage(LayoutRawMeasure m)
        {
            if (string.IsNullOrEmpty(_url) || string.IsNullOrEmpty(m.Url))
                return;
            static string Strip(string u) { var h = u.IndexOf('#'); return h >= 0 ? u[..h] : u; }
            if (!string.Equals(Strip(_url), Strip(m.Url), StringComparison.Ordinal))
                throw new LayoutPageNavigatedException($"The page changed address during the layout audit (now {m.Url}).");
        }

        private async Task<List<LayoutPass>> BreakpointPassesAsync(List<LayoutPass> planned, LayoutRawMeasure current)
        {
            var bp = await _page.BreakpointsAsync(_ct);
            if (bp.BlockedSheets > 0)
                _warnings.Add($"{bp.BlockedSheets} stylesheet(s) could not be read (cross-origin), so their breakpoints were not tested.");
            var tested = planned.Where(p => p.Width > 0).Select(p => p.Width).Append(current.ViewportW);
            var edges = LayoutPasses.SelectBreakpointEdges(bp.Min, bp.Max, tested);
            if (edges.Count == 0)
            {
                _warnings.Add("No CSS breakpoints to test (none found, or all are close to widths already tested).");
                return [];
            }
            var height = Math.Clamp(current.ViewportH, 200, 4320);
            return edges.Select(w => new LayoutPass($"breakpoint-{w}", LayoutPassKind.Breakpoint, w, height)).ToList();
        }

        private async Task<List<LayoutFinding>> CaptureEvidenceAsync(List<LayoutFinding> found, LayoutPass pass)
        {
            if (pass.IsSpeculative)
                return found;
            var max = Math.Clamp(_options.MaxEvidence, 0, 50);
            var result = new List<LayoutFinding>(found.Count);
            foreach (var f in found)
            {
                if (_evidenceCount >= max || f.Severity < LayoutSeverity.Medium || f.NodeId <= 0 || !_evidenceKeys.Add(f.MergeKey))
                {
                    result.Add(f);
                    continue;
                }
                var path = await CaptureOneAsync(f, pass);
                result.Add(path != null ? f with { EvidencePath = path } : f);
            }
            return result;
        }

        private async Task<string?> CaptureOneAsync(LayoutFinding f, LayoutPass pass)
        {
            try
            {
                await _page.RestoreScrollAsync(_ct);
                if (!await _page.MarkEvidenceAsync(f.NodeId, _ct))
                {
                    AddWarning($"Evidence skipped for {f.Selector}: element is not visible in the viewport after scrolling.");
                    return null;
                }
                var bytes = await _ctx.ScreenshotElementToBytes("[data-trowser-layout-evidence]", 24, "jpeg", 75);
                if (bytes.Length > 0 && await _webView.Dispatcher.InvokeAsync(() => ImageComparer.IsNearlyUniform(bytes)))
                {
                    AddWarning($"Evidence unusable for {f.Selector}: screenshot was blank (target may be off-screen or clipped).");
                    return null;
                }
                var dir = _options.EvidenceDirectory!;
                Directory.CreateDirectory(dir);
                _evidenceCount++;
                var path = Path.Combine(dir, $"layout-{DateTime.Now:yyyyMMdd-HHmmss}-{_evidenceCount:00}.jpg");
                await File.WriteAllBytesAsync(path, bytes, _ct);
                if (_options.AttachEvidenceAsync != null)
                    await _options.AttachEvidenceAsync(path, $"Layout ({pass.Name}): {f.Title} — {f.Selector}");
                return path;
            }
            catch (LayoutPageNavigatedException)
            {
                throw;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _evidenceFailures++;
                return null;
            }
            finally
            {
                try { await _page.ClearEvidenceAsync(keepScroll: false, CancellationToken.None); }
                catch (LayoutPageNavigatedException) { }
            }
        }

        private async Task RestoreViewportAsync()
        {
            if (!_viewportChanged)
                return;
            if (_savedViewport is { } v)
                await _ctx.SetViewport(v.Width, v.Height);
            else
                await _ctx.ResetViewport();
            _viewportChanged = false;
        }

        private async Task RestoreZoomAsync()
        {
            if (!_zoomChanged)
                return;
            await _page.SetZoomFactorAsync(_savedZoom);
            _zoomChanged = false;
        }

        private async Task RestoreAsync()
        {
            await Try("viewport", RestoreViewportAsync);
            await Try("zoom", RestoreZoomAsync);
            await Try("scrollbars", () => SetTouchScrollbarsAsync(false));
            if (_motionChanged)
                await Try("reduced motion", () => _ctx.SetEmulation(new EmulationUpdate { ReducedMotion = _savedReducedMotion ?? "" }));
            if (_begun)
            {
                await Try("page changes", async () =>
                {
                    var end = await _page.EndAsync(CancellationToken.None);
                    if (end != null)
                        foreach (var p in end.Problems)
                            AddWarning($"Cleanup: {p}");
                });
            }
            if (_focusEmulated)
                await Try("focus emulation", () => _page.SetFocusEmulationAsync(false));
            if (_curtain)
                await Try("screen curtain", () => _ctx.ScreenCurtain.ApplyAsync(_webView));
        }

        private async Task Try(string what, Func<Task> action)
        {
            try
            {
                await action();
            }
            catch (Exception ex)
            {
                AddWarning($"Could not restore {what}: {ex.Message}");
            }
        }

        private void AddWarning(string warning)
        {
            if (!_warnings.Contains(warning))
                _warnings.Add(warning);
        }

        private LayoutResult Build(Stopwatch sw)
        {
            if (_evidenceFailures > 0)
                AddWarning($"{_evidenceFailures} evidence screenshot(s) could not be taken (element off screen or window not rendering).");

            var merged = LayoutRules.Merge(_findings, _passOrder, _silent);
            var findings = LayoutRules.Sort(LayoutRules.Group(merged, _passOrder), _passOrder);
            return new LayoutResult
            {
                Url = _url,
                Title = _title,
                Findings = findings,
                Passes = _passResults,
                BreakpointWidthsTested = _breakpointWidths,
                Warnings = _warnings,
                ControlsTested = _controlsTested,
                DurationMs = (int)sw.ElapsedMilliseconds,
                Summary = LayoutRules.Summary(findings, _passResults, _warnings.Count)
            };
        }
    }
}
