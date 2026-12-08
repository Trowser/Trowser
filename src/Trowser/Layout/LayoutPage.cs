using System.IO;
using System.Reflection;
using System.Text.Json;
using Microsoft.Web.WebView2.Wpf;

namespace Trowser.Layout;

/// <summary>The page went away (navigation or reload) while the audit was running.</summary>
public sealed class LayoutPageNavigatedException : InvalidOperationException
{
    public LayoutPageNavigatedException(string message) : base(message) { }
}

/// <summary>Talks to layout-audit.js in the page through CDP Runtime.evaluate (bypasses page CSP, supports async).</summary>
internal sealed class LayoutPage
{
    private const string ResourceName = "Trowser.Layout.layout-audit.js";
    private const string MissingMarker = "__TROWSER_LAYOUT_MISSING__";
    private static readonly Lazy<string> Library = new(LoadLibrary);

    private readonly WebView2 _webView;

    public LayoutPage(WebView2 webView) => _webView = webView;

    public static TimeSpan MeasureTimeout { get; set; } = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan ShortTimeout = TimeSpan.FromSeconds(15);

    private static string LoadLibrary()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName)
                           ?? throw new InvalidOperationException($"Embedded resource {ResourceName} is missing.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    public async Task<LayoutRawBegin> BeginAsync(IEnumerable<(int Ref, string Selector)> refs, CancellationToken ct)
    {
        await EvaluateAsync(Library.Value, ShortTimeout, ct);
        var cfg = JsonSerializer.Serialize(new { refs = refs.Select(r => new object[] { r.Ref, r.Selector }) });
        var json = await EvaluateAsync(
            $"(function(){{ var L = window.__trowserLayout; return L ? L.begin({cfg}) : '{MissingMarker}'; }})()",
            ShortTimeout, ct);
        ThrowIfMissing(json);
        return LayoutRawJson.Parse<LayoutRawBegin>(json);
    }

    public async Task<LayoutRawMeasure> MeasureAsync(bool recordBaseline, int scrollScreens, bool hits, bool focus, CancellationToken ct)
    {
        var opts = JsonSerializer.Serialize(new { recordBaseline, scrollScreens, hits, focus });
        var json = await CallAsync($"L.measure({opts})", MeasureTimeout, ct);
        return LayoutRawJson.Parse<LayoutRawMeasure>(json);
    }

    public async Task<LayoutRawStress> ApplyStressAsync(string kind, CancellationToken ct) =>
        LayoutRawJson.Parse<LayoutRawStress>(await CallAsync($"L.applyStress({JsonSerializer.Serialize(kind)})", ShortTimeout, ct));

    public async Task<LayoutRawRestore> RestoreStressAsync(CancellationToken ct) =>
        LayoutRawJson.Parse<LayoutRawRestore>(await CallAsync("L.restoreStress()", ShortTimeout, ct));

    public async Task<bool> MarkEvidenceAsync(int id, CancellationToken ct) =>
        await CallAsync($"L.markEvidence({id})", ShortTimeout, ct) == "OK";

    public Task ClearEvidenceAsync(bool keepScroll, CancellationToken ct) =>
        CallAsync($"L.clearEvidence({(keepScroll ? "true" : "false")})", ShortTimeout, ct);

    public Task RestoreScrollAsync(CancellationToken ct) => CallAsync("L.restoreScroll()", ShortTimeout, ct);

    public async Task<LayoutRawBreakpoints> BreakpointsAsync(CancellationToken ct) =>
        LayoutRawJson.Parse<LayoutRawBreakpoints>(await CallAsync("L.breakpoints()", ShortTimeout, ct));

    /// <summary>Undoes stress changes and removes the library. Returns null when the page no longer has it.</summary>
    public async Task<LayoutRawRestore?> EndAsync(CancellationToken ct)
    {
        try
        {
            return LayoutRawJson.Parse<LayoutRawRestore>(await CallAsync("L.end()", ShortTimeout, ct));
        }
        catch (LayoutPageNavigatedException)
        {
            return null;
        }
    }

    /// <summary>Makes :focus match even when the WebView window is not focused or not visible.</summary>
    public Task SetFocusEmulationAsync(bool enabled) =>
        CdpAsync("Emulation.setFocusEmulationEnabled", JsonSerializer.Serialize(new { enabled }));

    public Task SetScrollbarsHiddenAsync(bool hidden) =>
        CdpAsync("Emulation.setScrollbarsHidden", JsonSerializer.Serialize(new { hidden }));

    public async Task<double> GetZoomFactorAsync() =>
        await _webView.Dispatcher.InvokeAsync(() => _webView.ZoomFactor);

    public async Task SetZoomFactorAsync(double zoom) =>
        await _webView.Dispatcher.InvokeAsync(() => _webView.ZoomFactor = zoom);

    private async Task<string> CallAsync(string call, TimeSpan timeout, CancellationToken ct)
    {
        var json = await EvaluateAsync(
            $"(async function(){{ var L = window.__trowserLayout; if (!L || !L.state) return '{MissingMarker}'; return await {call}; }})()",
            timeout, ct);
        ThrowIfMissing(json);
        return json;
    }

    private static void ThrowIfMissing(string value)
    {
        if (value == MissingMarker)
            throw new LayoutPageNavigatedException("The page navigated or reloaded during the layout audit.");
    }

    private static bool IsNavigationError(string message) =>
        message.Contains("Execution context was destroyed", StringComparison.OrdinalIgnoreCase)
        || message.Contains("Inspected target navigated", StringComparison.OrdinalIgnoreCase)
        || message.Contains("Cannot find context", StringComparison.OrdinalIgnoreCase);

    private async Task CdpAsync(string method, string json)
    {
        var task = await _webView.Dispatcher.InvokeAsync(() => _webView.CoreWebView2.CallDevToolsProtocolMethodAsync(method, json));
        await task.WaitAsync(ShortTimeout);
    }

    private async Task<string> EvaluateAsync(string expression, TimeSpan timeout, CancellationToken ct)
    {
        var request = JsonSerializer.Serialize(new { expression, awaitPromise = true, returnByValue = true });
        var task = await _webView.Dispatcher.InvokeAsync(() =>
            _webView.CoreWebView2.CallDevToolsProtocolMethodAsync("Runtime.evaluate", request));
        string response;
        try
        {
            response = await task.WaitAsync(timeout, ct);
        }
        catch (TimeoutException)
        {
            throw new InvalidOperationException($"The page did not answer within {timeout.TotalSeconds:0} seconds.");
        }
        catch (Exception e) when (e is not OperationCanceledException && IsNavigationError(e.Message))
        {
            throw new LayoutPageNavigatedException("The page navigated or reloaded during the layout audit.");
        }

        using var doc = JsonDocument.Parse(response);
        var root = doc.RootElement;
        if (root.TryGetProperty("exceptionDetails", out var details) && details.ValueKind == JsonValueKind.Object)
        {
            var msg = details.TryGetProperty("exception", out var ex) && ex.TryGetProperty("description", out var d)
                ? d.GetString()
                : details.TryGetProperty("text", out var t) ? t.GetString() : null;
            var firstLine = (msg ?? "script error").Split('\n')[0].Trim();
            if (IsNavigationError(firstLine))
                throw new LayoutPageNavigatedException("The page navigated or reloaded during the layout audit.");
            throw new InvalidOperationException($"Layout script error: {firstLine}");
        }

        if (root.TryGetProperty("result", out var result) && result.TryGetProperty("value", out var value))
        {
            return value.ValueKind switch
            {
                JsonValueKind.String => value.GetString() ?? "",
                JsonValueKind.Null or JsonValueKind.Undefined => "",
                _ => value.GetRawText()
            };
        }
        return "";
    }
}
