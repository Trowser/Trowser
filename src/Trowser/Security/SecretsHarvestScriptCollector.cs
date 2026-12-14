using System.Collections.Concurrent;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Trowser.Automation;

namespace Trowser.Security;

/// <summary>
/// Collects script text for the secrets harvest: external scripts from the DOM and the session network
/// log (reusing captured bodies when complete, refetching in parallel otherwise), inline scripts, and SSR
/// state blobs. Ordered first-party → same-site → third-party, within a time budget.
/// </summary>
internal static class SecretsHarvestScriptCollector
{
    public enum Party { FirstParty, SameSite, ThirdParty }

    public sealed class ScriptSource
    {
        public string Location { get; init; } = "";
        /// <summary><c>js-bundle</c>, <c>inline-script</c>, or <c>ssr-blob</c>.</summary>
        public string Kind { get; init; } = "js-bundle";
        public Party Party { get; init; }
        public string Text { get; set; } = "";
        public bool FromCapture { get; init; }
        public bool Truncated { get; set; }
    }

    public sealed class PageProbe
    {
        public string Href { get; set; } = "";
        public string Title { get; set; } = "";
        public int TextLength { get; set; } = -1;
        public List<string> ScriptUrls { get; } = [];
        public List<(string Kind, string Name, string Text)> Inline { get; } = [];
    }

    public sealed class CollectResult
    {
        public List<ScriptSource> Sources { get; } = [];
        public int Discovered { get; set; }
        public int FirstPartyDiscovered { get; set; }
        public int FirstPartyScanned { get; set; }
        public int SkippedThirdParty { get; set; }
        public int SkippedHosts { get; set; }
        public int SkippedCap { get; set; }
        public int FromCapture { get; set; }
        public int Refetched { get; set; }
        public int FromCache { get; set; }
        public int FetchFailed { get; set; }
        public bool BudgetExhausted { get; set; }
        public List<string> Warnings { get; } = [];
    }

    private const int MaxInlineChars = 1_000_000;
    private const int MaxFetchConcurrency = 6;
    private const int MaxTextCacheEntries = 400;

    /// <summary>Library, analytics, consent, and widget hosts: public code with no app secrets.</summary>
    internal static readonly string[] SkipHostSuffixes =
    [
        "googletagmanager.com", "google-analytics.com", "gstatic.com", "doubleclick.net",
        "googlesyndication.com", "googleadservices.com", "cookielaw.org", "onetrust.com", "cookiebot.com",
        "js.stripe.com", "maps.googleapis.com", "connect.facebook.net", "hotjar.com", "cdn.segment.com",
        "cdnjs.cloudflare.com", "jsdelivr.net", "unpkg.com", "code.jquery.com", "ajax.googleapis.com",
        "bootstrapcdn.com", "hcaptcha.com", "challenges.cloudflare.com", "cloudflareinsights.com",
        "licdn.com", "platform.twitter.com", "bat.bing.com", "clarity.ms", "newrelic.com", "nr-data.net",
        "sentry-cdn.com", "optimizely.com", "intercom.io", "intercomcdn.com", "zdassets.com",
        "amplitude.com", "mxpnl.com", "hs-scripts.com", "hs-analytics.net", "adobedtm.com", "demdex.net",
        "heapanalytics.com", "browser-intake-datadoghq.com", "datadoghq-browser-agent.com",
        "braintreegateway.com", "paypalobjects.com", "apis.google.com", "ampproject.org",
        "recaptcha.net", "youtube.com", "ytimg.com", "vimeocdn.com"
    ];

    private static readonly Lazy<HttpClient> SharedHttp = new(() =>
    {
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = true,
            UseCookies = false,
            AutomaticDecompression = System.Net.DecompressionMethods.All,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        return new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    });

    private static readonly ConcurrentDictionary<string, string> FetchedTextCache = new(StringComparer.Ordinal);

    internal static void ClearCaches() => FetchedTextCache.Clear();

    private const string ProbeScript =
        """
        (function(){
          var out = { href: location.href, title: '', textLength: -1, scripts: [], inline: [] };
          try { out.title = document.title || ''; } catch(e) {}
          try { out.textLength = ((document.body && document.body.innerText) || '').length; } catch(e) {}
          var seen = Object.create(null), budget = 4000000;
          function push(kind, name, text) {
            if (!text || text.length < 20 || budget <= 0) return;
            if (text.length > 1000000) text = text.slice(0, 1000000);
            budget -= text.length;
            out.inline.push({ kind: kind, name: name, text: text });
          }
          try {
            document.querySelectorAll('script').forEach(function(s, i) {
              try {
                var src = s.getAttribute('src');
                if (src) {
                  var u = new URL(src, location.href).href;
                  if (!seen[u]) { seen[u] = 1; out.scripts.push(u); }
                  return;
                }
                if (out.inline.length >= 200) return;
                var type = (s.getAttribute('type') || '').toLowerCase();
                var name = s.id ? ('#' + s.id) : ('[' + i + ']');
                if (type.indexOf('json') >= 0 || s.id === '__NEXT_DATA__') push('ssr-blob', name, s.textContent || '');
                else if (type === '' || type === 'module' || type.indexOf('javascript') >= 0 || type.indexOf('ecmascript') >= 0)
                  push('inline-script', name, s.textContent || '');
              } catch(e) {}
            });
          } catch(e) {}
          ['__NUXT__','__INITIAL_STATE__','__APOLLO_STATE__','__CONFIG__','__PRELOADED_STATE__',
           '__RUNTIME_CONFIG__','__ENV__','_env_','__APP_CONFIG__'].forEach(function(n) {
            try {
              var v = window[n];
              if (v && typeof v === 'object') push('ssr-blob', 'window.' + n, JSON.stringify(v));
            } catch(e) {}
          });
          return JSON.stringify(out);
        })()
        """;

    public static async Task<PageProbe> ProbePageAsync(AutomationContext ctx)
    {
        var probe = new PageProbe();
        var json = await ctx.ExecuteJs(ProbeScript);
        if (string.IsNullOrWhiteSpace(json)) return probe;
        using var doc = JsonDocument.Parse(json);
        var r = doc.RootElement;
        if (r.ValueKind != JsonValueKind.Object) return probe;
        probe.Href = r.TryGetProperty("href", out var h) ? h.GetString() ?? "" : "";
        probe.Title = r.TryGetProperty("title", out var t) ? t.GetString() ?? "" : "";
        probe.TextLength = r.TryGetProperty("textLength", out var tl) && tl.TryGetInt32(out var n) ? n : -1;
        if (r.TryGetProperty("scripts", out var scripts) && scripts.ValueKind == JsonValueKind.Array)
        {
            foreach (var s in scripts.EnumerateArray())
            {
                var u = s.GetString();
                if (!string.IsNullOrEmpty(u) && Uri.TryCreate(u, UriKind.Absolute, out var uri)
                    && uri.Scheme is "http" or "https")
                    probe.ScriptUrls.Add(u);
            }
        }
        if (r.TryGetProperty("inline", out var inline) && inline.ValueKind == JsonValueKind.Array)
        {
            foreach (var i in inline.EnumerateArray())
            {
                var text = i.TryGetProperty("text", out var tx) ? tx.GetString() ?? "" : "";
                if (text.Length > MaxInlineChars) text = text[..MaxInlineChars];
                probe.Inline.Add((
                    i.TryGetProperty("kind", out var k) ? k.GetString() ?? "inline-script" : "inline-script",
                    i.TryGetProperty("name", out var nm) ? nm.GetString() ?? "" : "",
                    text));
            }
        }
        return probe;
    }

    public static Party Classify(string? host, string? scopeHost)
    {
        if (string.IsNullOrWhiteSpace(host) || string.IsNullOrWhiteSpace(scopeHost)) return Party.FirstParty;
        if (SecurityHostScope.Matches(host, scopeHost)) return Party.FirstParty;
        if (SecurityHostScope.IsWellKnownThirdPartyHost(host)) return Party.ThirdParty;
        return IsSameSite(host, scopeHost) ? Party.SameSite : Party.ThirdParty;
    }

    /// <summary>Same registrable domain (approximate: last two labels, three for <c>co.uk</c>-style suffixes).</summary>
    public static bool IsSameSite(string? hostA, string? hostB)
    {
        var a = RegistrableDomain(hostA);
        var b = RegistrableDomain(hostB);
        return a != null && b != null && a.Equals(b, StringComparison.OrdinalIgnoreCase);
    }

    internal static string? RegistrableDomain(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return null;
        var h = SecurityHostScope.NormalizeHostFilter(host).Trim().TrimEnd('.').ToLowerInvariant();
        if (System.Net.IPAddress.TryParse(h, out _)) return h;
        var labels = h.Split('.');
        if (labels.Length <= 2) return h;
        var take = labels[^1].Length == 2 && labels[^2].Length <= 3 && labels.Length >= 3 ? 3 : 2;
        return string.Join('.', labels[^take..]);
    }

    public static bool IsSkippedHost(string? host, IEnumerable<string>? extra = null)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        var h = host.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var suffix in SkipHostSuffixes.Concat(extra ?? []))
        {
            var s = suffix.Trim().TrimStart('.').ToLowerInvariant();
            if (s.Length == 0) continue;
            if (h.Equals(s, StringComparison.Ordinal) || h.EndsWith("." + s, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private static bool MatchesSkipHosts(string? host, List<string> skipHosts)
    {
        if (string.IsNullOrWhiteSpace(host) || skipHosts.Count == 0) return false;
        var h = host.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var raw in skipHosts)
        {
            var s = SecurityHostScope.NormalizeHostFilter(raw).Trim().TrimStart('*').TrimStart('.').ToLowerInvariant();
            if (s.Length == 0) continue;
            if (h.Equals(s, StringComparison.Ordinal) || h.EndsWith("." + s, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    internal static bool LooksLikeScriptUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
            return false;
        var path = uri.AbsolutePath;
        if (path.EndsWith(".js", StringComparison.OrdinalIgnoreCase)
            || path.EndsWith(".mjs", StringComparison.OrdinalIgnoreCase)
            || path.EndsWith(".cjs", StringComparison.OrdinalIgnoreCase))
            return true;
        var last = uri.Segments.Length > 0 ? Uri.UnescapeDataString(uri.Segments[^1].TrimEnd('/')) : "";
        return last.Length > 0 && !last.Contains('.', StringComparison.Ordinal);
    }

    public static async Task<CollectResult> CollectAsync(
        AutomationContext ctx,
        SecretsHarvestPipeline.HarvestOptions options,
        PageProbe probe,
        string pageUrl,
        string? scopeHost,
        DateTime deadline,
        CancellationToken ct)
    {
        var result = new CollectResult();
        var skipHosts = options.SkipHosts ?? [];
        var maxBytes = Math.Clamp(options.MaxBytesPerFile, 8_192, 4_000_000);

        // Inline scripts and SSR blobs: no fetch needed.
        foreach (var (kind, name, text) in probe.Inline)
        {
            result.Sources.Add(new ScriptSource
            {
                Location = $"{StripFragment(pageUrl)}#{(kind == "ssr-blob" ? "ssr" : "inline-script")}{name}",
                Kind = kind,
                Party = Party.FirstParty,
                Text = text,
                FromCapture = true
            });
        }

        var urls = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var u in probe.ScriptUrls)
            if (seen.Add(u)) urls.Add(u);

        var entries = ctx.Network.Entries;
        if (!options.Scope.Equals("page", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var e in SessionScriptEntries(entries, scopeHost))
                if (seen.Add(e.Url)) urls.Add(e.Url);
        }

        result.Discovered = urls.Count;

        var captured = new Dictionary<string, NetworkEntry>(StringComparer.Ordinal);
        foreach (var e in entries)
        {
            if (string.IsNullOrEmpty(e.ResponseBody) || e.StatusCode is < 200 or >= 400) continue;
            if (!seen.Contains(e.Url)) continue;
            if (!captured.TryGetValue(e.Url, out var prev) || prev.Timestamp < e.Timestamp)
                captured[e.Url] = e;
        }

        var planned = new List<(string Url, Party Party)>();
        foreach (var u in urls)
        {
            var host = Uri.TryCreate(u, UriKind.Absolute, out var uri) ? uri.Host : null;
            if (MatchesSkipHosts(host, skipHosts))
            {
                result.SkippedHosts++;
                continue;
            }
            var party = Classify(host, scopeHost);
            if (party != Party.ThirdParty) result.FirstPartyDiscovered++;
            if (party == Party.ThirdParty && !options.IncludeThirdParty && IsSkippedHost(host))
            {
                result.SkippedThirdParty++;
                continue;
            }
            planned.Add((u, party));
        }

        planned = planned.OrderBy(p => (int)p.Party).ToList();
        var max = Math.Clamp(options.MaxJsScripts, 1, 1000);
        if (planned.Count > max)
        {
            result.SkippedCap = planned.Count - max;
            planned = planned.Take(max).ToList();
        }

        var toFetch = new List<(string Url, Party Party)>();
        foreach (var (u, party) in planned)
        {
            if (captured.TryGetValue(u, out var e) && NetworkCaptureLimits.IsResponseBodyTruncated(e) != true)
            {
                result.Sources.Add(new ScriptSource
                {
                    Location = u, Kind = "js-bundle", Party = party, Text = e.ResponseBody!, FromCapture = true
                });
                result.FromCapture++;
            }
            else if (FetchedTextCache.TryGetValue(u, out var cachedText))
            {
                result.Sources.Add(new ScriptSource { Location = u, Kind = "js-bundle", Party = party, Text = cachedText });
                result.FromCache++;
            }
            else
            {
                toFetch.Add((u, party));
            }
        }

        if (toFetch.Count > 0)
            await FetchAllAsync(ctx, toFetch, options, maxBytes, deadline, result, ct);

        result.FirstPartyScanned = result.Sources.Count(s => s.Kind == "js-bundle" && s.Party != Party.ThirdParty);
        return result;
    }

    /// <summary>
    /// Script responses captured earlier in the session that belong to the scanned site: served by it, or loaded
    /// by it (Referer/Origin). Scripts other sites loaded are left out. Without a scope host all scripts count.
    /// </summary>
    internal static IEnumerable<NetworkEntry> SessionScriptEntries(IEnumerable<NetworkEntry> entries, string? scopeHost) =>
        entries.OrderByDescending(x => x.Timestamp).Where(e =>
            e.StatusCode is >= 200 and < 400 && !e.IsTrowserGenerated
            && e.ResourceType.Equals("Script", StringComparison.OrdinalIgnoreCase)
            && LooksLikeScriptUrl(e.Url)
            && (string.IsNullOrWhiteSpace(scopeHost)
                || Classify(e.Host, scopeHost) != Party.ThirdParty
                || SecretsHarvestPipeline.SentFromScope(e, scopeHost)));

    private static async Task FetchAllAsync(
        AutomationContext ctx,
        List<(string Url, Party Party)> toFetch,
        SecretsHarvestPipeline.HarvestOptions options,
        int maxBytes,
        DateTime deadline,
        CollectResult result,
        CancellationToken ct)
    {
        // Cookie headers are read on the UI thread; resolve once per host before going parallel.
        var cookieByHost = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (u, party) in toFetch)
        {
            if (party == Party.ThirdParty || !Uri.TryCreate(u, UriKind.Absolute, out var uri)) continue;
            if (cookieByHost.ContainsKey(uri.Host)) continue;
            try { cookieByHost[uri.Host] = await ctx.GetCookieHeaderForUrl(u); }
            catch { cookieByHost[uri.Host] = ""; }
        }

        var http = SharedHttp.Value;
        using var gate = new SemaphoreSlim(MaxFetchConcurrency);
        var perRequestMs = Math.Clamp(options.TimeoutMs, 3_000, 120_000);
        var lockObj = new object();

        var tasks = toFetch.Select(async item =>
        {
            await gate.WaitAsync(ct);
            try
            {
                var remaining = deadline - DateTime.UtcNow;
                if (remaining <= TimeSpan.Zero)
                {
                    lock (lockObj) result.BudgetExhausted = true;
                    return;
                }

                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromMilliseconds(Math.Min(perRequestMs, remaining.TotalMilliseconds)));
                using var msg = new HttpRequestMessage(HttpMethod.Get, item.Url);
                if (Uri.TryCreate(item.Url, UriKind.Absolute, out var uri)
                    && cookieByHost.TryGetValue(uri.Host, out var cookie) && !string.IsNullOrEmpty(cookie))
                    msg.Headers.TryAddWithoutValidation("Cookie", cookie);

                using var resp = await http.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, cts.Token);
                if (!resp.IsSuccessStatusCode)
                {
                    lock (lockObj) result.FetchFailed++;
                    return;
                }

                var (text, truncated) = await ReadCappedAsync(resp, maxBytes, cts.Token);
                if (!truncated)
                {
                    if (FetchedTextCache.Count >= MaxTextCacheEntries) FetchedTextCache.Clear();
                    FetchedTextCache[item.Url] = text;
                }
                lock (lockObj)
                {
                    result.Sources.Add(new ScriptSource
                    {
                        Location = item.Url, Kind = "js-bundle", Party = item.Party, Text = text, Truncated = truncated
                    });
                    result.Refetched++;
                    if (truncated)
                        result.Warnings.Add($"{item.Url}: content truncated to {maxBytes} bytes; later patterns are not scanned.");
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                lock (lockObj)
                {
                    if (DateTime.UtcNow >= deadline) result.BudgetExhausted = true;
                    else result.FetchFailed++;
                }
            }
            catch (HttpRequestException)
            {
                lock (lockObj) result.FetchFailed++;
            }
            finally
            {
                gate.Release();
            }
        }).ToList();

        await Task.WhenAll(tasks);
    }

    private static async Task<(string Text, bool Truncated)> ReadCappedAsync(HttpResponseMessage resp, int maxBytes, CancellationToken ct)
    {
        await using var stream = await resp.Content.ReadAsStreamAsync(ct);
        var cap = maxBytes + 1;
        var buffer = new byte[Math.Min(cap, 256 * 1024)];
        using var ms = new MemoryStream();
        int read;
        while (ms.Length < cap && (read = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, cap - ms.Length)), ct)) > 0)
            ms.Write(buffer, 0, read);
        var truncated = ms.Length > maxBytes;
        var length = (int)Math.Min(ms.Length, maxBytes);
        return (Encoding.UTF8.GetString(ms.GetBuffer(), 0, length), truncated);
    }

    internal static string ContentHash(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)).AsSpan(0, 12));

    private static string StripFragment(string url)
    {
        var i = url.IndexOf('#');
        return i >= 0 ? url[..i] : url;
    }
}
