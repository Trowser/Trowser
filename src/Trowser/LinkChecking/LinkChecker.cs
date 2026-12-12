using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using Trowser.Automation;

namespace Trowser.LinkChecking;

public class LinkChecker
{
    private readonly AutomationContext _context;

    private static readonly HttpClientHandler SharedHandler = new()
    {
        AllowAutoRedirect = false,
        ServerCertificateCustomValidationCallback = (_, _, _, _) => true
    };

    private static readonly HashSet<string> SkipSchemes = new(StringComparer.OrdinalIgnoreCase)
    {
        "data", "mailto", "tel", "blob"
    };

    public LinkChecker(AutomationContext context)
    {
        _context = context ?? throw new ArgumentNullException(nameof(context));
    }

    public async Task<LinkCheckResult> RunAsync(
        LinkCheckParameters parameters,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var pageUrl = await _context.GetCurrentUrl();
        if (string.IsNullOrEmpty(pageUrl) || !Uri.TryCreate(pageUrl, UriKind.Absolute, out var pageUri))
            throw new InvalidOperationException("Cannot check links: no valid URL loaded.");

        var userAgent = await _context.ExecuteJs("navigator.userAgent");

        var client = new HttpClient(SharedHandler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromSeconds(30)
        };
        client.DefaultRequestHeaders.Add("User-Agent", userAgent);
        client.DefaultRequestHeaders.Add("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");

        var fragmentTargets = await CollectFragmentTargetsFromPage();
        cancellationToken.ThrowIfCancellationRequested();

        var rawLinks = await CollectLinksFromPage();
        var filtered = ClassifyLinks(rawLinks, parameters.Scope, parameters.External, pageUri, fragmentTargets);

        var (checkedLinks, partial) = await CheckAllLinks(client, filtered, pageUri, parameters, cancellationToken);

        return new LinkCheckResult
        {
            Url = pageUrl,
            Timestamp = DateTime.Now,
            TotalLinks = filtered.Count,
            CheckedCount = checkedLinks.Count(l => l.Status is LinkStatus.Ok or LinkStatus.Redirect
                or LinkStatus.Broken or LinkStatus.Timeout or LinkStatus.Error or LinkStatus.Inconclusive
                or LinkStatus.RateLimited),
            Links = checkedLinks,
            Partial = partial
        };
    }

    public Task<LinkCheckResult> RunAsync(
        string scope = "anchors",
        bool external = true,
        int timeoutMs = 5000,
        int concurrency = 10,
        int delayMs = 100,
        int perHostConcurrency = 2,
        CancellationToken cancellationToken = default) =>
        RunAsync(new LinkCheckParameters
        {
            Scope = scope,
            External = external,
            TimeoutMs = timeoutMs,
            Concurrency = concurrency,
            DelayMs = delayMs,
            PerHostConcurrency = perHostConcurrency
        }, cancellationToken);

    private async Task<HashSet<string>> CollectFragmentTargetsFromPage()
    {
        const string script = @"(function() {
    var ids = {};
    document.querySelectorAll('[id]').forEach(function(el) {
        if (el.id) ids[el.id] = true;
    });
    document.querySelectorAll('a[name]').forEach(function(a) {
        if (a.name) ids[a.name] = true;
    });
    return JSON.stringify(Object.keys(ids));
})()";

        var json = await _context.ExecuteJs(script);
        if (string.IsNullOrEmpty(json))
            return new HashSet<string>(StringComparer.Ordinal);

        try
        {
            var list = JsonSerializer.Deserialize<List<string>>(json);
            return list == null
                ? new HashSet<string>(StringComparer.Ordinal)
                : new HashSet<string>(list, StringComparer.Ordinal);
        }
        catch
        {
            return new HashSet<string>(StringComparer.Ordinal);
        }
    }

    private async Task<List<RawLink>> CollectLinksFromPage()
    {
        const string script = @"(function() {
    function getHrefAttr(el) {
        return el.getAttribute('href') || el.getAttributeNS('http://www.w3.org/1999/xlink', 'href');
    }
    function pushLink(links, url, original, source, text) {
        links.push({ url: url, original: original, source: source, text: text });
    }
    function collectAnchors(root, links) {
        root.querySelectorAll('a, area').forEach(function(el) {
            var raw = getHrefAttr(el);
            if (raw === null) return;
            var original = String(raw);
            var url = original;
            try { url = new URL(original, location.href).href; } catch (e) { }
            var text = (el.innerText || el.textContent || '').trim().substring(0, 100);
            pushLink(links, url, original, 'anchor', text);
        });
        root.querySelectorAll('*').forEach(function(el) {
            if (el.shadowRoot) collectAnchors(el.shadowRoot, links);
        });
    }
    var links = [];
    collectAnchors(document, links);
    function resolveUrl(original) {
        try { return new URL(original, location.href).href; } catch (e) { return original; }
    }
    document.querySelectorAll('img').forEach(function(img) {
        var src = img.getAttribute('src');
        if (src) pushLink(links, resolveUrl(src), src, 'image', img.alt || '');
        var srcset = img.getAttribute('srcset');
        if (srcset) {
            srcset.split(',').forEach(function(part) {
                var candidate = part.trim().split(/\s+/)[0];
                if (candidate) pushLink(links, resolveUrl(candidate), candidate, 'image-srcset', img.alt || '');
            });
        }
    });
    document.querySelectorAll('video[src], audio[src]').forEach(function(el) {
        var original = el.getAttribute('src') || '';
        if (original) pushLink(links, resolveUrl(original), original, el.tagName.toLowerCase(), '');
    });
    document.querySelectorAll('video source[src], audio source[src]').forEach(function(el) {
        var original = el.getAttribute('src') || '';
        if (original) pushLink(links, resolveUrl(original), original, 'media-source', '');
    });
    document.querySelectorAll('embed[src]').forEach(function(el) {
        var original = el.getAttribute('src') || '';
        if (original) pushLink(links, resolveUrl(original), original, 'embed', '');
    });
    document.querySelectorAll('object[data]').forEach(function(el) {
        var original = el.getAttribute('data') || '';
        if (original) pushLink(links, resolveUrl(original), original, 'object', '');
    });
    document.querySelectorAll('input[type=""image""][src]').forEach(function(el) {
        var original = el.getAttribute('src') || '';
        if (original) pushLink(links, resolveUrl(original), original, 'input-image', el.getAttribute('alt') || '');
    });
    document.querySelectorAll('frame[src]').forEach(function(el) {
        var original = el.getAttribute('src') || '';
        if (original) pushLink(links, resolveUrl(original), original, 'frame', '');
    });
    document.querySelectorAll('link[href]').forEach(function(el) {
        var rel = (el.getAttribute('rel') || '').toLowerCase();
        if (rel.indexOf('icon') < 0) return;
        var original = el.getAttribute('href') || '';
        if (original) pushLink(links, resolveUrl(original), original, 'icon', '');
    });
    if (document.body) {
        var bg = document.body.getAttribute('background');
        if (bg) pushLink(links, resolveUrl(bg), bg, 'body-background', '');
    }
    document.querySelectorAll('script[src]').forEach(function(s) {
        var original = s.getAttribute('src') || '';
        var url = s.src || original;
        try { url = new URL(original, location.href).href; } catch (e) { }
        pushLink(links, url, original, 'script', '');
    });
    document.querySelectorAll('link[rel=""stylesheet""][href]').forEach(function(l) {
        var original = l.getAttribute('href') || '';
        var url = l.href || original;
        try { url = new URL(original, location.href).href; } catch (e) { }
        pushLink(links, url, original, 'stylesheet', '');
    });
    document.querySelectorAll('iframe[src]').forEach(function(f) {
        var original = f.getAttribute('src') || '';
        var url = f.src || original;
        try { url = new URL(original, location.href).href; } catch (e) { }
        pushLink(links, url, original, 'iframe', '');
    });
    return JSON.stringify(links);
})()";

        var json = await _context.ExecuteJs(script);
        if (string.IsNullOrEmpty(json))
            return new List<RawLink>();

        try
        {
            var items = JsonSerializer.Deserialize<List<RawLink>>(json, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            });
            return items ?? new List<RawLink>();
        }
        catch
        {
            return new List<RawLink>();
        }
    }

    private List<LinkToCheck> ClassifyLinks(List<RawLink> rawLinks, string scope, bool external, Uri pageUri,
        IReadOnlySet<string> fragmentTargets)
    {
        var scoped = scope.ToLowerInvariant() switch
        {
            "anchors" => rawLinks.Where(l => l.Source == "anchor"),
            "resources" => rawLinks.Where(l => !string.Equals(l.Source, "anchor", StringComparison.OrdinalIgnoreCase)),
            "all" => rawLinks.AsEnumerable(),
            _ => rawLinks.Where(l => l.Source == "anchor")
        };

        var result = new List<LinkToCheck>();
        var seenHttp = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenInPageFragments = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in scoped)
        {
            var original = raw.Original ?? raw.Url ?? "";
            var url = raw.Url ?? "";
            var linkText = raw.Text;
            var source = raw.Source ?? "anchor";

            if (string.IsNullOrWhiteSpace(original) && string.IsNullOrWhiteSpace(url))
            {
                result.Add(WarningLink(url, original, source, linkText, "empty href"));
                continue;
            }

            Uri? resolvedUri = Uri.TryCreate(url, UriKind.Absolute, out var abs) ? abs : null;
            var originalLower = original.Trim();
            if (originalLower.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase))
            {
                result.Add(WarningLink(url, original, source, linkText, "javascript: URL (not checked)"));
                continue;
            }

            var fragmentKind = LinkCheckRules.ClassifyFragment(original, pageUri, resolvedUri);
            switch (fragmentKind)
            {
                case FragmentKind.BareHash:
                    result.Add(WarningLink(url, original, source, linkText, "bare # href"));
                    continue;
                case FragmentKind.HashRoute:
                    result.Add(WarningLink(url, original, source, linkText, "client hash route (not HTTP-checked)"));
                    continue;
                case FragmentKind.TextFragment:
                    result.Add(new LinkToCheck
                    {
                        Url = url,
                        OriginalUrl = original,
                        Source = source,
                        LinkText = linkText,
                        PrecheckStatus = LinkStatus.Skipped,
                        PrecheckNote = "text fragment (not checked)"
                    });
                    continue;
                case FragmentKind.InPage or FragmentKind.Top:
                {
                    var fragmentId = LinkCheckRules.GetInPageFragmentId(original, pageUri, resolvedUri);
                    if (!seenInPageFragments.Add(fragmentId ?? original.Trim()))
                        continue;

                    switch (LinkCheckRules.ClassifyInPageFragment(fragmentId, fragmentTargets))
                    {
                        case LinkCheckRules.InPageFragmentVerdict.Found:
                            result.Add(new LinkToCheck
                            {
                                Url = url,
                                OriginalUrl = original,
                                Source = source,
                                LinkText = linkText,
                                PrecheckStatus = LinkStatus.Ok,
                                PrecheckNote = "in-page fragment target found"
                            });
                            break;
                        case LinkCheckRules.InPageFragmentVerdict.Uncertain:
                            result.Add(WarningLink(url, original, source, linkText,
                                $"in-page fragment \"{fragmentId}\" not found in static DOM (may be client-side navigation — not verified)"));
                            break;
                        default:
                            result.Add(new LinkToCheck
                            {
                                Url = url,
                                OriginalUrl = original,
                                Source = source,
                                LinkText = linkText,
                                PrecheckStatus = LinkStatus.FragmentMissing,
                                PrecheckNote = $"no element with id or name \"{fragmentId}\""
                            });
                            break;
                    }

                    continue;
                }
            }

            if (resolvedUri == null || !resolvedUri.IsAbsoluteUri)
            {
                result.Add(WarningLink(url, original, source, linkText, "unparseable URL"));
                continue;
            }

            if (SkipSchemes.Contains(resolvedUri.Scheme))
            {
                result.Add(new LinkToCheck
                {
                    Url = url,
                    OriginalUrl = original,
                    Source = source,
                    LinkText = linkText,
                    PrecheckStatus = LinkStatus.Skipped,
                    PrecheckNote = resolvedUri.Scheme
                });
                continue;
            }

            if (LinkCheckRules.IsInformativeOnlyScheme(resolvedUri.Scheme))
            {
                result.Add(WarningLink(url, original, source, linkText,
                    $"{resolvedUri.Scheme}: URL (not checked)"));
                continue;
            }

            if (fragmentKind == FragmentKind.OtherDocument && !string.IsNullOrEmpty(resolvedUri.Fragment))
            {
                result.Add(WarningLink(url, original, source, linkText,
                    "fragment on another URL (not verified; requesting URL without hash)"));
                url = LinkCheckRules.StripFragmentForRequest(resolvedUri);
            }

            if (!external && !string.Equals(resolvedUri.Host, pageUri.Host, StringComparison.OrdinalIgnoreCase))
                continue;

            foreach (var hygiene in CollectHygieneWarnings(pageUri, resolvedUri, url))
                result.Add(WarningLink(url, original, source, linkText, hygiene));

            if (!Uri.TryCreate(url, UriKind.Absolute, out var requestUri))
            {
                result.Add(WarningLink(url, original, source, linkText, "unparseable request URL"));
                continue;
            }

            var requestKey = requestUri.ToString();
            if (!seenHttp.Add(requestKey))
                continue;

            result.Add(new LinkToCheck
            {
                Url = requestKey,
                OriginalUrl = original,
                Source = source,
                LinkText = linkText,
                NeedsHttp = true,
                RequestHost = requestUri.Host
            });
        }

        return result;
    }

    private static IEnumerable<string> CollectHygieneWarnings(Uri pageUri, Uri resolvedUri, string url)
    {
        if (LinkCheckRules.IsHttpOnHttpsPage(pageUri, resolvedUri))
            yield return "http:// link on https:// page";
        if (LinkCheckRules.IsOverlongUrl(url))
            yield return $"URL longer than {LinkCheckRules.MaxUrlLength} characters";
    }

    private static LinkToCheck WarningLink(string url, string original, string source, string? linkText, string note) =>
        new()
        {
            Url = url,
            OriginalUrl = original,
            Source = source,
            LinkText = linkText,
            PrecheckStatus = LinkStatus.Warning,
            PrecheckNote = note
        };

    private async Task<(List<CheckedLink> Links, bool Partial)> CheckAllLinks(HttpClient client, List<LinkToCheck> links,
        Uri pageUri, LinkCheckParameters parameters, CancellationToken cancellationToken)
    {
        var results = new List<CheckedLink>();

        foreach (var link in links.Where(l => !l.NeedsHttp))
        {
            results.Add(new CheckedLink
            {
                Url = link.Url,
                OriginalUrl = link.OriginalUrl,
                Source = link.Source,
                Status = link.PrecheckStatus ?? LinkStatus.Skipped,
                LinkText = link.LinkText,
                Error = link.PrecheckNote
            });
        }

        var toCheck = links.Where(l => l.NeedsHttp).ToList();
        if (toCheck.Count == 0)
            return (results, false);

        using var globalSemaphore = new SemaphoreSlim(parameters.Concurrency);
        var hostSemaphores = new ConcurrentDictionary<string, SemaphoreSlim>(StringComparer.OrdinalIgnoreCase);
        var hostDelayLocks = new ConcurrentDictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        var hostLastRequest = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        var hostDelayMs = new ConcurrentDictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var pageCookieHeader = await _context.GetCookieHeaderForUrl(pageUri.ToString());
        var partial = false;

        var tasks = toCheck.Select(async link =>
        {
            if (cancellationToken.IsCancellationRequested)
                return null;

            try
            {
                await globalSemaphore.WaitAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                return null;
            }

            try
            {
                var host = link.RequestHost ?? "";
                var hostSem = hostSemaphores.GetOrAdd(host,
                    _ => new SemaphoreSlim(parameters.PerHostConcurrency));
                try
                {
                    await hostSem.WaitAsync(cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    return null;
                }

                try
                {
                    if (parameters.DelayMs > 0)
                    {
                        var spacing = hostDelayMs.GetOrAdd(host, parameters.DelayMs);
                        await WaitForHostDelay(host, spacing, hostDelayLocks, hostLastRequest, cancellationToken);
                    }

                    return await CheckSingleLink(client, link, pageUri, pageCookieHeader, parameters.TimeoutMs,
                        hostDelayMs, parameters.DelayMs, cancellationToken);
                }
                finally
                {
                    hostSem.Release();
                }
            }
            finally
            {
                globalSemaphore.Release();
            }
        }).ToList();

        foreach (var task in tasks)
        {
            try
            {
                var item = await task;
                if (item != null)
                    results.Add(item);
            }
            catch (OperationCanceledException)
            {
                partial = true;
            }
        }

        if (cancellationToken.IsCancellationRequested)
            partial = true;

        return (results, partial);
    }

    private static async Task WaitForHostDelay(string host, int delayMs,
        ConcurrentDictionary<string, object> hostDelayLocks, ConcurrentDictionary<string, DateTime> hostLastRequest,
        CancellationToken cancellationToken)
    {
        var lockObj = hostDelayLocks.GetOrAdd(host, _ => new object());
        int waitMs;
        lock (lockObj)
        {
            var now = DateTime.UtcNow;
            waitMs = 0;
            if (hostLastRequest.TryGetValue(host, out var last))
            {
                var elapsed = (int)(now - last).TotalMilliseconds;
                waitMs = Math.Max(0, delayMs - elapsed);
            }

            hostLastRequest[host] = now.AddMilliseconds(waitMs);
        }

        if (waitMs > 0)
            await Task.Delay(waitMs, cancellationToken);
    }

    private async Task<CheckedLink> CheckSingleLink(HttpClient client, LinkToCheck link, Uri pageUri,
        string pageCookieHeader, int timeoutMs, ConcurrentDictionary<string, int> hostDelayMs, int baseDelayMs,
        CancellationToken cancellationToken)
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!Uri.TryCreate(link.Url, UriKind.Absolute, out var requestUri))
                return FailLink(link, LinkStatus.Error, null, "Invalid URL");

            var sendCookie = string.Equals(requestUri.Host, pageUri.Host, StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrEmpty(pageCookieHeader);

            var cookie = sendCookie ? pageCookieHeader : null;
            var (finalStatus, finalCode, redirectUrl, retryAfterMs, transportError) =
                await SendWithRedirectsAsync(client, requestUri, cookie, timeoutMs, cancellationToken);

            if (finalCode == 429)
            {
                var host = requestUri.Host;
                hostDelayMs.AddOrUpdate(host, Math.Min(baseDelayMs * 2, 5000),
                    (_, d) => Math.Min(d * 2, 5000));

                if (retryAfterMs is > 2000)
                {
                    return new CheckedLink
                    {
                        Url = link.Url,
                        OriginalUrl = link.OriginalUrl,
                        Source = link.Source,
                        Status = LinkStatus.RateLimited,
                        StatusCode = 429,
                        Error = $"HTTP 429 (Retry-After {retryAfterMs.Value / 1000}s exceeds 2s cap; not retried)",
                        LinkText = link.LinkText
                    };
                }

                await Task.Delay(retryAfterMs ?? 1000, cancellationToken);
                (finalStatus, finalCode, redirectUrl, _, transportError) =
                    await SendWithRedirectsAsync(client, requestUri, cookie, timeoutMs, cancellationToken);
            }

            if (finalStatus == LinkStatus.Timeout)
                return FailLink(link, LinkStatus.Timeout, null, $"Request timed out after {timeoutMs}ms");

            if (!string.IsNullOrEmpty(transportError))
            {
                return new CheckedLink
                {
                    Url = link.Url,
                    OriginalUrl = link.OriginalUrl,
                    Source = link.Source,
                    Status = finalStatus,
                    StatusCode = finalCode > 0 ? finalCode : null,
                    RedirectUrl = redirectUrl,
                    Error = transportError,
                    LinkText = link.LinkText
                };
            }

            var status = LinkCheckRules.ClassifyFinalHttpStatus(finalCode);

            return new CheckedLink
            {
                Url = link.Url,
                OriginalUrl = link.OriginalUrl,
                Source = link.Source,
                Status = status,
                StatusCode = finalCode > 0 ? finalCode : null,
                RedirectUrl = redirectUrl,
                Error = status switch
                {
                    LinkStatus.Inconclusive => $"HTTP {finalCode} (access denied — inconclusive)",
                    LinkStatus.RateLimited => "HTTP 429 after retry (rate limited — not counted as broken)",
                    LinkStatus.Broken => FormatBrokenError(finalCode, redirectUrl, link.Url),
                    _ => null
                },
                LinkText = link.LinkText
            };
        }
        catch (TaskCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (TaskCanceledException)
        {
            return FailLink(link, LinkStatus.Timeout, null, $"Request timed out after {timeoutMs}ms");
        }
        catch (HttpRequestException ex)
        {
            return FailLink(link, LinkStatus.Error, null, ex.InnerException?.Message ?? ex.Message);
        }
        catch (Exception ex)
        {
            return FailLink(link, LinkStatus.Error, null, ex.Message);
        }
    }

    private async Task<(LinkStatus Status, int StatusCode, string? RedirectUrl, int? RetryAfterMs, string? Error)>
        SendWithRedirectsAsync(HttpClient client, Uri startUri, string? cookieHeader, int timeoutMs,
            CancellationToken cancellationToken)
    {
        var current = startUri;
        string? lastRedirect = null;
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { startUri.AbsoluteUri };

        for (var hop = 0; hop <= LinkCheckRules.MaxRedirectHops; hop++)
        {
            var (response, timedOut, headNote) =
                await SendOnceAsync(client, current, cookieHeader, timeoutMs, cancellationToken);
            if (timedOut)
                return (LinkStatus.Timeout, 0, lastRedirect, null, null);
            if (response == null)
            {
                if (headNote != null)
                {
                    return headNote.Status switch
                    {
                        LinkStatus.Inconclusive => (LinkStatus.Inconclusive, headNote.StatusCode, null, null,
                            headNote.Error),
                        _ => (LinkStatus.Broken, headNote.StatusCode, null, null, headNote.Error)
                    };
                }

                return (LinkStatus.Error, 0, lastRedirect, null, "empty HTTP response");
            }

            using (response)
            {
                var code = (int)response.StatusCode;
                if (code is >= 300 and < 400)
                {
                    var location = response.Headers.Location;
                    if (location == null)
                        return (LinkStatus.Redirect, code, lastRedirect, null,
                            "redirect response missing Location header");

                    if (hop == LinkCheckRules.MaxRedirectHops)
                    {
                        return (LinkStatus.Broken, code, lastRedirect, null,
                            $"redirect chain exceeded {LinkCheckRules.MaxRedirectHops} hops");
                    }

                    current = location.IsAbsoluteUri ? location : new Uri(current, location);
                    if (!visited.Add(current.AbsoluteUri))
                    {
                        return (LinkStatus.Broken, code, current.AbsoluteUri, null, "redirect loop detected");
                    }

                    lastRedirect = current.AbsoluteUri;
                    continue;
                }

                var retryAfter = code == 429 ? ParseRetryAfterMs(response) : null;
                var chainEnd = RedirectChainEnd(current, visited.Count, lastRedirect);
                return (LinkCheckRules.ClassifyFinalHttpStatus(code), code, chainEnd, retryAfter, null);
            }
        }

        return (LinkStatus.Broken, 0, lastRedirect, null,
            $"redirect chain exceeded {LinkCheckRules.MaxRedirectHops} hops");
    }

    private static string? RedirectChainEnd(Uri current, int visitedCount, string? lastRedirect) =>
        visitedCount > 1 ? current.AbsoluteUri : lastRedirect;

    private static int? ParseRetryAfterMs(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Retry-After", out var values))
            return null;
        var value = values.FirstOrDefault();
        if (string.IsNullOrEmpty(value))
            return null;
        if (int.TryParse(value, out var seconds))
            return Math.Min(2000, seconds * 1000);
        if (DateTimeOffset.TryParse(value, out var when))
            return Math.Min(2000, Math.Max(0, (int)(when - DateTimeOffset.UtcNow).TotalMilliseconds));
        return null;
    }

    private sealed record HeadOnlyResult(LinkStatus Status, int StatusCode, string? Error);

    private async Task<(HttpResponseMessage? Response, bool TimedOut, HeadOnlyResult? HeadOnly)> SendOnceAsync(
        HttpClient client, Uri uri, string? cookieHeader, int timeoutMs, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeoutMs);

        async Task<HttpResponseMessage> Send(HttpMethod method)
        {
            var request = new HttpRequestMessage(method, uri);
            if (!string.IsNullOrEmpty(cookieHeader))
                request.Headers.TryAddWithoutValidation("Cookie", cookieHeader);
            return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token);
        }

        try
        {
            var response = await Send(HttpMethod.Head);
            var headStatus = response.StatusCode;

            if (headStatus == HttpStatusCode.Forbidden)
            {
                var code = (int)headStatus;
                response.Dispose();
                return (null, false, new HeadOnlyResult(LinkStatus.Inconclusive, code,
                    $"HTTP {code} (access denied — inconclusive)"));
            }

            if (headStatus == HttpStatusCode.NotFound)
            {
                response.Dispose();
                response = await Send(HttpMethod.Get);
                return (response, false, null);
            }

            if (LinkCheckRules.ShouldSkipGetAfterHead(headStatus, uri))
            {
                var code = (int)headStatus;
                response.Dispose();
                return (null, false, new HeadOnlyResult(LinkStatus.Inconclusive, code,
                    $"HTTP {code} HEAD not allowed (skipped GET to avoid side effects)"));
            }

            if (headStatus == HttpStatusCode.MethodNotAllowed)
            {
                response.Dispose();
                response = await Send(HttpMethod.Get);
            }

            return (response, false, null);
        }
        catch (TaskCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (TaskCanceledException)
        {
            return (null, true, null);
        }
    }

    private static string FormatBrokenError(int statusCode, string? redirectUrl, string requestedUrl)
    {
        if (!string.IsNullOrEmpty(redirectUrl)
            && !string.Equals(redirectUrl, requestedUrl, StringComparison.OrdinalIgnoreCase))
        {
            return $"HTTP {statusCode} at {redirectUrl} (followed redirect from {requestedUrl})";
        }

        return $"HTTP {statusCode}";
    }

    private static CheckedLink FailLink(LinkToCheck link, LinkStatus status, int? code, string message) =>
        new()
        {
            Url = link.Url,
            OriginalUrl = link.OriginalUrl,
            Source = link.Source,
            Status = status,
            StatusCode = code,
            Error = message,
            LinkText = link.LinkText
        };

    private class RawLink
    {
        public string Url { get; set; } = "";
        public string? Original { get; set; }
        public string? Source { get; set; }
        public string? Text { get; set; }
    }

    private class LinkToCheck
    {
        public string Url { get; set; } = "";
        public string OriginalUrl { get; set; } = "";
        public string Source { get; set; } = "";
        public string? LinkText { get; set; }
        public bool NeedsHttp { get; set; }
        public string? RequestHost { get; set; }
        public LinkStatus? PrecheckStatus { get; set; }
        public string? PrecheckNote { get; set; }
    }
}