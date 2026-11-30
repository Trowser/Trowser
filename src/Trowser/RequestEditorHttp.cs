using System.Net;
using System.Net.Http;
using System.Text;
using Trowser.Security;

namespace Trowser;

/// <summary>
/// Shared request-assembly helpers for the HTTP Request Editor (and similar tamper UIs).
/// HttpClient silently drops many headers unless they are applied to the correct collection.
/// </summary>
internal static class RequestEditorHttp
{
    internal static readonly HashSet<string> ManagedByHttpClientHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Content-Length",
        "Transfer-Encoding"
    };

    private static readonly HashSet<string> BrowserOwnedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Connection", "Content-Length", "Transfer-Encoding",
        "Cookie", "Cookie2", "Keep-Alive", "Upgrade", "Proxy-Connection",
        "Accept-Encoding"
    };

    /// <summary>
    /// Headers safe to overlay on a WebView2 document navigation. Chromium-owned
    /// names (Host, Cookie, Connection, …) can abort the load if SetHeader succeeds.
    /// </summary>
    public static Dictionary<string, string> ForBrowserNavigation(Dictionary<string, string> headers)
    {
        var filtered = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in headers)
        {
            if (string.IsNullOrWhiteSpace(kv.Key) || kv.Key.StartsWith(':'))
                continue;
            if (BrowserOwnedHeaders.Contains(kv.Key))
                continue;
            if (kv.Key.StartsWith("Sec-", StringComparison.OrdinalIgnoreCase))
                continue;
            filtered[kv.Key] = kv.Value;
        }
        return filtered;
    }

    /// <summary>
    /// Applies caller-supplied headers to an <see cref="HttpRequestMessage"/>.
    /// Content must already be assigned when sending <c>Content-Type</c> or other entity headers.
    /// Returns header names that could not be applied.
    /// </summary>
    public static List<string> ApplyHeaders(HttpRequestMessage request, Dictionary<string, string> headers)
    {
        var skipped = new List<string>();
        foreach (var kv in headers)
        {
            var name = kv.Key.Trim();
            if (name.Length == 0) continue;

            var value = CookieHeaderSanitizer.SanitizeHeaderValue(kv.Value);

            if (ManagedByHttpClientHeaders.Contains(name))
            {
                skipped.Add(name);
                continue;
            }

            if (name.Equals("Host", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    request.Headers.Host = value;
                    continue;
                }
                catch
                {
                    if (!request.Headers.TryAddWithoutValidation("Host", value))
                        skipped.Add(name);
                    continue;
                }
            }

            if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                if (request.Content == null)
                {
                    skipped.Add(name);
                    continue;
                }

                request.Content.Headers.Remove("Content-Type");
                if (!request.Content.Headers.TryAddWithoutValidation("Content-Type", value))
                    skipped.Add(name);
                continue;
            }

            if (request.Headers.TryAddWithoutValidation(name, value))
                continue;

            if (request.Content != null && request.Content.Headers.TryAddWithoutValidation(name, value))
                continue;

            skipped.Add(name);
        }

        return skipped;
    }

    /// <summary>
    /// After the body changes, align <c>Content-Length</c> with UTF-8 bytes for HttpClient sends.
    /// Removes the header when there is no body.
    /// </summary>
    public static void SyncContentLength(Dictionary<string, string> headers, string method, string? body)
    {
        var m = (method ?? "GET").Trim().ToUpperInvariant();
        if (m is "GET" or "HEAD" or "TRACE" or "CONNECT")
        {
            RemoveContentLength(headers);
            return;
        }

        if (body == null)
            RemoveContentLength(headers);
        else
            headers["Content-Length"] = Encoding.UTF8.GetByteCount(body).ToString();
    }

    private static void RemoveContentLength(Dictionary<string, string> headers)
    {
        foreach (var key in headers.Keys.ToList())
        {
            if (key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                headers.Remove(key);
        }
    }

    public static SocketsHttpHandler CreateHandler(
        bool allowAutoRedirect,
        bool automaticDecompression,
        SslManager? sslManager = null) =>
        ClientTlsHelper.CreateSocketsHandler(
            sslManager,
            allowAutoRedirect,
            automaticDecompression,
            useProxy: false);
}
