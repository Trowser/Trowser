using System.Collections.Concurrent;
using System.Net.Http;
using System.Text.Json;
using Trowser.Automation;

namespace Trowser.Security;

/// <summary>
/// Fetches OIDC/OAuth authorization server metadata. Not all issuers publish
/// <c>/.well-known/openid-configuration</c>; failures are normal and callers should continue other checks.
/// </summary>
public static class OidcDiscoveryFetcher
{
    private static readonly ConcurrentDictionary<string, DiscoveryResult> IssuerCache = new(StringComparer.OrdinalIgnoreCase);

    private static readonly HttpClient Http = new(new HttpClientHandler
    {
        AllowAutoRedirect = true,
        ServerCertificateCustomValidationCallback = (_, _, _, _) => true
    })
    {
        Timeout = TimeSpan.FromSeconds(15)
    };

    public sealed class DiscoveryResult
    {
        public bool Found { get; init; }
        public JsonElement? Configuration { get; init; }
        public string ConfigurationUrl { get; init; } = "";
        public IReadOnlyList<string> AttemptedUrls { get; init; } = [];
        public string? LastError { get; init; }
    }

    public static IReadOnlyList<string> BuildDiscoveryUrls(string issuer)
    {
        var baseUrl = issuer.Trim().TrimEnd('/');
        return
        [
            $"{baseUrl}/.well-known/openid-configuration",
            $"{baseUrl}/.well-known/oauth-authorization-server",
            $"{baseUrl}/.well-known/openid-configuration/",
            $"{baseUrl}/.well-known/oauth-authorization-server/"
        ];
    }

    internal static void ClearIssuerCacheForTests() => IssuerCache.Clear();

    public static string NormalizeIssuer(string issuer) =>
        issuer.Trim().TrimEnd('/');

    /// <summary>
    /// Resolves discovery for an issuer: in-process cache, then captured network responses, then HTTP.
    /// oidc-analyze and oauth-flow-test share the same result within a Trowser process for a given issuer.
    /// </summary>
    public static async Task<DiscoveryResult> TryResolveAsync(
        string issuer,
        IEnumerable<NetworkEntry>? networkEntries = null,
        int timeoutMs = 15000,
        CancellationToken ct = default)
    {
        var key = NormalizeIssuer(issuer);
        if (IssuerCache.TryGetValue(key, out var cached))
            return cached;

        var fromNetwork = TryParseFromNetwork(networkEntries, issuer);
        if (fromNetwork.Found)
        {
            IssuerCache[key] = fromNetwork;
            return fromNetwork;
        }

        var fetched = await FetchOverHttpAsync(issuer, timeoutMs, ct);
        IssuerCache[key] = fetched;
        return fetched;
    }

    public static async Task<DiscoveryResult> TryFetchAsync(string issuer, int timeoutMs, CancellationToken ct = default)
    {
        var key = NormalizeIssuer(issuer);
        if (IssuerCache.TryGetValue(key, out var cached))
            return cached;

        var fetched = await FetchOverHttpAsync(issuer, timeoutMs, ct);
        IssuerCache[key] = fetched;
        return fetched;
    }

    /// <summary>Parses a successful discovery document already present in the network log.</summary>
    public static DiscoveryResult TryParseFromNetwork(IEnumerable<NetworkEntry>? networkEntries, string? expectedIssuer = null)
    {
        if (networkEntries == null) return NotFound([]);

        var expected = string.IsNullOrWhiteSpace(expectedIssuer)
            ? null
            : NormalizeIssuer(expectedIssuer);

        NetworkEntry? best = null;
        JsonElement? bestConfig = null;

        foreach (var entry in networkEntries)
        {
            if (entry.StatusCode is < 200 or >= 400) continue;
            if (OidcIssuerDetector.IssuerFromDiscoveryUrl(entry.Url) == null
                && !entry.Url.Contains("/.well-known/openid-configuration", StringComparison.OrdinalIgnoreCase)
                && !entry.Url.Contains("/.well-known/oauth-authorization-server", StringComparison.OrdinalIgnoreCase))
                continue;

            var fromUrl = OidcIssuerDetector.IssuerFromDiscoveryUrl(entry.Url);
            if (expected != null && fromUrl != null
                && !NormalizeIssuer(fromUrl).Equals(expected, StringComparison.OrdinalIgnoreCase))
                continue;

            var body = entry.ResponseBody;
            if (string.IsNullOrWhiteSpace(body) || body.TrimStart().StartsWith('<')) continue;

            try
            {
                using var doc = JsonDocument.Parse(body);
                var root = doc.RootElement.Clone();
                if (!LooksLikeDiscoveryDocument(root)) continue;

                if (expected != null)
                {
                    var iss = GetString(root, "issuer");
                    if (!string.IsNullOrEmpty(iss)
                        && !NormalizeIssuer(iss).Equals(expected, StringComparison.OrdinalIgnoreCase))
                        continue;
                }

                best = entry;
                bestConfig = root;
            }
            catch
            {
                /* skip malformed bodies */
            }
        }

        if (best == null || bestConfig is not { } cfg)
            return NotFound([]);

        return new DiscoveryResult
        {
            Found = true,
            Configuration = cfg,
            ConfigurationUrl = best.Url,
            AttemptedUrls = [best.Url],
            LastError = null
        };
    }

    private static DiscoveryResult NotFound(List<string> attempted) =>
        new() { Found = false, AttemptedUrls = attempted };

    private static async Task<DiscoveryResult> FetchOverHttpAsync(string issuer, int timeoutMs, CancellationToken ct)
    {
        var attempted = new List<string>();
        string? lastError = null;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);

        foreach (var url in BuildDiscoveryUrls(issuer).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            ct.ThrowIfCancellationRequested();
            attempted.Add(url);
            try
            {
                using var resp = await Http.GetAsync(url, cts.Token);
                if (!resp.IsSuccessStatusCode)
                {
                    lastError = $"HTTP {(int)resp.StatusCode} for {url}";
                    continue;
                }

                var body = await resp.Content.ReadAsStringAsync(cts.Token);
                if (string.IsNullOrWhiteSpace(body) || body.TrimStart().StartsWith('<')) // HTML error page
                {
                    lastError = $"Non-JSON response from {url}";
                    continue;
                }

                using var doc = JsonDocument.Parse(body);
                var root = doc.RootElement.Clone();
                if (!LooksLikeDiscoveryDocument(root))
                {
                    lastError = $"Response from {url} is not OIDC/OAuth metadata";
                    continue;
                }

                return new DiscoveryResult
                {
                    Found = true,
                    Configuration = root,
                    ConfigurationUrl = url,
                    AttemptedUrls = attempted,
                    LastError = null
                };
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                lastError = $"{url}: {ex.Message}";
            }
        }

        return new DiscoveryResult
        {
            Found = false,
            AttemptedUrls = attempted,
            LastError = lastError
        };
    }

    private static bool LooksLikeDiscoveryDocument(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return false;
        return root.TryGetProperty("issuer", out _)
               || root.TryGetProperty("authorization_endpoint", out _)
               || root.TryGetProperty("token_endpoint", out _)
               || root.TryGetProperty("jwks_uri", out _);
    }

    public static string? GetString(JsonElement config, string property) =>
        config.TryGetProperty(property, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()
            : null;
}
