using Trowser.Automation;

namespace Trowser.Laws;

internal static class LawPathMatch
{
    public static bool HostMatches(string? siteFilter, string pageHost)
    {
        if (string.IsNullOrWhiteSpace(siteFilter))
            return true;

        var pattern = siteFilter.Trim();
        if (pattern.Contains('*'))
            return GlobMatch(pattern, pageHost, pathStyle: false);

        if (pageHost.Equals(pattern, StringComparison.OrdinalIgnoreCase))
            return true;

        // Bare registrable domain: also match www.domain.com, api.domain.com, etc.
        return pageHost.EndsWith("." + pattern, StringComparison.OrdinalIgnoreCase);
    }

    public static bool PagePathMatches(string? pattern, string url)
    {
        if (string.IsNullOrWhiteSpace(pattern))
            return true;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return GlobMatch(pattern, url, pathStyle: pattern.TrimStart().StartsWith('/'));

        var pathOnly = uri.AbsolutePath;
        var trimmed = pattern.Trim();
        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return GlobMatch(trimmed, url, pathStyle: false);

        // Match on path only so OnPage("/cart") applies to /cart?checkout=1 (query is not part of Path).
        return GlobMatch(trimmed, pathOnly, pathStyle: true);
    }

    /// <summary>
    /// Whether a response Law should see <paramref name="entry"/>. With a <c>Site(...)</c> filter: responses from a
    /// matching host, or from the same site as a matching page (api.shop.com under shop.com). Without one: responses
    /// from the page's own site. <paramref name="anyHost"/> (<c>.FromAnyHost()</c>) turns scoping off.
    /// </summary>
    public static bool ResponseInScope(string? siteFilter, bool anyHost, string pageHost, NetworkEntry entry)
    {
        if (anyHost)
            return true;

        var responseHost = entry.Host;
        if (string.IsNullOrEmpty(responseHost))
            responseHost = pageHost;

        if (!string.IsNullOrWhiteSpace(siteFilter))
        {
            if (HostMatches(siteFilter, responseHost))
                return true;
            return HostMatches(siteFilter, pageHost) && SameSite(pageHost, responseHost);
        }

        return string.IsNullOrEmpty(pageHost) || SameSite(pageHost, responseHost);
    }

    /// <summary>Same registrable-ish domain: equal hosts, or equal last two labels (no public-suffix list).</summary>
    internal static bool SameSite(string a, string b)
    {
        if (string.Equals(a, b, StringComparison.OrdinalIgnoreCase))
            return true;
        if (System.Net.IPAddress.TryParse(a, out _) || System.Net.IPAddress.TryParse(b, out _))
            return false;
        return string.Equals(LastLabels(a), LastLabels(b), StringComparison.OrdinalIgnoreCase);
    }

    private static string LastLabels(string host)
    {
        var parts = host.TrimEnd('.').Split('.');
        return parts.Length <= 2 ? string.Join('.', parts) : parts[^2] + "." + parts[^1];
    }

    /// <summary>Pattern like <c>GET /api/cart*</c> or <c>/api/cart*</c>.</summary>
    public static bool ResponseMatches(string? pattern, NetworkEntry entry)
    {
        if (string.IsNullOrWhiteSpace(pattern))
            return true;

        var p = pattern.Trim();
        string? method = null;
        string pathPart = p;

        var space = p.IndexOf(' ');
        if (space > 0 && p[..space].All(char.IsLetter))
        {
            method = p[..space];
            pathPart = p[(space + 1)..].Trim();
        }

        if (method != null && !method.Equals(entry.Method, StringComparison.OrdinalIgnoreCase))
            return false;

        if (pathPart.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || pathPart.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return GlobMatch(pathPart, entry.Url, pathStyle: false);

        // Path-and-query first (patterns like "/search?q=*"), then the path alone, so "GET /api/items"
        // also covers /api/items?page=2 (mined Laws are emitted without the query string).
        var entryPath = entry.Path;
        if (GlobMatch(pathPart, entryPath, pathStyle: true))
            return true;
        var query = entryPath.IndexOf('?');
        return query >= 0 && GlobMatch(pathPart, entryPath[..query], pathStyle: true);
    }

    private static bool GlobMatch(string pattern, string value, bool pathStyle)
    {
        if (string.Equals(pattern, value, StringComparison.OrdinalIgnoreCase))
            return true;

        if (pattern.Contains('*'))
        {
            var regex = "^" + System.Text.RegularExpressions.Regex.Escape(pattern).Replace("\\*", ".*") + "$";
            return System.Text.RegularExpressions.Regex.IsMatch(value, regex, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        }

        if (pathStyle)
            return PathLiteralMatches(pattern, value);

        return string.Equals(pattern, value, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// A literal path names one page or endpoint: <c>/api/articles</c> matches <c>/api/articles</c> and
    /// <c>/api/articles/</c>, not <c>/api/articles/my-slug/comments</c>. Sub-paths need an explicit <c>*</c>.
    /// </summary>
    private static bool PathLiteralMatches(string pattern, string pathQuery)
    {
        if (pathQuery.Equals(pattern, StringComparison.OrdinalIgnoreCase))
            return true;
        var p = pattern.Length > 1 ? pattern.TrimEnd('/') : pattern;
        var v = pathQuery.Length > 1 ? pathQuery.TrimEnd('/') : pathQuery;
        return v.Equals(p, StringComparison.OrdinalIgnoreCase);
    }
}
