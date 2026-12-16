using Trowser;

namespace Trowser.Robustness;

/// <summary>
/// Run-local crawl scope for Monkey Trowser when global navigation scope is unrestricted (<c>*.*</c>).
/// Does not modify application-wide <see cref="NavigationGuard"/> settings.
/// </summary>
internal static class SmartMonkeyRunScope
{
    /// <summary>
    /// When global scope is restricted, returns null (Settings scope is intentional; no extra tightening).
    /// When global is unrestricted, builds a run-only guard from <paramref name="optionScope"/> or the start URL domain.
    /// </summary>
    public static NavigationGuard? Create(
        NavigationGuard? globalGuard,
        string? optionScope,
        string startUrl,
        out string logScope)
    {
        logScope = "";

        if (globalGuard is { IsRestricted: true })
            return null;

        string scopeString;
        if (!string.IsNullOrWhiteSpace(optionScope))
        {
            scopeString = optionScope.Trim();
        }
        else if (!NavigationGuard.TryBuildTemporaryScopeFromPageUrl(startUrl, out scopeString))
        {
            throw new InvalidOperationException(
                "Monkey Trowser could not derive a crawl scope from the current page. " +
                "Navigate to an http(s) page or pass \"scope\" in the request body.");
        }

        var guard = new NavigationGuard(scopeString);
        if (!guard.IsAllowed(startUrl))
        {
            var hint = Uri.TryCreate(startUrl, UriKind.Absolute, out var su)
                ? $" For example: {su.GetLeftPart(UriPartial.Authority)}/*"
                : "";
            throw new InvalidOperationException(
                $"Monkey Trowser crawl scope '{scopeString}' does not include the start page {startUrl}.{hint}");
        }

        logScope = scopeString;
        return guard;
    }

    /// <summary>Resolve <paramref name="href"/> against <paramref name="basePageUrl"/> to an absolute http(s) URL.</summary>
    public static bool TryResolveHttpUrl(string basePageUrl, string href, out string absoluteUrl)
    {
        absoluteUrl = "";
        if (string.IsNullOrWhiteSpace(href))
            return false;

        href = href.Trim();
        if (href.StartsWith('#') || href.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase))
            return false;

        if (Uri.TryCreate(href, UriKind.Absolute, out var absUri)
            && absUri.Scheme is "http" or "https")
        {
            absoluteUrl = absUri.ToString();
            return true;
        }

        if (!Uri.TryCreate(basePageUrl, UriKind.Absolute, out var baseUri))
            return false;

        if (!Uri.TryCreate(baseUri, href, out var combined))
            return false;

        if (combined.Scheme is not ("http" or "https"))
            return false;

        absoluteUrl = combined.ToString();
        return true;
    }
}