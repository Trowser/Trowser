using System.Net;

namespace Trowser.LinkChecking;

public enum LinkStatus
{
    Ok,
    Redirect,
    Broken,
    Timeout,
    Error,
    Skipped,
    Warning,
    Inconclusive,
    RateLimited,
    FragmentMissing
}

public class CheckedLink
{
    public string Url { get; init; } = "";
    public string OriginalUrl { get; init; } = "";  // before resolving relative
    public string Source { get; init; } = "";        // "anchor", "image", "script", "stylesheet", "iframe"
    public LinkStatus Status { get; init; }
    public int? StatusCode { get; init; }
    public string? RedirectUrl { get; init; }
    public string? Error { get; init; }
    public string? LinkText { get; init; }

    public override string ToString()
    {
        var status = StatusCode.HasValue ? $"{StatusCode}" : Status.ToString().ToUpper();
        return $"[{status}] {Url}";
    }
}

public class LinkCheckResult
{
    public string Url { get; init; } = "";
    public DateTime Timestamp { get; init; }
    public int TotalLinks { get; init; }
    public int CheckedCount { get; init; }
    public int FailureCount => Links.Count(l => l.Status is LinkStatus.Broken or LinkStatus.Timeout
        or LinkStatus.Error or LinkStatus.FragmentMissing);
    public int BrokenCount => FailureCount;
    public int WarningCount => Links.Count(l => l.Status == LinkStatus.Warning);
    public int RedirectCount => Links.Count(l => l.Status == LinkStatus.Redirect);
    public int InconclusiveCount => Links.Count(l => l.Status == LinkStatus.Inconclusive);
    public int RateLimitedCount => Links.Count(l => l.Status == LinkStatus.RateLimited);
    public int SkippedCount => Links.Count(l => l.Status == LinkStatus.Skipped);
    public List<CheckedLink> Links { get; init; } = new();
    public List<CheckedLink> Broken => Links.Where(l => l.Status is LinkStatus.Broken or LinkStatus.Timeout
        or LinkStatus.Error or LinkStatus.FragmentMissing).ToList();
    public bool IsClean => !Partial && FailureCount == 0;
    public bool Partial { get; init; }

    public string Format(bool includeDetails = true)
    {
        var lines = new List<string>();
        lines.Add("=== Link Check ===");
        lines.Add($"URL: {Url}");
        lines.Add($"Time: {Timestamp:yyyy-MM-dd HH:mm:ss}");
        lines.Add($"Total links in scope: {TotalLinks}");
        lines.Add(
            $"Checked: {CheckedCount}  |  Failures: {FailureCount}  |  Warnings: {WarningCount}  |  " +
            $"Redirects: {RedirectCount}  |  Inconclusive: {InconclusiveCount}  |  Rate limited: {RateLimitedCount}  |  Skipped: {SkippedCount}");
        lines.Add("");

        if (FailureCount == 0 && WarningCount == 0 && RedirectCount == 0 && InconclusiveCount == 0
            && RateLimitedCount == 0)
        {
            lines.Add("All checked links are valid. No broken links found.");
            lines.Add("==================");
            return string.Join(Environment.NewLine, lines);
        }

        AppendSection(lines, "FAILURES", Broken, includeDetails, link => link.Status switch
        {
            LinkStatus.Broken => $"[BROKEN {link.StatusCode}]",
            LinkStatus.FragmentMissing => "[MISSING FRAGMENT]",
            LinkStatus.Timeout => "[TIMEOUT]",
            LinkStatus.Error => "[ERROR]",
            _ => $"[{link.Status.ToString().ToUpper()}]"
        }, alwaysList: true);

        AppendSection(lines, "WARNINGS", Links.Where(l => l.Status == LinkStatus.Warning).ToList(), includeDetails,
            _ => "[WARNING]", alwaysList: true);

        AppendSection(lines, "REDIRECTS", Links.Where(l => l.Status == LinkStatus.Redirect).ToList(), includeDetails,
            link => $"[REDIRECT {link.StatusCode}]");

        AppendSection(lines, "INCONCLUSIVE", Links.Where(l => l.Status == LinkStatus.Inconclusive).ToList(),
            includeDetails, link => $"[INCONCLUSIVE {link.StatusCode}]", alwaysList: true);

        AppendSection(lines, "RATE LIMITED", Links.Where(l => l.Status == LinkStatus.RateLimited).ToList(),
            includeDetails, link => $"[RATE LIMITED {link.StatusCode}]", alwaysList: true);

        var skipped = Links.Where(l => l.Status == LinkStatus.Skipped).ToList();
        if (skipped.Count > 0 && includeDetails)
        {
            lines.Add($"SKIPPED: {skipped.Count}");
            foreach (var link in skipped.Take(20))
                lines.Add($"  [SKIPPED] {link.OriginalUrl}");
            if (skipped.Count > 20)
                lines.Add($"  ... and {skipped.Count - 20} more");
            lines.Add("");
        }

        if (Partial)
            lines.Add("NOTE: Check was cancelled before every link finished (partial result).");

        if (FailureCount > 0)
            lines.Add($"ASSESSMENT: {FailureCount} failing link(s) found -- fix recommended.");
        else
            lines.Add("ASSESSMENT: No failing links. Warnings and inconclusive results do not fail the check.");

        lines.Add("==================");
        return string.Join(Environment.NewLine, lines);
    }

    private static void AppendSection(List<string> lines, string title, List<CheckedLink> items, bool includeDetails,
        Func<CheckedLink, string> label, bool alwaysList = false)
    {
        if (items.Count == 0) return;
        lines.Add($"{title}: {items.Count}");
        if (includeDetails || alwaysList)
        {
            foreach (var link in items)
            {
                lines.Add($"  {label(link)} {link.Url}");
                if (!string.IsNullOrEmpty(link.Error))
                    lines.Add($"    Note: {link.Error}");
                if (!string.IsNullOrEmpty(link.RedirectUrl))
                    lines.Add($"    → {link.RedirectUrl}");
                if (!string.IsNullOrEmpty(link.LinkText))
                    lines.Add($"    Text: \"{link.LinkText}\"");
                if (!string.IsNullOrEmpty(link.OriginalUrl) && link.OriginalUrl != link.Url)
                    lines.Add($"    Original: {link.OriginalUrl}");
                lines.Add($"    Source: {link.Source}");
            }
        }

        lines.Add("");
    }
}

public enum FragmentKind
{
    None,
    InPage,
    Top,
    BareHash,
    HashRoute,
    TextFragment,
    OtherDocument
}

public static class LinkCheckRules
{
    public const int MaxUrlLength = 2000;
    public const int MaxRedirectHops = 5;

    public static FragmentKind ClassifyFragment(string original, Uri pageUri, Uri? resolvedUri)
    {
        if (string.IsNullOrWhiteSpace(original))
            return FragmentKind.None;

        var href = original.Trim();
        if (href.StartsWith("#:~:text=", StringComparison.Ordinal))
            return FragmentKind.TextFragment;
        if (href == "#/" || href == "#!/")
            return FragmentKind.HashRoute;
        if (href.StartsWith("#!/", StringComparison.Ordinal) || href.StartsWith("#/", StringComparison.Ordinal))
            return FragmentKind.HashRoute;
        if (href == "#")
            return FragmentKind.BareHash;
        if (!href.StartsWith('#'))
        {
            if (resolvedUri != null && !string.IsNullOrEmpty(resolvedUri.Fragment))
                return IsSameDocument(pageUri, resolvedUri) ? FragmentKind.InPage : FragmentKind.OtherDocument;
            return FragmentKind.None;
        }

        var id = href[1..];
        if (string.Equals(id, "top", StringComparison.OrdinalIgnoreCase))
            return FragmentKind.Top;
        return FragmentKind.InPage;
    }

    public static bool IsSameDocument(Uri pageUri, Uri linkUri) =>
        string.Equals(pageUri.Host, linkUri.Host, StringComparison.OrdinalIgnoreCase)
        && linkUri.Port == pageUri.Port
        && string.Equals(linkUri.AbsolutePath.TrimEnd('/'), pageUri.AbsolutePath.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);

    public static string? GetInPageFragmentId(string original, Uri pageUri, Uri? resolvedUri)
    {
        var kind = ClassifyFragment(original, pageUri, resolvedUri);
        if (kind is not (FragmentKind.InPage or FragmentKind.Top))
            return null;
        if (original.TrimStart().StartsWith('#'))
            return Uri.UnescapeDataString(original.Trim()[1..]);
        return resolvedUri != null && !string.IsNullOrEmpty(resolvedUri.Fragment)
            ? Uri.UnescapeDataString(resolvedUri.Fragment.TrimStart('#'))
            : null;
    }

    public static bool FragmentTargetExists(string? fragmentId, IReadOnlySet<string> targets)
    {
        if (string.IsNullOrEmpty(fragmentId))
            return true;

        var decoded = Uri.UnescapeDataString(fragmentId);
        if (string.Equals(decoded, "top", StringComparison.OrdinalIgnoreCase))
            return true;

        if (targets.Contains(decoded) || targets.Contains(fragmentId))
            return true;

        if (targets.Contains("user-content-" + decoded) || targets.Contains("user-content-" + fragmentId))
            return true;

        return false;
    }

    public enum InPageFragmentVerdict
    {
        Found,
        Uncertain,
        Missing
    }

    /// <summary>
    /// Static DOM fragment check. When the target is absent and may be client-navigated (e.g. GitHub
    /// <c>?tab=</c> from <c>#readme-ov-file</c>), returns <see cref="InPageFragmentVerdict.Uncertain"/>
    /// instead of a hard missing verdict.
    /// </summary>
    public static InPageFragmentVerdict ClassifyInPageFragment(string? fragmentId, IReadOnlySet<string> targets)
    {
        if (FragmentTargetExists(fragmentId, targets))
            return InPageFragmentVerdict.Found;
        if (IsLikelyClientHandledFragment(fragmentId))
            return InPageFragmentVerdict.Uncertain;
        return InPageFragmentVerdict.Missing;
    }

    public static bool IsLikelyClientHandledFragment(string? fragmentId)
    {
        if (string.IsNullOrEmpty(fragmentId))
            return false;

        var decoded = Uri.UnescapeDataString(fragmentId);
        if (decoded.EndsWith("-ov-file", StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }

    public static bool ShouldSkipGetAfterHead(HttpStatusCode headStatus, Uri uri)
    {
        if (headStatus is HttpStatusCode.Forbidden or HttpStatusCode.NotFound)
            return true;
        if (headStatus != HttpStatusCode.MethodNotAllowed)
            return false;

        var path = uri.AbsolutePath;
        return path.Contains("/pong/", StringComparison.OrdinalIgnoreCase)
               || path.Contains("/click", StringComparison.OrdinalIgnoreCase)
               || path.Contains("/pixel", StringComparison.OrdinalIgnoreCase);
    }

    public static LinkStatus ClassifyFinalHttpStatus(int statusCode)
    {
        return statusCode switch
        {
            >= 200 and < 300 => LinkStatus.Ok,
            >= 300 and < 400 => LinkStatus.Redirect,
            401 or 403 => LinkStatus.Inconclusive,
            404 or 410 => LinkStatus.Broken,
            429 => LinkStatus.RateLimited,
            >= 400 and < 500 => LinkStatus.Broken,
            >= 500 => LinkStatus.Broken,
            _ => LinkStatus.Broken
        };
    }

    public static bool IsHttpOnHttpsPage(Uri pageUri, Uri linkUri) =>
        string.Equals(pageUri.Scheme, "https", StringComparison.OrdinalIgnoreCase)
        && string.Equals(linkUri.Scheme, "http", StringComparison.OrdinalIgnoreCase);

    public static bool IsOverlongUrl(string url) => url.Length > MaxUrlLength;

    public static bool IsInformativeOnlyScheme(string scheme) =>
        string.Equals(scheme, "ftp", StringComparison.OrdinalIgnoreCase);

    public static string StripFragmentForRequest(Uri uri)
    {
        var builder = new UriBuilder(uri) { Fragment = "" };
        return builder.Uri.ToString();
    }
}