using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Trowser.Security.ActiveScan;

/// <summary>What changed since the previous active scan of the same host.</summary>
public sealed class ActiveScanSince
{
    public int PreviousRuns { get; set; }
    public DateTime? PreviousRunAt { get; set; }
    public List<string> NewIds { get; set; } = [];
    public List<ActiveScanMemory.Entry> Fixed { get; set; } = [];
    public List<string> AcceptedIds { get; set; } = [];
}

/// <summary>
/// Per-host memory of active-scan findings under <c>%LocalAppData%\Trowser\ActiveScan\{host}.json</c>:
/// finding id, scanner, endpoint, title, verdict and triage state, plus the server fingerprint labels
/// (database, OS, template engine, framework, WAF). Never payloads, evidence or values.
/// Gives "new / fixed since last run", quiet accepted risks and a retest plan.
/// </summary>
public sealed class ActiveScanMemory
{
    public const string StateOpen = "open";
    public const string StateAccepted = "accepted";

    public sealed class Entry
    {
        public string Id { get; set; } = "";
        public string Scanner { get; set; } = "";
        public string Endpoint { get; set; } = "";
        public string Method { get; set; } = "";
        public string Title { get; set; } = "";
        public string Verdict { get; set; } = "";
        public string State { get; set; } = StateOpen;
        public string? Note { get; set; }
        public DateTime FirstSeen { get; set; } = DateTime.UtcNow;
        public DateTime LastSeen { get; set; } = DateTime.UtcNow;
        public bool Fixed { get; set; }
    }

    public sealed class HostMemory
    {
        public string Host { get; set; } = "";
        public DateTime? UpdatedAt { get; set; }
        public int Runs { get; set; }
        public Dictionary<string, Entry> Entries { get; set; } = new(StringComparer.Ordinal);
        /// <summary>Server fingerprint from earlier runs (labels only, no response content).</summary>
        public ProfileMemory? Profile { get; set; }
    }

    /// <summary>Serializable <see cref="Probing.TechProfile"/>.</summary>
    public sealed class ProfileMemory
    {
        public List<string> Databases { get; set; } = [];
        public string? Os { get; set; }
        public List<string> Templates { get; set; } = [];
        public string? Framework { get; set; }
        public string? Waf { get; set; }
        public List<string> Techniques { get; set; } = [];

        public static ProfileMemory From(Probing.TechProfile p) => new()
        {
            Databases = p.Databases.ToList(),
            Os = p.Os,
            Templates = p.Templates.ToList(),
            Framework = p.Framework,
            Waf = p.Waf,
            Techniques = p.Techniques.Order(StringComparer.OrdinalIgnoreCase).ToList()
        };

        public Probing.TechProfile ToProfile()
        {
            var p = new Probing.TechProfile();
            foreach (var d in Databases ?? [])
                if (!string.IsNullOrWhiteSpace(d) && !p.Databases.Contains(d)) p.Databases.Add(d);
            p.SetOs(string.IsNullOrWhiteSpace(Os) ? null : Os);
            foreach (var t in Templates ?? []) p.AddTemplate(t);
            p.SetFramework(Framework);
            p.SetWaf(Waf);
            foreach (var t in Techniques ?? [])
                if (!string.IsNullOrWhiteSpace(t)) p.Techniques.Add(t);
            return p;
        }
    }

    /// <summary>The host's remembered fingerprint, or null when no earlier run recorded one.</summary>
    public Probing.TechProfile? LoadProfile(string host)
    {
        var p = Load(host).Profile?.ToProfile();
        return p is { IsEmpty: false } ? p : null;
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true
    };

    private const int MaxEntries = 2_000;

    public static ActiveScanMemory Default { get; } = new();

    private readonly string _rootDir;
    private readonly object _lock = new();

    public ActiveScanMemory(string? rootDir = null)
    {
        _rootDir = rootDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Trowser", "ActiveScan");
    }

    private static string Norm(string host) => host.Trim().ToLowerInvariant();

    private string GetPath(string host) =>
        Path.Combine(_rootDir, $"{Norm(host).Replace(":", "_", StringComparison.Ordinal)}.json");

    public HostMemory Load(string host)
    {
        lock (_lock) return LoadUnlocked(host);
    }

    private HostMemory LoadUnlocked(string host)
    {
        var path = GetPath(host);
        try
        {
            if (File.Exists(path)
                && JsonSerializer.Deserialize<HostMemory>(File.ReadAllText(path), JsonOptions) is { } m)
            {
                m.Entries = new Dictionary<string, Entry>(m.Entries, StringComparer.Ordinal);
                return m;
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException) { }
        return new HostMemory { Host = Norm(host) };
    }

    private void SaveUnlocked(HostMemory m)
    {
        m.UpdatedAt = DateTime.UtcNow;
        if (m.Entries.Count > MaxEntries)
            foreach (var id in m.Entries.Values.OrderBy(e => e.LastSeen).Take(m.Entries.Count - MaxEntries).Select(e => e.Id).ToList())
                m.Entries.Remove(id);
        Directory.CreateDirectory(_rootDir);
        File.WriteAllText(GetPath(m.Host), JsonSerializer.Serialize(m, JsonOptions));
    }

    /// <summary>
    /// Fold a finished run into the host memory. Accepted findings are quieted (verdict becomes info).
    /// An open fail/lead from earlier is "fixed" only when its check ran, to completion, over its endpoint.
    /// </summary>
    public ActiveScanSince Record(
        string host, AutoScanPipeline.AutoScanResult result,
        IReadOnlyList<string>? scope = null, bool targeted = false)
    {
        lock (_lock)
        {
            var mem = LoadUnlocked(host);
            var since = new ActiveScanSince { PreviousRuns = mem.Runs, PreviousRunAt = mem.UpdatedAt };
            var now = DateTime.UtcNow;
            var seen = new HashSet<string>(StringComparer.Ordinal);

            foreach (var f in result.Findings)
            {
                if (string.IsNullOrEmpty(f.Id)) continue;
                seen.Add(f.Id);
                if (mem.Entries.TryGetValue(f.Id, out var e))
                {
                    e.LastSeen = now;
                    e.Fixed = false;
                    e.Verdict = f.Verdict;
                    e.Title = f.Title;
                    if (e.State == StateAccepted)
                    {
                        since.AcceptedIds.Add(f.Id);
                        f.Verdict = ActiveScanPolicy.VerdictInfo;
                        f.Why = "Accepted risk" + (string.IsNullOrEmpty(e.Note) ? "" : $" ({e.Note})") + ". " + f.Why;
                    }
                }
                else
                {
                    if (f.Verdict != ActiveScanPolicy.VerdictInfo) since.NewIds.Add(f.Id);
                    mem.Entries[f.Id] = new Entry
                    {
                        Id = f.Id, Scanner = f.Scanner, Endpoint = f.Endpoint, Method = f.Method,
                        Title = f.Title, Verdict = f.Verdict, FirstSeen = now, LastSeen = now
                    };
                }
            }

            if (!result.Partial && !result.BudgetExhausted && !targeted && !ActiveScanReport.NothingTested(result))
            {
                var ran = new HashSet<string>(
                    result.ScannersRun.Select(ActiveScanDefaults.CheckForScanner).OfType<string>(), StringComparer.OrdinalIgnoreCase);
                foreach (var e in mem.Entries.Values)
                {
                    if (seen.Contains(e.Id) || e.Fixed || e.Verdict == ActiveScanPolicy.VerdictInfo) continue;
                    if (ActiveScanDefaults.CheckForScanner(e.Scanner) is not { } check || !ran.Contains(check)) continue;
                    if (scope is { Count: > 0 } && !scope.Any(g =>
                            SecurityPathExclusion.MatchesGlob(SecurityPathExclusion.ExtractPathAndQuery(e.Endpoint), g)))
                        continue;
                    e.Fixed = true;
                    since.Fixed.Add(e);
                }
            }

            mem.Runs++;
            if (result.Tech is { IsEmpty: false } tech)
                mem.Profile = ProfileMemory.From(tech);
            SaveUnlocked(mem);
            return since;
        }
    }

    /// <summary>Accept (quiet) a finding id as a known risk. Returns false when the id was never seen on this host.</summary>
    public bool Accept(string host, string id, string? note = null)
    {
        lock (_lock)
        {
            var mem = LoadUnlocked(host);
            if (!mem.Entries.TryGetValue(id.Trim(), out var e)) return false;
            e.State = StateAccepted;
            e.Note = note;
            SaveUnlocked(mem);
            return true;
        }
    }

    /// <summary>Checks and endpoint paths of the open (not fixed, not accepted) fail/lead findings, for a retest.</summary>
    public (List<string> Checks, List<string> Paths)? RetestPlan(string host)
    {
        var open = Load(host).Entries.Values
            .Where(e => !e.Fixed && e.State == StateOpen && e.Verdict is ActiveScanPolicy.VerdictFail or ActiveScanPolicy.VerdictLead)
            .ToList();
        if (open.Count == 0) return null;
        return (
            open.Select(e => ActiveScanDefaults.CheckForScanner(e.Scanner)).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            open.Select(e => ToGlob(e.Endpoint)).Distinct(StringComparer.Ordinal).ToList());
    }

    /// <summary>Absolute GET URLs of the open findings (at most <paramref name="max"/>), so a retest can reload them when the browser is elsewhere.</summary>
    public List<string> RetestUrls(string host, int max = 6)
    {
        var urls = new List<string>();
        foreach (var e in Load(host).Entries.Values
                     .Where(e => !e.Fixed && e.State == StateOpen && e.Verdict is ActiveScanPolicy.VerdictFail or ActiveScanPolicy.VerdictLead))
        {
            if (!string.Equals(e.Method, "GET", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(e.Method)) continue;
            var url = e.Endpoint;
            if (url.StartsWith("/", StringComparison.Ordinal)) url = "https://" + host + url;
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https")) continue;
            if (!urls.Contains(url, StringComparer.OrdinalIgnoreCase)) urls.Add(url);
            if (urls.Count >= max) break;
        }
        return urls;
    }

    private static string ToGlob(string endpoint)
    {
        var path = SecurityPathExclusion.ExtractPathAndQuery(endpoint);
        var q = path.IndexOf('?');
        if (q >= 0) path = path[..q];
        return System.Text.RegularExpressions.Regex.Replace(path, @"\{[^}]*\}|%7B[^/]*?%7D", "*", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
    }
}
