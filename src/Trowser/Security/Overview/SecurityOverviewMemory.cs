using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Trowser.Security.Overview;

/// <summary>
/// Per-host memory of the security overview under <c>%LocalAppData%\Trowser\SecurityOverview\{host}.json</c>:
/// finding fingerprints, titles, last verdict, first/last seen and a triage state. Never evidence or values.
/// Gives "new since last run", "fixed since last run", and lets a tester accept or ignore a finding.
/// Modeled on <see cref="SecretsHarvestMemory"/>.
/// </summary>
public sealed class SecurityOverviewMemory
{
    public const string StateOpen = "open";
    public const string StateAccepted = "accepted";
    public const string StateIgnored = "ignored";

    public static readonly string[] States = [StateOpen, StateAccepted, StateIgnored];

    public sealed class Entry
    {
        public string Fingerprint { get; set; } = "";
        public string Section { get; set; } = "";
        public string Title { get; set; } = "";
        public string? LastVerdict { get; set; }
        public string State { get; set; } = StateOpen;
        public string? Note { get; set; }
        public DateTime FirstSeen { get; set; } = DateTime.UtcNow;
        public DateTime LastSeen { get; set; } = DateTime.UtcNow;
        public int TimesSeen { get; set; } = 1;
        /// <summary>Run number (1-based) in which the entry was last seen.</summary>
        public int LastRun { get; set; }
    }

    public sealed class HostMemory
    {
        public string Host { get; set; } = "";
        public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
        public int Runs { get; set; }
        public int? LastElapsedMs { get; set; }
        public Dictionary<string, Entry> Entries { get; set; } = new(StringComparer.Ordinal);
    }

    public sealed class ApplyResult
    {
        public int PreviousRuns { get; init; }
        public List<FixedFinding> Fixed { get; init; } = [];
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true
    };

    private const int MaxEntries = 5_000;

    public static SecurityOverviewMemory Default { get; } = new();

    private readonly string _rootDir;
    private readonly object _lock = new();

    public SecurityOverviewMemory(string? rootDir = null)
    {
        _rootDir = rootDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Trowser", "SecurityOverview");
    }

    public static bool IsValidState(string? state) =>
        state != null && States.Contains(state.Trim().ToLowerInvariant());

    private string GetPath(string host) =>
        Path.Combine(_rootDir, $"{host.Trim().ToLowerInvariant().Replace(":", "_", StringComparison.Ordinal)}.json");

    public HostMemory Load(string host)
    {
        ValidateHost(host);
        lock (_lock)
            return LoadUnlocked(host);
    }

    private HostMemory LoadUnlocked(string host)
    {
        var path = GetPath(host);
        if (!File.Exists(path)) return new HostMemory { Host = host.Trim().ToLowerInvariant() };
        try
        {
            var loaded = JsonSerializer.Deserialize<HostMemory>(File.ReadAllText(path), JsonOptions);
            if (loaded == null) return new HostMemory { Host = host.Trim().ToLowerInvariant() };
            loaded.Entries = new Dictionary<string, Entry>(loaded.Entries, StringComparer.Ordinal);
            return loaded;
        }
        catch (JsonException)
        {
            return new HostMemory { Host = host.Trim().ToLowerInvariant() };
        }
    }

    private void SaveUnlocked(HostMemory memory)
    {
        memory.UpdatedAt = DateTime.UtcNow;
        if (memory.Entries.Count > MaxEntries)
        {
            var drop = memory.Entries.Values
                .Where(e => e.State == StateOpen)
                .OrderBy(e => e.LastSeen)
                .Take(memory.Entries.Count - MaxEntries)
                .Select(e => e.Fingerprint)
                .ToList();
            foreach (var fp in drop) memory.Entries.Remove(fp);
        }
        Directory.CreateDirectory(_rootDir);
        File.WriteAllText(GetPath(memory.Host), JsonSerializer.Serialize(memory, JsonOptions));
    }

    /// <summary>
    /// Mark findings new or known and copy their triage state. A FAIL or WARN seen in the previous run that is
    /// missing now is reported as fixed, but only when its section ran this time (<paramref name="testedSections"/>).
    /// Info findings are not remembered.
    /// </summary>
    public ApplyResult Apply(string host, IEnumerable<SecurityOverviewFinding> findings,
        IReadOnlyCollection<string> testedSections, int elapsedMs)
    {
        ValidateHost(host);
        lock (_lock)
        {
            var memory = LoadUnlocked(host);
            var previousRun = memory.Runs;
            var thisRun = previousRun + 1;
            var now = DateTime.UtcNow;
            var seen = new HashSet<string>(StringComparer.Ordinal);

            foreach (var f in findings)
            {
                if (string.IsNullOrEmpty(f.Fingerprint) || !seen.Add(f.Fingerprint)) continue;
                var remember = f.Verdict is OverviewVerdict.Fail or OverviewVerdict.Warn;
                if (memory.Entries.TryGetValue(f.Fingerprint, out var entry))
                {
                    entry.LastSeen = now;
                    entry.TimesSeen++;
                    entry.LastRun = thisRun;
                    entry.LastVerdict = f.Verdict;
                    entry.Title = SecretsHarvestPipeline.TruncateForDisplay(f.Title, 200);
                    f.Triage = entry.State;
                    f.IsNew = false;
                }
                else if (remember)
                {
                    memory.Entries[f.Fingerprint] = new Entry
                    {
                        Fingerprint = f.Fingerprint,
                        Section = f.Section,
                        Title = SecretsHarvestPipeline.TruncateForDisplay(f.Title, 200),
                        LastVerdict = f.Verdict,
                        FirstSeen = now,
                        LastSeen = now,
                        LastRun = thisRun
                    };
                    f.Triage = StateOpen;
                    f.IsNew = previousRun > 0;
                }
            }

            var fixedList = previousRun == 0
                ? []
                : memory.Entries.Values
                    .Where(e => e.LastRun == previousRun && !seen.Contains(e.Fingerprint)
                                && e.State == StateOpen
                                && e.LastVerdict is OverviewVerdict.Fail or OverviewVerdict.Warn
                                && testedSections.Contains(e.Section, StringComparer.OrdinalIgnoreCase))
                    .Select(e => new FixedFinding { Fingerprint = e.Fingerprint, Section = e.Section, Title = e.Title, LastVerdict = e.LastVerdict })
                    .ToList();

            // Entries of sections that did not run keep their last-run marker so they can be judged next time.
            foreach (var e in memory.Entries.Values)
                if (e.LastRun == previousRun && !testedSections.Contains(e.Section, StringComparer.OrdinalIgnoreCase))
                    e.LastRun = thisRun;

            memory.Runs = thisRun;
            memory.LastElapsedMs = elapsedMs;
            SaveUnlocked(memory);
            return new ApplyResult { PreviousRuns = previousRun, Fixed = fixedList };
        }
    }

    /// <summary>Set the triage state of a fingerprint. Creates the entry when it has not been seen yet.</summary>
    public Entry Triage(string host, string fingerprint, string state, string? note = null)
    {
        ValidateHost(host);
        if (!SecretsHarvestMemory.IsValidFingerprint(fingerprint))
            throw new ArgumentException("Invalid fingerprint. Use the hex fingerprint of a security overview finding.");
        if (!IsValidState(state))
            throw new ArgumentException("Invalid state. Use open, accepted, or ignored.");
        fingerprint = fingerprint.Trim().ToUpperInvariant();
        state = state.Trim().ToLowerInvariant();
        lock (_lock)
        {
            var memory = LoadUnlocked(host);
            if (!memory.Entries.TryGetValue(fingerprint, out var entry))
            {
                entry = new Entry { Fingerprint = fingerprint, TimesSeen = 0 };
                memory.Entries[fingerprint] = entry;
            }
            entry.State = state;
            if (note != null) entry.Note = SecretsHarvestPipeline.TruncateForDisplay(note, 500);
            SaveUnlocked(memory);
            return entry;
        }
    }

    public bool Clear(string host)
    {
        ValidateHost(host);
        lock (_lock)
        {
            var path = GetPath(host);
            if (!File.Exists(path)) return false;
            File.Delete(path);
            return true;
        }
    }

    private static void ValidateHost(string? host)
    {
        if (!SecretsHarvestMemory.IsValidHost(host))
            throw new ArgumentException("Invalid host. Use a hostname or host:port (letters, digits, dot, colon, underscore, hyphen).");
    }
}
