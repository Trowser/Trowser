using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Trowser.Security;

/// <summary>
/// Per-host secrets-harvest memory under <c>%LocalAppData%\Trowser\SecretsHarvest\{host}.json</c>.
/// Holds fingerprints (truncated SHA-256 of the value), rule id, category, first/last seen, and a triage
/// state. Never the value. Modeled on <see cref="Authz.AccessModelStore"/>.
/// </summary>
public sealed class SecretsHarvestMemory
{
    public const string StateOpen = "open";
    public const string StateAccepted = "accepted";
    public const string StateIgnored = "ignored";

    public static readonly string[] States = [StateOpen, StateAccepted, StateIgnored];

    public sealed class Entry
    {
        public string Fingerprint { get; set; } = "";
        public string? RuleId { get; set; }
        public string Category { get; set; } = "";
        public string? Location { get; set; }
        public string State { get; set; } = StateOpen;
        public string? Note { get; set; }
        public DateTime FirstSeen { get; set; } = DateTime.UtcNow;
        public DateTime LastSeen { get; set; } = DateTime.UtcNow;
        public int TimesSeen { get; set; } = 1;
    }

    public sealed class HostMemory
    {
        public string Host { get; set; } = "";
        public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
        public int Runs { get; set; }
        public Dictionary<string, Entry> Entries { get; set; } = new(StringComparer.Ordinal);
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true
    };

    private static readonly Regex ValidHostPattern = new(@"^[a-zA-Z0-9][a-zA-Z0-9.:_-]{0,253}$", RegexOptions.Compiled);
    private static readonly Regex ValidFingerprint = new(@"^[A-Fa-f0-9]{8,64}$", RegexOptions.Compiled);

    private const int MaxEntries = 5_000;

    public static SecretsHarvestMemory Default { get; } = new();

    private readonly string _rootDir;
    private readonly object _lock = new();

    public SecretsHarvestMemory(string? rootDir = null)
    {
        _rootDir = rootDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Trowser", "SecretsHarvest");
    }

    public static bool IsValidHost(string? host) =>
        !string.IsNullOrWhiteSpace(host) && ValidHostPattern.IsMatch(host.Trim());

    public static bool IsValidFingerprint(string? fp) =>
        !string.IsNullOrWhiteSpace(fp) && ValidFingerprint.IsMatch(fp.Trim());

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
            // Keep triaged entries; drop the oldest open ones.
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
    /// Mark findings new or known, copy their triage state, and record this run.
    /// Returns the number of findings suppressed by an <c>accepted</c> or <c>ignored</c> state.
    /// </summary>
    public int Apply(string host, List<SecretsHarvestPipeline.SecretFinding> findings)
    {
        ValidateHost(host);
        lock (_lock)
        {
            var memory = LoadUnlocked(host);
            var firstRun = memory.Runs == 0 && memory.Entries.Count == 0;
            var now = DateTime.UtcNow;
            var triaged = 0;
            foreach (var f in findings)
            {
                var fp = f.Fingerprint;
                if (memory.Entries.TryGetValue(fp, out var entry))
                {
                    entry.LastSeen = now;
                    entry.TimesSeen++;
                    f.Triage = entry.State;
                    f.IsNew = false;
                    if (entry.State != StateOpen) triaged++;
                }
                else
                {
                    memory.Entries[fp] = new Entry
                    {
                        Fingerprint = fp,
                        RuleId = f.RuleId,
                        Category = f.Category,
                        Location = SecretsHarvestPipeline.TruncateForDisplay(f.Location, 200),
                        FirstSeen = now,
                        LastSeen = now
                    };
                    f.Triage = StateOpen;
                    // The first run has no baseline, so nothing is "new since last run".
                    f.IsNew = !firstRun;
                }
            }
            memory.Runs++;
            SaveUnlocked(memory);
            return triaged;
        }
    }

    /// <summary>Set the triage state of a fingerprint. Creates the entry when it has not been seen yet.</summary>
    public Entry Triage(string host, string fingerprint, string state, string? note = null)
    {
        ValidateHost(host);
        if (!IsValidFingerprint(fingerprint))
            throw new ArgumentException("Invalid fingerprint. Use the hex fingerprint from a harvest finding.");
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
        if (!IsValidHost(host))
            throw new ArgumentException("Invalid host. Use a hostname or host:port (letters, digits, dot, colon, underscore, hyphen).");
    }
}
