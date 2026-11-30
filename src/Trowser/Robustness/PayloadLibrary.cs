using System.Collections.Concurrent;
using System.IO;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using Trowser.Security;

namespace Trowser.Robustness;

/// <summary>One payload set as listed by <see cref="PayloadLibrary"/>.</summary>
public sealed class PayloadSetInfo
{
    public string Id { get; init; } = "";

    /// <summary><c>starter</c>, <c>user</c>, <c>built-in</c>, <c>ext</c>, or <c>corpora</c>.</summary>
    public string Source { get; init; } = "";
    public string Name { get; init; } = "";
    public string? Description { get; init; }
    public List<string> Tags { get; init; } = [];

    /// <summary>Number of payloads, or -1 when not loaded yet (large external folders).</summary>
    public int Count { get; init; }
    public List<string> Samples { get; init; } = [];
    public bool Editable { get; init; }
    public bool Destructive => Tags.Contains("destructive");

    /// <summary>Built-ins only: payloads in the set that are skipped below safetyMode aggressive.</summary>
    public int DestructivePayloads { get; init; }

    /// <summary>Error reading the file (too large, invalid JSON), if any.</summary>
    public string? Error { get; init; }
    public int DuplicatesRemoved { get; init; }

    [System.Text.Json.Serialization.JsonIgnore]
    internal string? FilePath { get; init; }
}

/// <summary>A folder of wordlists registered by the user and read in place.</summary>
public sealed class PayloadExtraFolder
{
    public string Label { get; set; } = "";
    public string Path { get; set; } = "";
}

/// <summary>
/// The one place that turns a payload set id into a list of strings. Sources, in picker order:
/// <list type="bullet">
/// <item><c>starter/&lt;name&gt;</c> — small non-destructive sets embedded in Trowser.</item>
/// <item><c>user/&lt;path&gt;</c> — <c>%APPDATA%\Trowser\Payloads\</c> (*.txt, *.json), editable.</item>
/// <item>bare names (<c>sqli-basic</c>) — <see cref="FuzzerPayloads.BuiltIn"/>, unchanged.</item>
/// <item><c>ext/&lt;label&gt;/&lt;path&gt;</c> — folders the user registered (e.g. a SecLists checkout).</item>
/// <item><c>corpora/&lt;path&gt;</c> — every file under the <see cref="PayloadCatalog"/> corpora root.</item>
/// </list>
/// Folders are rescanned on every listing, so files dropped in appear without a restart.
/// </summary>
public sealed class PayloadLibrary
{
    private const string StarterResourcePrefix = "Trowser.Resources.Payloads.";
    private const int MaxListedFilesPerRoot = 5000;
    private const long MaxCountedBytes = 512 * 1024;

    private static readonly Regex SafeSegment = new(@"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,79}$", RegexOptions.Compiled);
    private static readonly string[] Extensions = [".txt", ".json"];

    private static readonly Lazy<PayloadLibrary> DefaultLazy = new(() =>
    {
        var appData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Trowser");
        return new PayloadLibrary(
            Path.Combine(appData, "Payloads"),
            Path.Combine(appData, "payload-library.json"),
            PayloadCatalog.GetCorporaRoot);
    });

    public static PayloadLibrary Default => DefaultLazy.Value;

    private static readonly Lazy<IReadOnlyList<(string Name, PayloadFile File)>> StarterSets = new(LoadStarterSets);

    private readonly string? _settingsPath;
    private readonly Func<string?> _corporaRoot;
    private readonly ConcurrentDictionary<string, (DateTime Mtime, long Size, PayloadFile File)> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _settingsLock = new();

    public PayloadLibrary(string userRoot, string? settingsPath, Func<string?>? corporaRoot = null)
    {
        UserRoot = Path.GetFullPath(userRoot);
        _settingsPath = settingsPath;
        _corporaRoot = corporaRoot ?? (() => null);
    }

    public string UserRoot { get; }

    /// <summary>Create the user folder and seed it with a README on first use.</summary>
    public string EnsureUserRoot()
    {
        var fresh = !Directory.Exists(UserRoot);
        Directory.CreateDirectory(UserRoot);
        if (fresh)
        {
            try
            {
                using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(StarterResourcePrefix + "README.md");
                if (stream != null)
                {
                    using var reader = new StreamReader(stream);
                    File.WriteAllText(Path.Combine(UserRoot, "README.md"), reader.ReadToEnd());
                }
            }
            catch (Exception ex)
            {
                TrowserLog.Warn($"Seeding payload folder failed: {ex.Message}");
            }
        }
        return UserRoot;
    }

    // ─────────────── Listing ───────────────

    /// <summary>All sets in picker order. <paramref name="sampleCount"/> payloads per set are included.</summary>
    public List<PayloadSetInfo> List(int sampleCount = 5)
    {
        var list = new List<PayloadSetInfo>();

        foreach (var (name, file) in StarterSets.Value)
            list.Add(Info("starter/" + name, "starter", name, file, sampleCount, editable: false, path: null));

        if (Directory.Exists(UserRoot))
            list.AddRange(ScanRoot(UserRoot, "user/", "user", sampleCount, editable: true, countAll: true));

        foreach (var (name, payloads) in FuzzerPayloads.BuiltIn)
        {
            var info = BuiltInInfo(name);
            info.Samples.AddRange(payloads.Take(sampleCount).Select(FuzzText.Clean));
            list.Add(info);
        }

        foreach (var folder in ExtraFolders())
        {
            if (Directory.Exists(folder.Path))
                list.AddRange(ScanRoot(folder.Path, $"ext/{folder.Label}/", "ext", sampleCount, editable: false, countAll: false));
        }

        var corpora = _corporaRoot();
        if (corpora != null && Directory.Exists(corpora))
            list.AddRange(ScanRoot(corpora, "corpora/", "corpora", sampleCount, editable: false, countAll: false));

        return list;
    }

    private IEnumerable<PayloadSetInfo> ScanRoot(string root, string idPrefix, string source, int sampleCount, bool editable, bool countAll)
    {
        IEnumerable<string> files;
        try
        {
            files = Directory.EnumerateFiles(root, "*.*", SearchOption.AllDirectories)
                .Where(f => Extensions.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase))
                .Take(MaxListedFilesPerRoot)
                .ToList();
        }
        catch (Exception ex)
        {
            TrowserLog.Warn($"Payload folder scan failed for {root}: {ex.Message}");
            yield break;
        }

        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in files.OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            var rel = Path.GetRelativePath(root, path).Replace('\\', '/');
            var id = idPrefix + StripExtension(rel);
            if (!seenIds.Add(id)) continue; // a.txt wins over a.json

            var name = Path.GetFileNameWithoutExtension(path);
            long size;
            try { size = new FileInfo(path).Length; } catch { continue; }

            if (!countAll && size > MaxCountedBytes && !_cache.ContainsKey(path))
            {
                yield return new PayloadSetInfo
                {
                    Id = id, Source = source, Name = name, Count = -1, Editable = editable, FilePath = path,
                    Error = size > PayloadFileFormat.MaxFileBytes ? "File is larger than 10 MB" : null,
                };
                continue;
            }

            PayloadSetInfo info;
            try
            {
                var file = ReadCached(path);
                info = Info(id, source, file.Name ?? name, file, sampleCount, editable, path);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or JsonException or UnauthorizedAccessException)
            {
                info = new PayloadSetInfo { Id = id, Source = source, Name = name, Count = 0, Editable = editable, FilePath = path, Error = ex.Message };
            }
            yield return info;
        }
    }

    private static PayloadSetInfo Info(string id, string source, string name, PayloadFile file, int sampleCount, bool editable, string? path) =>
        new()
        {
            Id = id,
            Source = source,
            Name = name,
            Description = file.Description,
            Tags = file.Tags,
            Count = file.Payloads.Count,
            Samples = file.Payloads.Take(sampleCount).Select(FuzzText.Clean).ToList(),
            Editable = editable,
            DuplicatesRemoved = file.DuplicatesRemoved,
            FilePath = path,
        };

    /// <summary>
    /// Built-in sets are not destructive as a whole; individual destructive payloads in them
    /// (DROP TABLE, xp_cmdshell) are tagged <c>partly-destructive</c> and only sent at aggressive.
    /// </summary>
    private static PayloadSetInfo BuiltInInfo(string name)
    {
        var payloads = FuzzerPayloads.BuiltIn[name];
        var destructive = FuzzerPayloads.CountDestructive(name);
        return new PayloadSetInfo
        {
            Id = name,
            Source = "built-in",
            Name = name,
            Count = payloads.Length,
            Tags = destructive > 0 ? ["partly-destructive"] : [],
            Description = destructive > 0
                ? $"{destructive} destructive payload(s) (DROP TABLE, xp_cmdshell …) are only sent at safetyMode aggressive."
                : null,
            DestructivePayloads = destructive,
        };
    }

    // ─────────────── Resolution ───────────────

    /// <summary>
    /// Resolve a set id. Exact ids win; a bare name resolves to a built-in first (unchanged
    /// behavior), then to a unique starter or user set with that name.
    /// </summary>
    public PayloadSetInfo? Find(string id, out string? error)
    {
        error = null;
        id = id.Trim();
        if (id.Length == 0) { error = "Payload set id is empty."; return null; }

        var slash = id.IndexOf('/');
        if (slash < 0)
        {
            if (FuzzerPayloads.BuiltIn.TryGetValue(id, out var b))
                return BuiltInInfo(id);

            var matches = new List<PayloadSetInfo>();
            if (StarterSets.Value.Any(s => s.Name.Equals(id, StringComparison.OrdinalIgnoreCase)))
                matches.Add(Find("starter/" + StarterSets.Value.First(s => s.Name.Equals(id, StringComparison.OrdinalIgnoreCase)).Name, out _)!);
            if (Directory.Exists(UserRoot))
                matches.AddRange(ScanRoot(UserRoot, "user/", "user", 0, true, true)
                    .Where(s => s.Name.Equals(id, StringComparison.OrdinalIgnoreCase) || s.Id.EndsWith("/" + id, StringComparison.OrdinalIgnoreCase)));
            if (matches.Count == 1) return matches[0];
            error = matches.Count == 0
                ? $"Payload set '{id}' not found."
                : $"Payload set name '{id}' is ambiguous: {string.Join(", ", matches.Select(m => m.Id))}. Use the full id.";
            return null;
        }

        var prefix = id[..slash].ToLowerInvariant();
        var rest = id[(slash + 1)..];
        switch (prefix)
        {
            case "starter":
            {
                var s = StarterSets.Value.FirstOrDefault(x => x.Name.Equals(rest, StringComparison.OrdinalIgnoreCase));
                if (s.File == null) { error = $"Starter set '{rest}' not found."; return null; }
                return Info("starter/" + s.Name, "starter", s.Name, s.File, 0, false, null);
            }
            case "user":
                return FindFile(UserRoot, rest, "user/", "user", editable: true, out error);
            case "ext":
            {
                var slash2 = rest.IndexOf('/');
                var label = slash2 > 0 ? rest[..slash2] : rest;
                var folder = ExtraFolders().FirstOrDefault(f => f.Label.Equals(label, StringComparison.OrdinalIgnoreCase));
                if (folder == null || slash2 < 0) { error = $"Extra payload folder '{label}' is not registered."; return null; }
                return FindFile(folder.Path, rest[(slash2 + 1)..], $"ext/{folder.Label}/", "ext", editable: false, out error);
            }
            case "corpora":
            {
                var root = _corporaRoot();
                if (root == null) { error = "No corpora folder (run scripts/fetch-corpora.ps1 or set TROWSER_CORPORA)."; return null; }
                return FindFile(root, rest, "corpora/", "corpora", editable: false, out error);
            }
            default:
                error = $"Unknown payload source '{prefix}'. Use starter/, user/, ext/, corpora/ or a built-in name.";
                return null;
        }
    }

    private PayloadSetInfo? FindFile(string root, string relId, string idPrefix, string source, bool editable, out string? error)
    {
        error = null;
        var path = ResolveUnderRoot(root, relId, mustExist: true);
        if (path == null) { error = $"Payload set '{idPrefix}{relId}' not found."; return null; }
        try
        {
            var file = ReadCached(path);
            return Info(idPrefix + StripExtension(Path.GetRelativePath(root, path).Replace('\\', '/')), source,
                file.Name ?? Path.GetFileNameWithoutExtension(path), file, 0, editable, path);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or JsonException or UnauthorizedAccessException)
        {
            error = $"Cannot read payload set '{idPrefix}{relId}': {ex.Message}";
            return null;
        }
    }

    /// <summary>Payloads of a set, or null with <paramref name="error"/> set.</summary>
    public string[]? Resolve(string id, PayloadProfile profile, out PayloadSetInfo? info, out string? error)
    {
        info = Find(id, out error);
        if (info == null) return null;
        var found = info;
        switch (found.Source)
        {
            case "built-in":
                return FuzzerPayloads.Resolve(found.Id, profile);
            case "starter":
                return StarterSets.Value.First(s => ("starter/" + s.Name).Equals(found.Id, StringComparison.OrdinalIgnoreCase)).File.Payloads.ToArray();
            default:
                return ReadCached(found.FilePath!).Payloads.ToArray();
        }
    }

    /// <summary>Payloads of a set; throws <see cref="ArgumentException"/> when it cannot be resolved.</summary>
    public string[] Get(string id, PayloadProfile profile = PayloadProfile.Small) =>
        Resolve(id, profile, out _, out var error) ?? throw new ArgumentException(error);

    private PayloadFile ReadCached(string path)
    {
        var fi = new FileInfo(path);
        if (_cache.TryGetValue(path, out var hit) && hit.Mtime == fi.LastWriteTimeUtc && hit.Size == fi.Length)
            return hit.File;
        var file = PayloadFileFormat.Read(path);
        _cache[path] = (fi.LastWriteTimeUtc, fi.Length, file);
        return file;
    }

    // ─────────────── Saving ───────────────

    /// <summary>
    /// Save a set into the user folder. <paramref name="name"/> may contain up to three
    /// sub-folders (<c>project/api/ids</c>); it never leaves the user folder. Lists that do not
    /// round-trip through .txt (newlines, comment-like lines) are written as .json.
    /// </summary>
    public PayloadSetInfo Save(string name, IEnumerable<string> payloads, string? description = null,
        IEnumerable<string>? tags = null, bool overwrite = false)
    {
        var rel = NormalizeUserName(name);
        var list = PayloadFileFormat.Dedupe(payloads, out _);
        if (list.Count == 0)
            throw new ArgumentException("A payload set needs at least one payload.");

        var file = new PayloadFile
        {
            Name = null,
            Description = description,
            Tags = (tags ?? []).Select(t => t.Trim().ToLowerInvariant()).Where(t => t.Length > 0).Distinct().ToList(),
            Payloads = list,
        };

        EnsureUserRoot();
        var asText = PayloadFileFormat.FitsText(list);
        var path = ResolveUnderRoot(UserRoot, rel + (asText ? ".txt" : ".json"), mustExist: false)
                   ?? throw new ArgumentException($"Invalid payload set name '{name}'.");
        var other = Path.ChangeExtension(path, asText ? ".json" : ".txt");
        if (!overwrite && (File.Exists(path) || File.Exists(other)))
            throw new ArgumentException($"Payload set 'user/{rel}' already exists. Pass overwrite: true to replace it.");

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, asText ? PayloadFileFormat.WriteText(file) : PayloadFileFormat.WriteJson(file));
        if (File.Exists(other)) File.Delete(other);
        return Find("user/" + rel, out var err) ?? throw new IOException(err);
    }

    /// <summary>Copy a .txt / .json file into the user folder so it keeps working if the original moves.</summary>
    public PayloadSetInfo ImportFile(string sourcePath, string? name = null, bool overwrite = false)
    {
        var parsed = PayloadFileFormat.Read(sourcePath);
        var setName = name ?? SanitizeName(Path.GetFileNameWithoutExtension(sourcePath));
        return Save(setName, parsed.Payloads, parsed.Description, parsed.Tags, overwrite);
    }

    /// <summary>Copy one existing set (starter, built-in, external) into the user folder for editing.</summary>
    public PayloadSetInfo Duplicate(string id, string newName, bool overwrite = false)
    {
        var payloads = Resolve(id, PayloadProfile.Small, out var info, out var error) ?? throw new ArgumentException(error);
        return Save(newName, payloads, info?.Description, info?.Tags, overwrite);
    }

    public bool Delete(string id, out string? error)
    {
        error = null;
        if (!id.StartsWith("user/", StringComparison.OrdinalIgnoreCase))
        {
            error = "Only sets in My payloads (user/…) can be deleted.";
            return false;
        }
        var path = ResolveUnderRoot(UserRoot, id[5..], mustExist: true);
        if (path == null)
        {
            error = $"Payload set '{id}' not found.";
            return false;
        }
        File.Delete(path);
        _cache.TryRemove(path, out _);
        return true;
    }

    /// <summary>Make a file name into a valid set name (used by imports).</summary>
    public static string SanitizeName(string name)
    {
        var chars = name.Select(c => char.IsLetterOrDigit(c) || c is ' ' or '_' or '-' or '.' ? c : '-').ToArray();
        var s = new string(chars).Trim(' ', '.', '-');
        if (s.Length == 0) s = "payloads";
        if (!char.IsLetterOrDigit(s[0])) s = "p" + s;
        return s.Length > 80 ? s[..80] : s;
    }

    private static string NormalizeUserName(string name)
    {
        var n = (name ?? "").Trim().Replace('\\', '/');
        if (n.StartsWith("user/", StringComparison.OrdinalIgnoreCase)) n = n[5..];
        foreach (var ext in Extensions)
            if (n.EndsWith(ext, StringComparison.OrdinalIgnoreCase)) n = n[..^ext.Length];
        var segments = n.Split('/');
        if (n.Length == 0 || segments.Length > 4 || segments.Any(s => s is "." or ".." || !SafeSegment.IsMatch(s) || s.EndsWith('.')))
            throw new ArgumentException(
                $"Invalid payload set name '{name}'. Use letters, digits, space, '_', '-', '.', at most 3 sub-folders separated by '/', no '..'.");
        return string.Join('/', segments);
    }

    /// <summary>Full path of <paramref name="rel"/> under <paramref name="root"/>, or null if it escapes the root.</summary>
    private static string? ResolveUnderRoot(string root, string rel, bool mustExist)
    {
        if (rel.Length == 0 || rel.Contains(':') || rel.StartsWith('/') || rel.StartsWith('\\'))
            return null;
        if (rel.Replace('\\', '/').Split('/').Any(s => s == ".."))
            return null;

        var fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var candidates = Path.HasExtension(rel) && Extensions.Contains(Path.GetExtension(rel), StringComparer.OrdinalIgnoreCase)
            ? [rel]
            : Extensions.Select(e => rel + e).ToArray();
        foreach (var c in candidates)
        {
            var full = Path.GetFullPath(Path.Combine(fullRoot, c.Replace('/', Path.DirectorySeparatorChar)));
            if (!full.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase))
                return null;
            if (!mustExist || File.Exists(full))
                return full;
        }
        return null;
    }

    private static string StripExtension(string rel)
    {
        var ext = Path.GetExtension(rel);
        return ext.Length > 0 ? rel[..^ext.Length] : rel;
    }

    // ─────────────── Extra folders ───────────────

    public List<PayloadExtraFolder> ExtraFolders()
    {
        if (_settingsPath == null || !File.Exists(_settingsPath)) return [];
        lock (_settingsLock)
        {
            try
            {
                var data = JsonSerializer.Deserialize<LibrarySettings>(File.ReadAllText(_settingsPath), SettingsJson);
                return data?.ExtraFolders ?? [];
            }
            catch (Exception ex)
            {
                TrowserLog.Warn($"Failed to read {_settingsPath}: {ex.Message}");
                return [];
            }
        }
    }

    /// <summary>Register a folder of wordlists, read in place. Not exposed over REST/MCP (it would let callers read local files).</summary>
    public PayloadExtraFolder AddExtraFolder(string path, string? label = null)
    {
        if (_settingsPath == null) throw new InvalidOperationException("This library has no settings file.");
        var full = Path.GetFullPath(path);
        if (!Directory.Exists(full)) throw new DirectoryNotFoundException(full);

        var folders = ExtraFolders();
        var existing = folders.FirstOrDefault(f => string.Equals(Path.GetFullPath(f.Path), full, StringComparison.OrdinalIgnoreCase));
        if (existing != null) return existing;

        var baseLabel = SanitizeName(label ?? Path.GetFileName(full.TrimEnd(Path.DirectorySeparatorChar))).Replace(' ', '-');
        var finalLabel = baseLabel;
        for (var i = 2; folders.Any(f => f.Label.Equals(finalLabel, StringComparison.OrdinalIgnoreCase)); i++)
            finalLabel = $"{baseLabel}-{i}";

        var folder = new PayloadExtraFolder { Label = finalLabel, Path = full };
        folders.Add(folder);
        WriteSettings(folders);
        return folder;
    }

    public bool RemoveExtraFolder(string label)
    {
        var folders = ExtraFolders();
        var removed = folders.RemoveAll(f => f.Label.Equals(label, StringComparison.OrdinalIgnoreCase)) > 0;
        if (removed) WriteSettings(folders);
        return removed;
    }

    private void WriteSettings(List<PayloadExtraFolder> folders)
    {
        lock (_settingsLock)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_settingsPath!)!);
            File.WriteAllText(_settingsPath!, JsonSerializer.Serialize(new LibrarySettings { ExtraFolders = folders }, SettingsJson));
        }
    }

    private static readonly JsonSerializerOptions SettingsJson = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private sealed class LibrarySettings
    {
        public List<PayloadExtraFolder> ExtraFolders { get; set; } = [];
    }

    // ─────────────── Starter sets ───────────────

    private static readonly Regex RepeatPlaceholder = new(@"^@@A(\d{1,6})@@$", RegexOptions.Compiled);

    private static IReadOnlyList<(string Name, PayloadFile File)> LoadStarterSets()
    {
        var asm = Assembly.GetExecutingAssembly();
        var list = new List<(string, PayloadFile)>();
        foreach (var res in asm.GetManifestResourceNames()
                     .Where(r => r.StartsWith(StarterResourcePrefix, StringComparison.Ordinal) &&
                                 (r.EndsWith(".txt", StringComparison.Ordinal) || r.EndsWith(".json", StringComparison.Ordinal)))
                     .OrderBy(r => r, StringComparer.Ordinal))
        {
            using var stream = asm.GetManifestResourceStream(res);
            if (stream == null) continue;
            using var reader = new StreamReader(stream);
            var isJson = res.EndsWith(".json", StringComparison.Ordinal);
            var file = isJson ? PayloadFileFormat.ParseJson(reader.ReadToEnd()) : PayloadFileFormat.ParseText(reader.ReadToEnd());
            // Starter files write long strings as @@A<n>@@ so the repository has no huge lines.
            file.Payloads = file.Payloads
                .Select(p => RepeatPlaceholder.Match(p) is { Success: true } m ? new string('A', int.Parse(m.Groups[1].Value)) : p)
                .ToList();
            var name = res[StarterResourcePrefix.Length..^(isJson ? 5 : 4)];
            list.Add((name, file));
        }
        // quick-check first: it is the preselected set.
        return list.OrderBy(x => x.Item1 == "quick-check" ? 0 : 1).ThenBy(x => x.Item1, StringComparer.Ordinal).ToList();
    }
}
