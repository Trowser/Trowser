using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Trowser.Security;

/// <summary>One secrets-harvest detection rule (embedded <c>secrets-rules.yaml</c> or a user rule file).</summary>
public sealed class SecretsRule
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary><c>anchored</c> | <c>context</c> | <c>public</c>.</summary>
    public string Kind { get; set; } = "anchored";
    public string Provider { get; set; } = "";
    /// <summary><c>leak</c> | <c>public</c> | <c>context</c>.</summary>
    public string Role { get; set; } = "leak";
    public string Severity { get; set; } = "high";
    public string Category { get; set; } = "";
    public List<string> Keywords { get; set; } = [];
    public string Pattern { get; set; } = "";
    /// <summary>Capture group holding the value: a number or a group name. Default 0 (whole match).</summary>
    public string Group { get; set; } = "0";
    public double? MinEntropy { get; set; }
    /// <summary>Optional value validator. Supported: <c>connection-credentials</c>.</summary>
    public string? Validate { get; set; }
    public string? Hint { get; set; }
    public List<string> Examples { get; set; } = [];
    public List<string> NegativeExamples { get; set; } = [];
    public string Source { get; set; } = "trowser";
    public string License { get; set; } = "";
    public string? UpstreamId { get; set; }

    [YamlIgnore] public bool IsUserRule { get; internal set; }
    [YamlIgnore] internal Regex? Compiled { get; set; }
    [YamlIgnore] internal int GroupNumber { get; set; }
    [YamlIgnore] internal string? GroupName { get; set; }

    /// <summary>Leak findings report the rule severity; public and context rules report <c>info</c>.</summary>
    [YamlIgnore] public string EffectiveRole => Role is "public" or "context" ? "context" : "leak";

    /// <summary>All values the rule extracts from <paramref name="text"/> (no placeholder filtering).</summary>
    internal IEnumerable<(string Value, int Index, Match Match)> Matches(string text)
    {
        if (Compiled == null) yield break;
        MatchCollection matches;
        try { matches = Compiled.Matches(text); _ = matches.Count; }
        catch (RegexMatchTimeoutException) { yield break; }

        foreach (Match m in matches)
        {
            var g = GroupName != null ? m.Groups[GroupName] : m.Groups[GroupNumber];
            if (!g.Success)
            {
                if (GroupName == null && GroupNumber != 0) continue;
                // .NET keeps the last capture for same-name groups in alternations; fall back to the match.
                g = m.Groups[0];
            }
            if (g.Length == 0) continue;
            yield return (g.Value, g.Index, m);
        }
    }
}

public sealed record SecretsRuleHit(SecretsRule Rule, string Value, int Index, int MatchIndex, int MatchLength, bool Demoted);

[Flags]
public enum SecretsRuleKinds
{
    None = 0,
    Anchored = 1,
    Context = 2,
    Public = 4,
    All = Anchored | Context | Public
}

/// <summary>
/// Data-driven secrets rule pack: embedded YAML plus user rules from
/// <c>%APPDATA%\Trowser\SecretRules\*.yaml</c>. A keyword prefilter (one Aho-Corasick pass per text)
/// decides which rules run; every regex has a match timeout.
/// </summary>
public sealed class SecretsRulePack
{
    public const string ResourceName = "Trowser.Security.SecretsRules.secrets-rules.yaml";
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(2);
    private static readonly string[] ValidRoles = ["leak", "public", "context"];
    private static readonly string[] ValidKinds = ["anchored", "context", "public"];
    private static readonly string[] ValidSeverities = ["critical", "high", "medium", "low", "info"];

    private static readonly object CacheLock = new();
    private static SecretsRulePack? _builtinCache;
    private static (SecretsRulePack Pack, string Stamp)? _currentCache;

    public IReadOnlyList<SecretsRule> Rules { get; }
    public int BuiltinCount { get; }
    public int UserCount { get; }
    public IReadOnlyList<string> Errors { get; }
    /// <summary>Short hash of the loaded rule ids and patterns (changes when rules change).</summary>
    public string Version { get; }

    private readonly KeywordMatcher _keywords;
    private readonly List<SecretsRule> _alwaysRun;
    private readonly Dictionary<string, List<SecretsRule>> _byKeyword;

    private SecretsRulePack(List<SecretsRule> rules, int builtin, int user, List<string> errors)
    {
        Rules = rules;
        BuiltinCount = builtin;
        UserCount = user;
        Errors = errors;
        _alwaysRun = rules.Where(r => r.Keywords.Count == 0).ToList();
        _byKeyword = new Dictionary<string, List<SecretsRule>>(StringComparer.Ordinal);
        foreach (var r in rules)
        {
            foreach (var kw in r.Keywords)
            {
                var k = kw.ToLowerInvariant();
                if (!_byKeyword.TryGetValue(k, out var list))
                    _byKeyword[k] = list = [];
                list.Add(r);
            }
        }
        _keywords = new KeywordMatcher(_byKeyword.Keys);
        var sb = new StringBuilder();
        foreach (var r in rules) sb.Append(r.Id).Append('\u0001').Append(r.Pattern).Append('\u0002');
        Version = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())).AsSpan(0, 6)).ToLowerInvariant();
    }

    /// <summary>Embedded rules only (cached for the process).</summary>
    public static SecretsRulePack Builtin
    {
        get
        {
            lock (CacheLock)
                return _builtinCache ??= Create(LoadBuiltinRules(), [], []);
        }
    }

    public static string DefaultUserRulesDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Trowser", "SecretRules");

    /// <summary>Embedded rules plus user rules from <see cref="DefaultUserRulesDirectory"/>; reloads when the folder changes.</summary>
    public static SecretsRulePack Current => ForUserDirectory(DefaultUserRulesDirectory);

    public static SecretsRulePack ForUserDirectory(string? dir)
    {
        var stamp = UserFolderStamp(dir);
        lock (CacheLock)
        {
            if (stamp.Length == 0)
                return _builtinCache ??= Create(LoadBuiltinRules(), [], []);
            if (_currentCache is { } c && c.Stamp == stamp)
                return c.Pack;
        }

        var errors = new List<string>();
        var user = LoadUserRules(dir!, errors);
        var pack = Create(LoadBuiltinRules(), user, errors);
        lock (CacheLock)
            _currentCache = (pack, stamp);
        return pack;
    }

    private static string UserFolderStamp(string? dir)
    {
        if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return "";
        var sb = new StringBuilder(dir);
        foreach (var f in Directory.EnumerateFiles(dir, "*.y*ml").OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            var info = new FileInfo(f);
            sb.Append('|').Append(info.Name).Append(':').Append(info.Length).Append(':').Append(info.LastWriteTimeUtc.Ticks);
        }
        return sb.ToString();
    }

    internal static SecretsRulePack FromYaml(string builtinYaml, string? userYaml = null)
    {
        var errors = new List<string>();
        var builtin = ParseRules(builtinYaml, "builtin", errors);
        var user = new List<SecretsRule>();
        if (!string.IsNullOrEmpty(userYaml))
        {
            foreach (var r in ParseRules(userYaml, "user", errors))
            {
                r.IsUserRule = true;
                user.Add(r);
            }
        }
        return Create(builtin, user, errors);
    }

    private static SecretsRulePack Create(List<SecretsRule> builtin, List<SecretsRule> user, List<string> errors)
    {
        var rules = new List<SecretsRule>();
        var byId = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var builtinCount = 0;
        foreach (var r in builtin)
        {
            if (!TryPrepare(r, "builtin", errors)) continue;
            byId[r.Id] = rules.Count;
            rules.Add(r);
            builtinCount++;
        }

        var userCount = 0;
        foreach (var r in user)
        {
            r.IsUserRule = true;
            if (!TryPrepare(r, "user", errors)) continue;
            // A user rule with a built-in id replaces it (for example to mark a key as public).
            if (byId.TryGetValue(r.Id, out var idx))
                rules[idx] = r;
            else
            {
                byId[r.Id] = rules.Count;
                rules.Add(r);
            }
            userCount++;
        }
        return new SecretsRulePack(rules, builtinCount, userCount, errors);
    }

    private static List<SecretsRule> LoadBuiltinRules()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName)
                           ?? throw new InvalidOperationException($"Embedded resource {ResourceName} not found.");
        using var reader = new StreamReader(stream);
        var errors = new List<string>();
        var rules = ParseRules(reader.ReadToEnd(), "builtin", errors);
        if (errors.Count > 0)
            throw new InvalidOperationException("Built-in secrets rule pack is invalid: " + string.Join("; ", errors));
        return rules;
    }

    private static List<SecretsRule> LoadUserRules(string dir, List<string> errors)
    {
        var rules = new List<SecretsRule>();
        foreach (var file in Directory.EnumerateFiles(dir, "*.y*ml").OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var text = File.ReadAllText(file);
                rules.AddRange(ParseRules(text, Path.GetFileName(file), errors));
            }
            catch (Exception ex)
            {
                errors.Add($"{Path.GetFileName(file)}: {ex.Message}");
            }
        }
        return rules;
    }

    private sealed class RulesRoot
    {
        public int Version { get; set; }
        public List<SecretsRule> Rules { get; set; } = [];
    }

    private static readonly IDeserializer Deserializer = new DeserializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .IgnoreUnmatchedProperties()
        .Build();

    private static List<SecretsRule> ParseRules(string yaml, string origin, List<string> errors)
    {
        try
        {
            var trimmed = StripLeadingComments(yaml);
            if (trimmed.StartsWith('-'))
                return Deserializer.Deserialize<List<SecretsRule>>(yaml) ?? [];
            return Deserializer.Deserialize<RulesRoot>(yaml)?.Rules ?? [];
        }
        catch (Exception ex)
        {
            errors.Add($"{origin}: YAML error: {ex.Message}");
            return [];
        }
    }

    private static string StripLeadingComments(string yaml)
    {
        foreach (var line in yaml.Split('\n'))
        {
            var t = line.Trim();
            if (t.Length == 0 || t.StartsWith('#')) continue;
            return t;
        }
        return "";
    }

    private static bool TryPrepare(SecretsRule r, string origin, List<string> errors)
    {
        string Fail(string msg)
        {
            errors.Add($"{origin}: rule '{(string.IsNullOrEmpty(r.Id) ? "?" : r.Id)}': {msg}");
            return msg;
        }

        if (string.IsNullOrWhiteSpace(r.Id)) { Fail("missing id"); return false; }
        if (string.IsNullOrWhiteSpace(r.Pattern)) { Fail("missing pattern"); return false; }
        r.Role = (r.Role ?? "leak").Trim().ToLowerInvariant();
        r.Kind = (r.Kind ?? "anchored").Trim().ToLowerInvariant();
        r.Severity = (r.Severity ?? "high").Trim().ToLowerInvariant();
        if (!ValidRoles.Contains(r.Role)) { Fail($"invalid role '{r.Role}'"); return false; }
        if (!ValidKinds.Contains(r.Kind)) { Fail($"invalid kind '{r.Kind}'"); return false; }
        if (!ValidSeverities.Contains(r.Severity)) { Fail($"invalid severity '{r.Severity}'"); return false; }
        if (string.IsNullOrWhiteSpace(r.Name)) r.Name = r.Id;
        if (string.IsNullOrWhiteSpace(r.Category))
            r.Category = r.Role == "public" ? "public-client-key" : r.Kind == "context" ? "context-gated-secret" : "format-anchored-secret";
        if (r.Role is "public" or "context") r.Severity = "info";
        r.Keywords = (r.Keywords ?? []).Where(k => !string.IsNullOrEmpty(k)).Select(k => k.ToLowerInvariant()).Distinct().ToList();
        r.Examples ??= [];
        r.NegativeExamples ??= [];
        if (r.Validate != null && r.Validate != "connection-credentials")
        {
            Fail($"unknown validate '{r.Validate}'");
            return false;
        }

        try
        {
            r.Compiled = new Regex(r.Pattern, RegexOptions.CultureInvariant, RegexTimeout);
        }
        catch (ArgumentException ex)
        {
            Fail($"pattern does not compile: {ex.Message}");
            return false;
        }

        var group = string.IsNullOrWhiteSpace(r.Group) ? "0" : r.Group.Trim();
        if (int.TryParse(group, out var n))
        {
            if (n < 0 || n >= r.Compiled.GetGroupNumbers().Length) { Fail($"group {n} does not exist"); return false; }
            r.GroupNumber = n;
            r.GroupName = null;
        }
        else
        {
            if (r.Compiled.GroupNumberFromName(group) < 0) { Fail($"group '{group}' does not exist"); return false; }
            r.GroupName = group;
        }

        // User rules must prove themselves with their own examples.
        if (r.IsUserRule)
        {
            foreach (var ex in r.Examples)
            {
                if (!r.Matches(ex).Any()) { Fail($"example does not match: {Clip(ex)}"); return false; }
            }
            foreach (var ex in r.NegativeExamples)
            {
                if (r.Matches(ex).Any()) { Fail($"negative example matches: {Clip(ex)}"); return false; }
            }
        }
        return true;
    }

    private static string Clip(string s) => s.Length <= 60 ? s : s[..57] + "...";

    /// <summary>Rules whose keywords occur in <paramref name="text"/> (plus keyword-less rules).</summary>
    internal IEnumerable<SecretsRule> CandidateRules(string text, SecretsRuleKinds kinds)
    {
        var found = _keywords.FindAll(text);
        var seen = new HashSet<SecretsRule>(ReferenceEqualityComparer.Instance);
        foreach (var r in _alwaysRun)
        {
            if (KindAllowed(r, kinds) && seen.Add(r)) yield return r;
        }
        foreach (var kw in found)
        {
            foreach (var r in _byKeyword[kw])
            {
                if (KindAllowed(r, kinds) && seen.Add(r)) yield return r;
            }
        }
    }

    private static bool KindAllowed(SecretsRule r, SecretsRuleKinds kinds) => r.Kind switch
    {
        "anchored" => (kinds & SecretsRuleKinds.Anchored) != 0,
        "context" => (kinds & SecretsRuleKinds.Context) != 0,
        "public" => (kinds & SecretsRuleKinds.Public) != 0,
        _ => false
    };

    /// <summary>
    /// Run the rules on <paramref name="text"/>. Placeholder and documentation values are dropped;
    /// validators may demote a hit (role context, severity info) instead of dropping it.
    /// </summary>
    public List<SecretsRuleHit> Scan(string text, SecretsRuleKinds kinds = SecretsRuleKinds.All, int maxHits = 50)
    {
        var hits = new List<SecretsRuleHit>();
        if (string.IsNullOrEmpty(text)) return hits;
        var seenValues = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rule in CandidateRules(text, kinds))
        {
            if (hits.Count >= maxHits) break;
            foreach (var (value, index, match) in rule.Matches(text))
            {
                if (hits.Count >= maxHits) break;
                if (IsPlaceholderValue(value)) continue;
                if (rule.MinEntropy is { } minE && SecretsHarvestValueGates.ShannonEntropy(value) < minE) continue;
                var demoted = false;
                if (rule.Validate == "connection-credentials")
                    demoted = !SecretsHarvestValueGates.ConnectionStringHasCredentials(value);
                if (!seenValues.Add(rule.Id + "\u0001" + value)) continue;
                hits.Add(new SecretsRuleHit(rule, value, index, match.Index, match.Length, demoted));
            }
        }

        return ResolveOverlaps(hits);
    }

    /// <summary>
    /// When two rules match the same value span, keep the more specific one: leak before public before
    /// context, anchored before context-gated, then the longer value.
    /// </summary>
    private static List<SecretsRuleHit> ResolveOverlaps(List<SecretsRuleHit> hits)
    {
        if (hits.Count < 2) return hits;
        static int Rank(SecretsRuleHit h) =>
            (h.Demoted ? 0 : h.Rule.Role == "leak" ? 300 : h.Rule.Role == "public" ? 200 : 100)
            + (h.Rule.Kind == "anchored" ? 20 : h.Rule.Kind == "public" ? 15 : 10)
            + (h.Rule.IsUserRule ? 50 : 0);

        var ordered = hits.OrderByDescending(Rank).ThenByDescending(h => h.Value.Length).ToList();
        var kept = new List<SecretsRuleHit>();
        foreach (var h in ordered)
        {
            var hEnd = h.Index + h.Value.Length;
            var overlaps = kept.Any(k =>
            {
                var kEnd = k.Index + k.Value.Length;
                var overlap = Math.Min(hEnd, kEnd) - Math.Max(h.Index, k.Index);
                // Same value (or one inside the other): one finding is enough.
                return overlap > 0 && overlap >= Math.Min(h.Value.Length, k.Value.Length) * 0.8;
            });
            if (!overlaps) kept.Add(h);
        }
        return kept.OrderBy(h => h.Index).ToList();
    }

    private static readonly string[] PlaceholderWords =
    [
        "example", "xxxxxx", "your_", "your-", "<your", "placeholder", "changeme", "dummy", "sample",
        "redacted", "%filtered%", "[filtered]", "insert_", "replace_me", "replaceme", "******"
    ];

    /// <summary>Documentation, template, and redaction values (not real credentials).</summary>
    public static bool IsPlaceholderValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return true;
        if (SecretsHarvestValueGates.IsWellKnownExample(value)) return true;
        if (value.Contains("${", StringComparison.Ordinal) || value.Contains("{{", StringComparison.Ordinal))
            return true;
        foreach (var w in PlaceholderWords)
        {
            if (value.Contains(w, StringComparison.OrdinalIgnoreCase)) return true;
        }
        // abcdef…/0123456789 runs and one repeated character are fixtures.
        if (value.Contains("abcdefghij", StringComparison.OrdinalIgnoreCase)
            || value.Contains("1234567890", StringComparison.Ordinal))
            return true;
        if (value.Length >= 8)
        {
            var distinct = value.Distinct().Count();
            if (distinct <= 2) return true;
        }
        return false;
    }

    /// <summary>Lower-case Aho-Corasick matcher: returns which keywords occur (one pass over the text).</summary>
    private sealed class KeywordMatcher
    {
        private readonly List<Dictionary<char, int>> _next = [new()];
        private readonly List<int> _fail = [0];
        private readonly List<List<string>> _out = [[]];

        public KeywordMatcher(IEnumerable<string> keywords)
        {
            foreach (var kw in keywords)
            {
                var state = 0;
                foreach (var c in kw)
                {
                    if (!_next[state].TryGetValue(c, out var nxt))
                    {
                        nxt = _next.Count;
                        _next.Add(new Dictionary<char, int>());
                        _fail.Add(0);
                        _out.Add([]);
                        _next[state][c] = nxt;
                    }
                    state = nxt;
                }
                _out[state].Add(kw);
            }

            var queue = new Queue<int>();
            foreach (var s in _next[0].Values) queue.Enqueue(s);
            while (queue.Count > 0)
            {
                var r = queue.Dequeue();
                foreach (var (c, s) in _next[r])
                {
                    queue.Enqueue(s);
                    var f = _fail[r];
                    while (f != 0 && !_next[f].ContainsKey(c)) f = _fail[f];
                    _fail[s] = _next[f].TryGetValue(c, out var t) && t != s ? t : 0;
                    _out[s].AddRange(_out[_fail[s]]);
                }
            }
        }

        public HashSet<string> FindAll(string text)
        {
            var found = new HashSet<string>(StringComparer.Ordinal);
            var state = 0;
            foreach (var raw in text)
            {
                var c = raw is >= 'A' and <= 'Z' ? (char)(raw + 32) : char.ToLowerInvariant(raw);
                while (state != 0 && !_next[state].ContainsKey(c)) state = _fail[state];
                if (_next[state].TryGetValue(c, out var nxt)) state = nxt;
                if (_out[state].Count > 0)
                {
                    foreach (var kw in _out[state]) found.Add(kw);
                }
            }
            return found;
        }
    }
}
