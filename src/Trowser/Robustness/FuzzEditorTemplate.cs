using System.Text;

namespace Trowser.Robustness;

/// <summary>Per-position choices made in the Fuzz tab (keyed by position name, P1, P2, … or FUZZ).</summary>
public sealed class FuzzPositionSetting
{
    public List<string> PayloadSets { get; set; } = [];
    public string Encoding { get; set; } = "auto";
}

/// <summary>Run settings of the Fuzz tab (also what saved requests and the GUI state file store).</summary>
public sealed class FuzzEditorSettings
{
    public string AttackType { get; set; } = "sniper";
    public string Transport { get; set; } = "browser";
    public int Concurrency { get; set; } = 1;
    public int DelayMs { get; set; }
    public int TimeoutMs { get; set; } = 10000;
    public int MaxRequests { get; set; } = 1000;
    public bool FollowRedirects { get; set; } = true;
    public bool Calibrate { get; set; } = true;
    public string? GrepMatch { get; set; }
    public Dictionary<string, FuzzPositionSetting> Positions { get; set; } = new(StringComparer.Ordinal);
}

/// <summary>
/// The Fuzz tab's template text: <c>METHOD URL</c>, header lines, a blank line, then the body.
/// Positions are written Burp-style as <c>§original§</c> (or a bare <c>FUZZ</c>); this class turns
/// that into <see cref="FuzzerOptions"/> with <c>§P1§</c> markers and base values.
/// </summary>
public static class FuzzEditorTemplate
{
    public const string DefaultPayloadSet = RequestFuzzer.DefaultPayloadSetId;

    public sealed class Parsed
    {
        public string Method { get; init; } = "GET";
        public string Url { get; init; } = "";
        public List<KeyValuePair<string, string>> Headers { get; init; } = [];
        public string? Body { get; init; }

        /// <summary>Positions in order: name, base value (null for FUZZ), detected location.</summary>
        public List<(string Name, string? BaseValue, FuzzLocation Location)> Positions { get; init; } = [];
        public string? Error { get; init; }
    }

    public static string Format(string method, string url, IEnumerable<KeyValuePair<string, string>>? headers, string? body)
    {
        var sb = new StringBuilder();
        sb.Append(string.IsNullOrWhiteSpace(method) ? "GET" : method.Trim()).Append(' ').Append(url.Trim()).Append('\n');
        if (headers != null)
            foreach (var h in headers)
                sb.Append(h.Key).Append(": ").Append(h.Value).Append('\n');
        if (!string.IsNullOrEmpty(body))
            sb.Append('\n').Append(body);
        return sb.ToString();
    }

    /// <summary>Split template text into method, URL, headers and body (markers untouched). Null when empty.</summary>
    public static (string Method, string Url, List<KeyValuePair<string, string>> Headers, string? Body)? SplitText(string text)
    {
        var lines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        var i = 0;
        while (i < lines.Length && lines[i].Trim().Length == 0) i++;
        if (i >= lines.Length) return null;

        var first = lines[i].Trim();
        var space = first.IndexOf(' ');
        var method = space > 0 ? first[..space] : "GET";
        var url = space > 0 ? first[(space + 1)..].Trim() : first;
        // Accept a raw request line too ("GET https://host/path HTTP/1.1").
        var lastSpace = url.LastIndexOf(' ');
        if (lastSpace > 0 && url[(lastSpace + 1)..].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
            url = url[..lastSpace];
        i++;

        var headers = new List<KeyValuePair<string, string>>();
        for (; i < lines.Length; i++)
        {
            if (lines[i].Trim().Length == 0) { i++; break; }
            var colon = lines[i].IndexOf(':');
            if (colon <= 0) continue;
            headers.Add(new(lines[i][..colon].Trim(), lines[i][(colon + 1)..].Trim()));
        }

        string? body = i < lines.Length ? string.Join("\n", lines[i..]).TrimEnd('\n') : null;
        if (body != null && body.Trim().Length == 0) body = null;
        return (method, url, headers, body);
    }

    public static Parsed Parse(string text)
    {
        text = text.Replace("\r\n", "\n").Replace('\r', '\n');
        var marked = FuzzMarkerParser.Parse(text);
        if (marked.Error != null)
            return new Parsed { Error = marked.Error };

        var split = SplitText(marked.Text);
        if (split == null)
            return new Parsed { Error = "The template is empty. First line: METHOD URL." };
        var (method, url, headers, body) = split.Value;

        var headerDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in headers) headerDict[h.Key] = h.Value;

        if (!Uri.TryCreate(FuzzCompiledTemplate.MarkerRegex.Replace(url, "x").Replace("FUZZ", "x"), UriKind.Absolute, out var probe) ||
            (probe.Scheme != Uri.UriSchemeHttp && probe.Scheme != Uri.UriSchemeHttps))
            return new Parsed { Method = method, Url = url, Headers = headers, Body = body, Error = "The first line needs an absolute http(s) URL: METHOD https://host/path" };

        var compiled = FuzzCompiledTemplate.Compile(url, method, headerDict, body, hasJson: false);
        var positions = new List<(string, string?, FuzzLocation)>();
        var baseByName = marked.Positions.ToDictionary(p => p.Name, p => p.BaseValue, StringComparer.Ordinal);
        foreach (var name in compiled.MarkerNames)
        {
            var location = compiled.Locations[name];
            positions.Add((name, baseByName.TryGetValue(name, out var b) ? b : null, location));
        }

        return new Parsed { Method = method, Url = url, Headers = headers, Body = body, Positions = positions };
    }

    public static FuzzerAttackType ParseAttackType(string? value) =>
        (value ?? "sniper").ToLowerInvariant().Replace("-", "").Replace(" ", "") switch
        {
            "batteringram" => FuzzerAttackType.BatteringRam,
            "pitchfork" => FuzzerAttackType.Pitchfork,
            "clusterbomb" => FuzzerAttackType.ClusterBomb,
            _ => FuzzerAttackType.Sniper,
        };

    /// <summary>Build run options. Positions without a choice use <paramref name="defaultPayloadSet"/>.</summary>
    public static FuzzerOptions ToOptions(Parsed parsed, FuzzEditorSettings settings, bool allowDestructive,
        string defaultPayloadSet = DefaultPayloadSet, PayloadLibrary? library = null)
    {
        if (parsed.Error != null)
            throw new ArgumentException(parsed.Error);
        if (parsed.Positions.Count == 0)
            throw new ArgumentException("Mark at least one position: select a value and click Add § (Ctrl+M), or type FUZZ.");

        var points = new Dictionary<string, FuzzerInjectionPoint>(StringComparer.Ordinal);
        foreach (var (name, baseValue, _) in parsed.Positions)
        {
            settings.Positions.TryGetValue(name, out var choice);
            var sets = choice?.PayloadSets is { Count: > 0 } s ? s : [defaultPayloadSet];
            points[name] = new FuzzerInjectionPoint
            {
                PayloadSet = sets[0],
                ExtraPayloadSets = sets.Count > 1 ? sets.Skip(1).ToList() : null,
                BaseValue = baseValue,
                Encoding = FuzzLocationExtensions.ParseEncoding(choice?.Encoding ?? "auto"),
            };
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in parsed.Headers) headers[h.Key] = h.Value;

        return new FuzzerOptions
        {
            Request = new FuzzerRequestTemplate
            {
                Url = parsed.Url,
                Method = parsed.Method,
                Headers = headers,
                Body = parsed.Body,
            },
            InjectionPoints = points,
            AttackType = ParseAttackType(settings.AttackType),
            MaxConcurrency = Math.Clamp(settings.Concurrency, 1, 20),
            DelayMs = Math.Max(0, settings.DelayMs),
            TimeoutMs = Math.Clamp(settings.TimeoutMs, 500, 120_000),
            MaxRequests = Math.Clamp(settings.MaxRequests, 1, 10_000),
            Redirect = settings.FollowRedirects ? null : "manual",
            Transport = string.Equals(settings.Transport, "direct", StringComparison.OrdinalIgnoreCase) ? "direct" : "browser",
            Calibrate = settings.Calibrate,
            GrepMatch = string.IsNullOrWhiteSpace(settings.GrepMatch) ? null : settings.GrepMatch,
            AllowDestructive = allowDestructive,
            Library = library,
        };
    }
}
