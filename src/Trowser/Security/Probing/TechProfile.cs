using Trowser.Automation;

namespace Trowser.Security.Probing;

/// <summary>
/// Coarse server fingerprint (database, operating system, template engine, framework, WAF) inferred from observed
/// traffic — banners, <see cref="TechStackDetector"/>'s header and cookie rules, error pages, WAF block pages — and
/// the host's previous run. It only orders probe families so the likely one runs first; it never removes a family.
/// </summary>
public sealed class TechProfile
{
    public const string Windows = "windows";
    public const string Unix = "unix";

    /// <summary>Database labels in <see cref="SqliDifferentialProbe.SleepFamilies"/> spelling, strongest evidence first.</summary>
    public List<string> Databases { get; } = [];

    public string? Os { get; private set; }

    /// <summary>Template engines identified during the run (jinja2, twig, freemarker, velocity, erb, handlebars, razor, go, ...), strongest first.</summary>
    public List<string> Templates { get; } = [];

    public string? Framework { get; private set; }

    public string? Waf { get; private set; }

    /// <summary>
    /// Techniques that produced evidence, keyed "class:technique" (for example "sqli:error", "ssti:rendered",
    /// "cmd:time"), the SSTImap R/E/B/T matrix. Read to order the next run; never used to skip a family.
    /// </summary>
    public HashSet<string> Techniques { get; } = new(StringComparer.OrdinalIgnoreCase);

    public bool IsEmpty => Databases.Count == 0 && Os == null && Templates.Count == 0
                           && Framework == null && Waf == null && Techniques.Count == 0;

    /// <summary>Labels that came in through <see cref="MergeFrom"/> (a previous run), not from this run's evidence.</summary>
    public HashSet<string> Inherited { get; } = new(StringComparer.OrdinalIgnoreCase);

    public void AddTemplate(string? engine)
    {
        if (string.IsNullOrWhiteSpace(engine)) return;
        var label = engine.Trim().ToLowerInvariant();
        if (!Templates.Contains(label)) Templates.Add(label);
    }

    public void SetFramework(string? framework) => Framework ??= string.IsNullOrWhiteSpace(framework) ? null : framework;

    public void SetWaf(string? waf) => Waf ??= string.IsNullOrWhiteSpace(waf) ? null : waf;

    public void RecordTechnique(string bugClass, string technique) => Techniques.Add($"{bugClass}:{technique}");

    /// <summary>Folds a previous run's profile in after this run's evidence, so fresh evidence keeps priority.</summary>
    public void MergeFrom(TechProfile? other)
    {
        if (other == null) return;
        foreach (var d in other.Databases)
            if (!Databases.Contains(d)) { Databases.Add(d); Inherited.Add(d); }
        foreach (var t in other.Templates)
            if (!Templates.Contains(t.Trim().ToLowerInvariant())) { AddTemplate(t); Inherited.Add(t.Trim().ToLowerInvariant()); }
        if (Os == null && other.Os != null) { SetOs(other.Os); Inherited.Add(other.Os); }
        if (Framework == null && other.Framework != null) { SetFramework(other.Framework); Inherited.Add(other.Framework); }
        if (Waf == null && other.Waf != null) { SetWaf(other.Waf); Inherited.Add("waf:" + other.Waf); }
        foreach (var t in other.Techniques) Techniques.Add(t);
    }

    /// <summary>
    /// Adds what <paramref name="run"/> learned itself (not what it inherited through <see cref="MergeFrom"/>),
    /// so a profile rebuilt at the end of a run keeps the evidence the checks recorded during it.
    /// </summary>
    public void MergeOwnEvidence(TechProfile? run)
    {
        if (run == null) return;
        foreach (var d in run.Databases.Where(d => !run.Inherited.Contains(d)))
            if (!Databases.Contains(d)) Databases.Add(d);
        foreach (var t in run.Templates.Where(t => !run.Inherited.Contains(t))) AddTemplate(t);
        if (run.Os != null && !run.Inherited.Contains(run.Os)) SetOs(run.Os);
        if (run.Framework != null && !run.Inherited.Contains(run.Framework)) SetFramework(run.Framework);
        if (run.Waf != null && !run.Inherited.Contains("waf:" + run.Waf)) SetWaf(run.Waf);
        foreach (var t in run.Techniques) Techniques.Add(t);
    }

    /// <summary>
    /// One line for the report, e.g. "mysql, unix, jinja2, express.js; WAF: cloudflare (from previous run)".
    /// Null when nothing is known.
    /// </summary>
    public string? Summary()
    {
        string Mark(string label, string key) => Inherited.Contains(key) ? label + " (from previous run)" : label;
        var parts = Databases.Select(d => Mark(d, d)).ToList();
        if (Os != null) parts.Add(Mark(Os, Os));
        parts.AddRange(Templates.Select(t => Mark(t, t)));
        if (Framework != null) parts.Add(Mark(Framework, Framework));
        var line = string.Join(", ", parts);
        if (Waf != null) line += (line.Length > 0 ? "; " : "") + "WAF: " + Mark(Waf, "waf:" + Waf);
        return line.Length > 0 ? line : null;
    }

    /// <summary>Framework and WAF from a <see cref="TechStackDetector"/> run (strongest detection of each).</summary>
    public void AddStack(TechStackResult? stack)
    {
        if (stack == null) return;
        foreach (var d in stack.Detections.OrderByDescending(d => d.Confidence))
        {
            if (d.Confidence < 0.6) continue;
            if (d.Category is "framework" or "js-framework") SetFramework(d.Name.ToLowerInvariant());
            else if (d.Category == "waf") SetWaf(WafLabel(d.Name));
        }
    }

    /// <summary>Framework and WAF from one response's headers and cookies, through <see cref="TechStackDetector"/>'s rules.</summary>
    public void ReadHeaders(IReadOnlyDictionary<string, string>? headers)
    {
        foreach (var (name, category, confidence) in TechStackDetector.MatchResponseHeaders(headers)
                     .OrderByDescending(m => m.Confidence))
        {
            if (confidence < 0.6) continue;
            if (category is "framework" or "js-framework") SetFramework(name.ToLowerInvariant());
            else if (category == "waf" && confidence >= 0.85) SetWaf(WafLabel(name));
        }
    }

    private static string WafLabel(string detectorName)
    {
        var n = detectorName.ToLowerInvariant();
        if (n.Contains("cloudflare")) return "cloudflare";
        if (n.Contains("akamai")) return "akamai";
        if (n.Contains("incapsula") || n.Contains("imperva")) return "imperva";
        if (n.Contains("sucuri")) return "sucuri";
        if (n.Contains("barracuda")) return "barracuda";
        return n.Replace(" waf", "", StringComparison.Ordinal).Trim();
    }

    /// <summary>
    /// The WAF vendor behind a block page (403/406 that <see cref="ActiveScan.ProbeGate.LooksLikeWafBlock"/> accepts,
    /// or an AWS WAF action header), or null when the response is not a WAF block.
    /// </summary>
    public static string? WafVendor(int status, IReadOnlyDictionary<string, string>? responseHeaders, string? body)
    {
        var headers = HttpHeaderUtils.CopyCaseInsensitive(responseHeaders);
        var text = body ?? "";
        if (text.Length > 200_000) text = text[..200_000];
        bool Has(string s) => text.Contains(s, StringComparison.OrdinalIgnoreCase);
        if (status is 403 or 405 && headers.ContainsKey("x-amzn-waf-action")) return "aws-waf";
        if (!ActiveScan.ProbeGate.LooksLikeWafBlock(status, headers, body)) return null;
        if (headers.ContainsKey("cf-ray") || Has("cloudflare") || Has("attention required")) return "cloudflare";
        if (Has("aws waf") || Has("awswaf")) return "aws-waf";
        if (Has("akamai reference") || (headers.TryGetValue("server", out var s) && s.Contains("akamai", StringComparison.OrdinalIgnoreCase)))
            return "akamai";
        if (Has("modsecurity") || Has("mod_security")) return "modsecurity";
        if (headers.ContainsKey("x-iinfo") || Has("incapsula") || Has("imperva")) return "imperva";
        if (headers.ContainsKey("x-sucuri-block") || Has("sucuri")) return "sucuri";
        return "unknown";
    }

    private static readonly (string Marker, string Framework)[] ErrorFrameworks =
    [
        ("org.springframework", "spring"), ("Microsoft.AspNetCore", "asp.net core"), ("System.Web.", "asp.net"),
        ("Illuminate\\", "laravel"), ("Symfony\\Component", "symfony"), ("ActionController::", "ruby on rails"),
        ("ActiveRecord::", "ruby on rails"), ("django.", "django"), ("werkzeug", "flask"),
        ("express/lib/router", "express.js"), ("at Layer.handle", "express.js")
    ];

    private static readonly (string Marker, string Engine)[] ErrorTemplates =
    [
        ("jinja2.exceptions", "jinja2"), ("Twig\\Error", "twig"), ("Twig_Error", "twig"), ("freemarker.core", "freemarker"),
        ("FreeMarker template error", "freemarker"), ("org.apache.velocity", "velocity"), ("ActionView::Template::Error", "erb"),
        ("html/template:", "go"), ("text/template:", "go")
    ];

    private static readonly System.Text.RegularExpressions.Regex WindowsPath =
        new(@"\b[A-Z]:\\(?:inetpub|Windows|Program Files|Users|wwwroot)\\", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    private static readonly System.Text.RegularExpressions.Regex UnixPath =
        new(@"(?:^|[\s""'(])/(?:var/www|usr/(?:local/)?lib|home/[\w.-]+|opt/[\w.-]+|srv)/");

    /// <summary>Database, framework, template engine and OS from an error page or forced-error snippet.</summary>
    public void ReadErrorText(string? text)
    {
        if (string.IsNullOrEmpty(text)) return;
        if (text.Length > 200_000) text = text[..200_000];
        foreach (var hit in ResponseBodySecurityHeuristics.DetectSqlErrorSignatures(text))
            AddDatabase(hit.Engine);
        foreach (var (marker, fw) in ErrorFrameworks)
            if (text.Contains(marker, StringComparison.OrdinalIgnoreCase)) { SetFramework(fw); break; }
        foreach (var (marker, engine) in ErrorTemplates)
            if (text.Contains(marker, StringComparison.Ordinal)) AddTemplate(engine);
        if (WindowsPath.IsMatch(text)) SetOs(Windows);
        else if (UnixPath.IsMatch(text)) SetOs(Unix);
    }

    /// <summary>Maps <see cref="ResponseBodySecurityHeuristics"/> engine names to sleep-family labels; null for engines without one.</summary>
    public static string? DbmsLabel(string? engine) => engine?.ToLowerInvariant() switch
    {
        "postgresql" or "postgres" => "postgres",
        "mysql" or "mariadb" => "mysql",
        "mssql" => "mssql",
        "oracle" => "oracle",
        _ => null
    };

    public void AddDatabase(string? engine)
    {
        var label = DbmsLabel(engine);
        if (label != null && !Databases.Contains(label)) Databases.Add(label);
    }

    public void SetOs(string? os) => Os ??= os;

    public static TechProfile Infer(IEnumerable<NetworkEntry> entries)
    {
        var profile = new TechProfile();
        foreach (var e in entries)
        {
            if (e.IsTrowserGenerated) continue;
            foreach (var (name, value) in e.ResponseHeaders)
            {
                if (name.Equals("Server", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("X-Powered-By", StringComparison.OrdinalIgnoreCase))
                    profile.ReadBanner(value);
            }
            profile.ReadHeaders(e.ResponseHeaders);
            if (e.StatusCode is 403 or 405 or 406 && WafVendor(e.StatusCode, e.ResponseHeaders, e.ResponseBody) is { } waf)
                profile.SetWaf(waf);
            if (!string.IsNullOrEmpty(e.ResponseBody) && e.StatusCode >= 400)
                profile.ReadErrorText(e.ResponseBody);
        }
        return profile;
    }

    /// <summary>
    /// Evidence from the scan's own probe responses: WAF block pages only. Probe responses can echo our
    /// payloads, so their text is not read for framework or template signatures.
    /// </summary>
    public void ReadProbeResponses(IEnumerable<NetworkEntry> entries)
    {
        foreach (var e in entries)
        {
            if (!e.IsTrowserGenerated || e.StatusCode is not (403 or 405 or 406)) continue;
            if (WafVendor(e.StatusCode, e.ResponseHeaders, e.ResponseBody) is { } waf) { SetWaf(waf); return; }
        }
    }

    private void ReadBanner(string banner)
    {
        if (string.IsNullOrWhiteSpace(banner)) return;
        if (banner.Contains("IIS", StringComparison.OrdinalIgnoreCase)
            || banner.Contains("Win32", StringComparison.OrdinalIgnoreCase)
            || banner.Contains("Win64", StringComparison.OrdinalIgnoreCase)
            || banner.Contains("ASP.NET", StringComparison.OrdinalIgnoreCase))
            SetOs(Windows);
        else if (banner.Contains("Ubuntu", StringComparison.OrdinalIgnoreCase)
                 || banner.Contains("Debian", StringComparison.OrdinalIgnoreCase)
                 || banner.Contains("CentOS", StringComparison.OrdinalIgnoreCase)
                 || banner.Contains("Unix", StringComparison.OrdinalIgnoreCase)
                 || banner.Contains("Linux", StringComparison.OrdinalIgnoreCase))
            SetOs(Unix);
    }

}
