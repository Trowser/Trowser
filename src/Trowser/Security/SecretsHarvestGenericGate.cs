using System.Text.RegularExpressions;

namespace Trowser.Security;

/// <summary>
/// The generic <c>key = "value"</c> rule. It runs last and only on <see cref="SecretCandidate"/>s, so it
/// sees the raw literal and its key. Every check must pass; a generic hit is at most <c>medium</c>.
/// Provider-specific shapes come from <see cref="SecretsRulePack"/>, never from here.
/// </summary>
internal static class SecretsHarvestGenericGate
{
    public sealed record Verdict(string Category, string Severity, string Description);

    public const double MinEntropy = 3.5;
    public const int MinTokenLength = 16;
    public const int MinPasswordLength = 8;

    private static readonly HashSet<string> SecretWords = new(StringComparer.Ordinal)
    {
        "password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "credential", "credentials",
        "auth", "bearer", "secretkey", "accesskey", "privatekey", "clientsecret"
    };

    private static readonly HashSet<string> PasswordWords = new(StringComparer.Ordinal)
    {
        "password", "passwd", "pwd", "passphrase"
    };

    private static readonly (string A, string B)[] SecretPairs =
    [
        ("api", "key"), ("private", "key"), ("access", "key"), ("client", "secret"), ("secret", "key"),
        ("signing", "key"), ("master", "key"), ("app", "secret"), ("consumer", "secret"), ("subscription", "key")
    ];

    /// <summary>Key names that look secret-ish but are not (gitleaks-style allowlist), compared without separators.</summary>
    private static readonly HashSet<string> NonSecretKeys = new(StringComparer.Ordinal)
    {
        "publickey", "keyid", "tokenurl", "tokenendpoint", "csrftoken", "xsrftoken", "csrf", "apiversion",
        "secretname", "tokentype", "authurl", "authority", "authdomain", "authprovider", "authtype", "authmode",
        "authmethod", "authstate", "authenticitytoken", "passwordpolicy", "nextpagetoken", "pagetoken",
        "continuationtoken", "synctoken", "apikeyheader", "apikeyname", "apikeyprefix", "authheader",
        "authorizationurl", "sitekey", "recaptchasitekey", "publishablekey", "tokenizationkey", "authuser",
        "authflow", "authclient", "authconfig", "tokenstorage", "tokenkey", "storagekey", "tokenname",
        "passwordconfirm", "passwordconfirmation", "confirmpassword", "newpassword", "oldpassword",
        "currentpassword", "authenticated", "authorize", "authorized", "authorization", "authenticate"
    };

    /// <summary>When the key's last word is one of these, the value describes a secret rather than being one.</summary>
    private static readonly HashSet<string> NonSecretSuffixWords = new(StringComparer.Ordinal)
    {
        "url", "uri", "path", "route", "label", "text", "title", "message", "msg", "error", "errors",
        "placeholder", "event", "action", "type", "name", "id", "field", "length", "policy", "hint", "prompt",
        "header", "endpoint", "enabled", "required", "visible", "mode", "status", "count", "expiry", "expires",
        "expiration", "ttl", "timeout", "regex", "pattern", "format", "prefix", "storage", "param", "selector",
        "class", "classname", "icon", "link", "button", "input", "form", "page", "screen", "view", "modal",
        "dialog", "tooltip", "description", "help", "note", "state", "strength", "visibility", "rule", "rules",
        "provider", "version", "host", "domain", "method", "scope", "scopes", "audience", "issuer", "flow",
        "callback", "redirect", "template", "file", "dir", "location", "min", "max", "size", "key"
    };

    private static readonly HashSet<string> NonSecretFirstWords = new(StringComparer.Ordinal)
    {
        "is", "has", "show", "should", "enable", "use", "get", "set", "on", "handle", "fetch", "validate",
        "toggle", "with", "no", "min", "max", "can", "did", "will", "need", "needs", "requires", "hide",
        "forgot", "reset", "change", "update", "remove", "delete", "create", "submit", "confirm", "verify"
    };

    private static readonly HashSet<string> LiteralNonValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "null", "undefined", "true", "false", "none", "nil", "string", "object", "function", "boolean",
        "required", "optional", "hidden", "password", "secret", "token", "bearer"
    };

    private static readonly Regex WordSplit = new(
        @"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex Uuid = new(
        @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex HexDigest = new(@"^[0-9a-fA-F]{32,128}$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex Semver = new(@"^v?\d+\.\d+\.\d+([-.+][\w.-]+)?$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex DottedKey = new(@"^[A-Za-z_][A-Za-z_-]*(\.[A-Za-z_][A-Za-z0-9_-]*)+$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex CamelIdentifier = new(@"^[a-z]+(?:[A-Z][a-z]+)+\d{0,2}$|^[A-Z][a-z]+(?:[A-Z][a-z]+)+\d{0,2}$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex LettersAndSeparatorsOnly = new(@"^[A-Za-z_.\-]+$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex RouteSegment = new(@"^[a-z0-9_.:\-]*$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    /// <summary>Lower-case words of a key: <c>apiKey</c> → api, key; <c>LOGIN_PASSWORD</c> → login, password.</summary>
    internal static List<string> KeyWords(string? key)
    {
        var words = new List<string>();
        if (string.IsNullOrWhiteSpace(key)) return words;
        foreach (Match m in WordSplit.Matches(key))
            words.Add(m.Value.ToLowerInvariant());
        return words;
    }

    internal static bool IsSecretishKey(string? key, out bool isPassword)
    {
        isPassword = false;
        var words = KeyWords(key);
        if (words.Count == 0 || words.Count > 8) return false;
        var joined = string.Concat(words);
        if (NonSecretKeys.Contains(joined)) return false;
        if (NonSecretFirstWords.Contains(words[0]) && words.Count > 1) return false;

        var last = words[^1];
        var secretish = words.Any(SecretWords.Contains);
        for (var i = 0; !secretish && i + 1 < words.Count; i++)
        {
            foreach (var (a, b) in SecretPairs)
            {
                if (words[i] == a && words[i + 1] == b) { secretish = true; break; }
            }
        }
        if (!secretish) return false;

        // apiKey, secretKey, privateKey end in "key" and are secrets; tokenKey/storageKey are names.
        if (NonSecretSuffixWords.Contains(last) && !(last == "key" && words.Count >= 2 && IsSecretKeyPair(words)))
            return false;

        isPassword = words.Any(PasswordWords.Contains);
        return true;
    }

    private static bool IsSecretKeyPair(List<string> words)
    {
        var prev = words[^2];
        return prev is "api" or "private" or "access" or "secret" or "signing" or "master" or "subscription"
            or "auth" or "encryption" or "server" or "service" or "admin" or "write";
    }

    /// <summary>Generic verdict for one candidate, or null when any gate fails.</summary>
    public static Verdict? Evaluate(SecretCandidate c, bool thirdParty, bool includeThirdParty, bool allowPasswords)
    {
        if (!c.IsWholeLiteral) return null;
        if (thirdParty && !includeThirdParty) return null;
        if (!IsSecretishKey(c.Key, out var isPassword)) return null;

        var v = c.Value;
        if (v.Length == 0 || v.Length > 300) return null;
        if (v.Any(char.IsWhiteSpace)) return null;
        if (IsPlaceholderOrRedaction(v)) return null;
        if (IsKeyEcho(c.Key!, v)) return null;
        if (LooksLikeCodeOrTemplate(v)) return null;
        if (LooksLikeRouteOrUrl(v)) return null;
        if (DottedKey.IsMatch(v)) return null;
        if (LettersAndSeparatorsOnly.IsMatch(v)) return null;

        var keyLabel = SecretsHarvestPipeline.TruncateForDisplay(c.KeyPath ?? c.Key ?? "", 80);

        if (isPassword)
        {
            if (!allowPasswords) return null;
            if (v.Length < MinPasswordLength || CharClasses(v) < 3) return null;
            return new Verdict("password", "medium",
                $"Hardcoded password value under key '{keyLabel}' (generic rule, verify manually)");
        }

        if (!v.Any(char.IsDigit) && v.Length < 32) return null;
        if (v.Length < MinTokenLength) return null;
        if (Uuid.IsMatch(v) || HexDigest.IsMatch(v) || Semver.IsMatch(v) || CamelIdentifier.IsMatch(v)) return null;
        if (SecretsHarvestValueGates.ShannonEntropy(v) < MinEntropy) return null;

        var words = KeyWords(c.Key);
        var category = words.Contains("apikey") || ContainsPair(words, "api", "key") ? "api-key" : "secret-assignment";
        return new Verdict(category, "medium",
            $"Possible hardcoded secret under key '{keyLabel}' (generic rule: no provider format matched, verify manually)");
    }

    private static bool ContainsPair(List<string> words, string a, string b)
    {
        for (var i = 0; i + 1 < words.Count; i++)
        {
            if (words[i] == a && words[i + 1] == b) return true;
        }
        return false;
    }

    internal static bool IsPlaceholderOrRedaction(string v)
    {
        if (LiteralNonValues.Contains(v)) return true;
        if (SecretsRulePack.IsPlaceholderValue(v)) return true;
        if (v.Length >= 2 && ((v[0] == '%' && v[^1] == '%') || (v[0] == '[' && v[^1] == ']')
                              || (v[0] == '<' && v[^1] == '>') || (v[0] == '{' && v[^1] == '}')
                              || (v[0] == '$' && v.Skip(1).All(ch => char.IsUpper(ch) || ch == '_'))))
            return true;
        if (v.All(ch => ch is '*' or '•' or 'x' or 'X' or '.' or '-' or '#')) return true;
        return v.Contains("****", StringComparison.Ordinal)
               || v.Contains("redact", StringComparison.OrdinalIgnoreCase)
               || v.Contains("filtered", StringComparison.OrdinalIgnoreCase)
               || v.Contains("masked", StringComparison.OrdinalIgnoreCase)
               || v.Contains("todo", StringComparison.OrdinalIgnoreCase)
               || v.StartsWith("process.env", StringComparison.Ordinal)
               || v.StartsWith("import.meta", StringComparison.Ordinal);
    }

    /// <summary>The value restates the key (<c>USER_RESET_PASSWORD = "network_action_user_reset_password"</c>).</summary>
    internal static bool IsKeyEcho(string key, string value)
    {
        var normKey = string.Concat(KeyWords(key));
        var normValue = new string(value.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());
        if (normKey.Length == 0 || normValue.Length == 0) return false;
        if (normValue.Contains(normKey, StringComparison.Ordinal)) return true;
        if (normValue.Length >= 4 && normKey.Contains(normValue, StringComparison.Ordinal)) return true;
        // Every alphabetic word of the value is a word of the key (enum/action constants).
        var valueWords = KeyWords(value).Where(w => w.Length > 1 && !w.All(char.IsDigit)).ToList();
        var keyWords = KeyWords(key);
        return valueWords.Count >= 2 && valueWords.All(keyWords.Contains);
    }

    private static bool LooksLikeCodeOrTemplate(string v) =>
        v.Contains("${", StringComparison.Ordinal) || v.Contains("{{", StringComparison.Ordinal)
        || v.Contains("}}", StringComparison.Ordinal) || v.Contains("%s", StringComparison.Ordinal)
        || v.Contains("=>", StringComparison.Ordinal) || v.Contains("()", StringComparison.Ordinal)
        || v.IndexOfAny(['(', ')', ';', ',', '<', '>', '"', '\'', '`', '\\']) >= 0;

    private static bool LooksLikeRouteOrUrl(string v)
    {
        if (v.Contains("://", StringComparison.Ordinal)) return true;
        if (v[0] is '/' or '#' or '.' or '?' or '@') return true;
        if (v.StartsWith("www.", StringComparison.OrdinalIgnoreCase)) return true;
        if (!v.Contains('/')) return false;
        // Route paths: lower-case word segments. Base64 tokens that contain '/' have mixed case.
        return v.Split('/').All(seg => RouteSegment.IsMatch(seg));
    }

    private static int CharClasses(string v)
    {
        var classes = 0;
        if (v.Any(char.IsLower)) classes++;
        if (v.Any(char.IsUpper)) classes++;
        if (v.Any(char.IsDigit)) classes++;
        if (v.Any(ch => !char.IsLetterOrDigit(ch))) classes++;
        return classes;
    }
}
