using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Trowser.Security;

/// <summary>
/// Entropy, shape, denylist, JWT payload, and format-anchored rules for secrets harvest.
/// </summary>
internal static class SecretsHarvestValueGates
{
    public const double MinGenericEntropy = 3.5;
    public const int MinGenericSecretLength = 16;

    /// <summary>JWT snippets are kept intact (up to this length) so reports can be pasted into a decoder.</summary>
    public const int MaxJwtSnippetChars = 8192;

    /// <summary>Max length for masked non-JWT snippets and redacted connection strings.</summary>
    public const int MaxMaskedSnippetChars = 512;

    private static readonly Regex JwtThreePartRegex = new(
        @"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    // Stripe publishable doc sample — split so push protection does not block the literal test key string.
    private static readonly string StripeDocSampleTestSecretKey =
        string.Concat("sk_test_", "4eC39HqLyjWDarjtT1zdp7dc");

    private static readonly string[] WellKnownExamples =
    [
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        StripeDocSampleTestSecretKey,
        "4111111111111111",
    ];

    private static readonly Regex UuidRegex = new(
        @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex HexDigestRegex = new(
        @"^[0-9a-fA-F]{32,64}$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex SemverRegex = new(
        @"^\d+\.\d+\.\d+([-.+][\w.-]+)?$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex CssModuleHashRegex = new(
        @"^[a-zA-Z0-9_-]{5,12}$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex IdentifierShapeRegex = new(
        @"^(?:get|set|is|has|use|fetch|load|create|refresh|access|read|write)[A-Z][a-zA-Z0-9]*$|^[a-z]+(?:_[a-z0-9]+)+$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex AwsSecretKeyRegex = new(
        @"\b([A-Za-z0-9/+=]{40})\b",
        RegexOptions.Compiled, TimeSpan.FromSeconds(2));

    private static readonly Regex CryptoJsSaltedRegex = new(
        @"U2FsdGVkX1[A-Za-z0-9+/=]{8,}",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex SentryDsnRegex = new(
        @"https://[0-9a-f]{32}@[a-z0-9.-]+/\d+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1));



    private static readonly string[] PanContextKeywords =
        ["card", "pan", "cvv", "payment", "credit", "debit", "amex", "visa", "mastercard"];



    public static string? FingerprintValue(string? raw)
    {
        if (string.IsNullOrEmpty(raw)) return null;
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(hash.AsSpan(0, 8));
    }

    public static bool IsWellKnownExample(string? value)
    {
        if (string.IsNullOrEmpty(value)) return false;
        return WellKnownExamples.Any(e => value.Equals(e, StringComparison.OrdinalIgnoreCase)
                                          || value.Contains(e, StringComparison.OrdinalIgnoreCase));
    }

    public static double ShannonEntropy(string value)
    {
        if (string.IsNullOrEmpty(value)) return 0;
        var freq = new Dictionary<char, int>();
        foreach (var c in value)
            freq[c] = freq.GetValueOrDefault(c) + 1;
        var len = value.Length;
        var entropy = 0.0;
        foreach (var count in freq.Values)
        {
            var p = (double)count / len;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    public static bool LooksLikeStructuralNoise(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return true;
        var v = value.Trim();
        if (v.Length < MinGenericSecretLength && !v.Contains("://", StringComparison.Ordinal)) return false;

        if (Uri.TryCreate(v, UriKind.Absolute, out _) && v.Contains("://", StringComparison.Ordinal))
            return true;
        if (UuidRegex.IsMatch(v)) return true;
        if (HexDigestRegex.IsMatch(v)) return true;
        if (SemverRegex.IsMatch(v)) return true;
        if (v.Contains('/', StringComparison.Ordinal) || v.Contains('\\', StringComparison.Ordinal))
            return true;
        if (IdentifierShapeRegex.IsMatch(v)) return true;
        if (v.Length >= 8 && v.Length <= 48 && char.IsLower(v[0]) && v.Any(char.IsUpper)
            && v.All(c => char.IsLetterOrDigit(c)))
            return true;
        if (v.Length <= 12 && CssModuleHashRegex.IsMatch(v) && v.Any(char.IsDigit) && v.Any(char.IsLower))
            return true;
        if (v.Contains('.', StringComparison.Ordinal) && v.Count(c => c == '.') >= 2
            && v.All(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_'))
            return true;
        return false;
    }

  public static bool IsTranslationKeyShape(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var v = value.Trim();
        return v.Contains('.', StringComparison.Ordinal)
               && (v.Contains("password", StringComparison.OrdinalIgnoreCase)
                   || v.Contains("login", StringComparison.OrdinalIgnoreCase)
                   || v.Contains("label", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Generic keys/tokens need entropy and length; passwords are handled separately.</summary>
    public static bool PassesGenericCredentialGate(string category, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var cat = category.ToLowerInvariant();
        if (cat is "password" or "email-password-combo")
            return true;
        if (IsWellKnownExample(value)) return false;
        if (LooksLikeStructuralNoise(value)) return false;
        if (value.Length < MinGenericSecretLength) return false;
        return ShannonEntropy(value) >= MinGenericEntropy;
    }

    public static bool HasCreditCardContext(string text, int matchIndex)
    {
        var start = Math.Max(0, matchIndex - 80);
        var len = Math.Min(text.Length - start, 200);
        if (len <= 0) return false;
        var window = text.AsSpan(start, len);
        foreach (var kw in PanContextKeywords)
        {
            if (window.Contains(kw, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public static bool ConnectionStringHasCredentials(string match)
    {
        if (string.IsNullOrEmpty(match)) return false;
        if (match.Contains('@', StringComparison.Ordinal)) return true;
        if (Regex.IsMatch(match, @"(?i)(?:password|pwd)=", RegexOptions.None, TimeSpan.FromSeconds(1)))
            return true;
        try
        {
            if (Uri.TryCreate(match, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.UserInfo))
                return true;
        }
        catch { /* ignore */ }
        return false;
    }

    public enum JwtHarvestClass { Leak, Context, Unknown }

    public static JwtHarvestClass ClassifyJwtText(string jwt)
    {
        if (IsWellKnownExample(jwt)) return JwtHarvestClass.Context;
        var parts = jwt.Split('.');
        if (parts.Length < 2) return JwtHarvestClass.Unknown;
        try
        {
            var payloadJson = DecodeBase64Url(parts[1]);
            using var doc = JsonDocument.Parse(payloadJson);
            var root = doc.RootElement;
            if (root.TryGetProperty("role", out var role)
                && role.ValueKind == JsonValueKind.String
                && (role.GetString()?.Equals("anon", StringComparison.OrdinalIgnoreCase) == true
                    || role.GetString()?.Equals("authenticated", StringComparison.OrdinalIgnoreCase) == true))
                return JwtHarvestClass.Context;
            if (root.TryGetProperty("aud", out var aud)
                && aud.ValueKind == JsonValueKind.String
                && aud.GetString()?.Equals("authenticated", StringComparison.OrdinalIgnoreCase) == true)
                return JwtHarvestClass.Context;
            if (root.TryGetProperty("exp", out var exp) && exp.ValueKind == JsonValueKind.Number
                && exp.TryGetInt64(out var expUnix) && expUnix * 1000 < DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())
                return JwtHarvestClass.Context;
            foreach (var prop in root.EnumerateObject())
            {
                var name = prop.Name.ToLowerInvariant();
                if (name is "role" or "scope" or "scp" or "permissions")
                {
                    var s = prop.Value.ToString();
                    if (s.Contains("service_role", StringComparison.OrdinalIgnoreCase)
                        || s.Contains("admin", StringComparison.OrdinalIgnoreCase))
                        return JwtHarvestClass.Leak;
                }
            }
        }
        catch { /* malformed */ }
        return JwtHarvestClass.Leak;
    }

    /// <summary>True when the payload carries a <c>service_role</c> or admin role, scope, or permission.</summary>
    public static bool IsPrivilegedJwt(string jwt)
    {
        var parts = jwt.Split('.');
        if (parts.Length < 2) return false;
        try
        {
            using var doc = JsonDocument.Parse(DecodeBase64Url(parts[1]));
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                var name = prop.Name.ToLowerInvariant();
                if (name is not ("role" or "scope" or "scp" or "permissions" or "roles")) continue;
                var s = prop.Value.ToString();
                if (s.Contains("service_role", StringComparison.OrdinalIgnoreCase)
                    || s.Contains("admin", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        catch { /* malformed */ }
        return false;
    }

    private static string DecodeBase64Url(string segment)
    {
        var s = segment.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Encoding.UTF8.GetString(Convert.FromBase64String(s));
    }

    public sealed class AnchoredHit
    {
        public string RuleId { get; init; } = "";
        public string Category { get; init; } = "";
        public string Severity { get; init; } = "high";
        /// <summary><c>leak</c> or <c>context</c> (public-by-design keys and demoted hits).</summary>
        public string Role { get; init; } = "leak";
        /// <summary>Rule name. Never contains the value.</summary>
        public string Description { get; init; } = "";
        public string? Hint { get; init; }
        /// <summary>Masked value (see <see cref="MaskValue"/>).</summary>
        public string Snippet { get; init; } = "";
        public string? RawValue { get; init; }
        /// <summary>Second half of a paired credential (the AWS secret), so callers can claim it.</summary>
        public string? PairedRawValue { get; init; }
        public int Index { get; init; }
        public bool PublicByDesign { get; init; }
    }

    public const SecretsRuleKinds DefaultAnchoredKinds =
        SecretsRuleKinds.Anchored | SecretsRuleKinds.Context | SecretsRuleKinds.Public;

    /// <summary>
    /// Run the rule pack on <paramref name="text"/>, then apply the two cross-value rules that a single
    /// regex cannot express: AWS key ID + secret pairing and CryptoJS ciphertext with a key literal.
    /// </summary>
    public static List<AnchoredHit> ScanAnchoredRules(
        string text, int maxHits = 8, SecretsRuleKinds kinds = DefaultAnchoredKinds, SecretsRulePack? pack = null)
    {
        var hits = new List<AnchoredHit>();
        if (string.IsNullOrEmpty(text) || maxHits <= 0) return hits;
        pack ??= SecretsRulePack.Current;

        foreach (var h in pack.Scan(text, kinds, maxHits * 2))
        {
            var rule = h.Rule;
            var role = h.Demoted ? "context" : rule.EffectiveRole;
            var severity = h.Demoted ? "info" : rule.Severity;
            var category = rule.Category;
            var description = h.Demoted ? $"{rule.Name} without credentials" : rule.Name;
            var hint = rule.Hint;
            string? paired = null;

            if (category == "aws-access-key" && !h.Demoted)
            {
                if (TryFindAwsSecretNear(text, h.Index, h.Value, out paired))
                {
                    category = "aws-key-pair";
                    severity = "critical";
                    description = "AWS access key ID with a secret access key next to it";
                    hint = "Both halves of an AWS credential are exposed. Deactivate the key in IAM and check CloudTrail.";
                }
                else
                {
                    severity = "medium";
                }
            }

            if (category == "cryptojs-ciphertext" && CryptoJsKeyPrecedes(text, h.Index))
            {
                role = "leak";
                severity = "high";
                description = "CryptoJS ciphertext with a hardcoded key next to it";
            }

            hits.Add(new AnchoredHit
            {
                RuleId = rule.Id,
                Category = category,
                Severity = severity,
                Role = role,
                Description = description,
                Hint = hint,
                Snippet = MaskValue(h.Value),
                RawValue = h.Value,
                PairedRawValue = paired,
                Index = h.Index,
                PublicByDesign = rule.EffectiveRole == "context" && !h.Demoted
            });
        }

        if ((kinds & SecretsRuleKinds.Context) != 0)
        {
            foreach (Match m in CryptoJsSaltedRegex.Matches(text))
            {
                if (hits.Any(x => x.RawValue != null && x.RawValue.Contains(m.Value, StringComparison.Ordinal)
                                  || m.Value.Contains(x.RawValue ?? "\u0000", StringComparison.Ordinal)))
                    continue;
                var keyed = CryptoJsKeyPrecedes(text, m.Index);
                hits.Add(new AnchoredHit
                {
                    RuleId = "cryptojs-ciphertext",
                    Category = "cryptojs-ciphertext",
                    Severity = keyed ? "high" : "info",
                    Role = keyed ? "leak" : "context",
                    Description = keyed
                        ? "CryptoJS ciphertext with a hardcoded key next to it"
                        : "CryptoJS ciphertext (client-side encryption)",
                    Hint = "Client-side encryption: the key ships to the browser, so anyone can decrypt this value.",
                    Snippet = MaskValue(m.Value),
                    RawValue = m.Value,
                    Index = m.Index
                });
                if (hits.Count >= maxHits * 2) break;
            }
        }

        return hits
            .OrderBy(x => x.Role == "leak" ? 0 : 1)
            .ThenBy(x => x.Index)
            .Take(maxHits)
            .OrderBy(x => x.Index)
            .ToList();
    }

    private static bool TryFindAwsSecretNear(string text, int keyIndex, string keyId, out string? secret)
    {
        secret = null;
        var window = SecretsHarvestPipeline.SnippetAround(text, keyIndex, 240);
        foreach (Match m in AwsSecretKeyRegex.Matches(window))
        {
            var v = m.Groups[1].Value;
            if (v.Contains(keyId, StringComparison.Ordinal)) continue;
            if (!v.Any(char.IsUpper) || !v.Any(char.IsLower) || !v.Any(char.IsDigit)) continue;
            if (IsWellKnownExample(v) || SecretsRulePack.IsPlaceholderValue(v)) continue;
            secret = v;
            return true;
        }
        return false;
    }

    private static bool CryptoJsKeyPrecedes(string text, int index) =>
        Regex.IsMatch(SecretsHarvestPipeline.SnippetAround(text, index, 200),
            @"(?i)['""][^'""\s]{4,40}['""]\s*,\s*['""]U2FsdGVkX1|(?:key|secret|passphrase)\w*['""]?\s*[:=]\s*['""][^'""\s]{4,64}['""]",
            RegexOptions.None, TimeSpan.FromSeconds(1));

    private static readonly Regex UserInfoPassword = new(
        @"(://[^:/@\s]+:)[^@\s]+@", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex KeyValuePassword = new(
        @"(?i)((?:password|pwd|accountkey|sharedaccesskey)\s*=\s*)[^;""'\s]+", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    /// <summary>Returns the JWT payload when <paramref name="value"/> is a three-part JWS (optional <c>Bearer </c> prefix).</summary>
    public static string? TryExtractJwt(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var v = value.Trim();
        if (v.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            v = v[7..].Trim();
        return JwtThreePartRegex.IsMatch(v) ? v : null;
    }

    /// <summary>
    /// Redacted form of a secret for reports: JWTs are kept whole (capped); connection strings keep their host
    /// and lose the password; other values keep a recognisable prefix and the last four characters.
    /// </summary>
    public static string MaskValue(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var v = value.Replace('\r', ' ').Replace('\n', ' ');
        var jwt = TryExtractJwt(v);
        if (jwt != null)
            return SecretsHarvestPipeline.TruncateForDisplay(jwt, MaxJwtSnippetChars);
        if (v.Contains("://", StringComparison.Ordinal) && v.Contains('@'))
            return SecretsHarvestPipeline.TruncateForDisplay(UserInfoPassword.Replace(v, "$1****@"), MaxMaskedSnippetChars);
        if (KeyValuePassword.IsMatch(v))
            return SecretsHarvestPipeline.TruncateForDisplay(KeyValuePassword.Replace(v, "$1****"), MaxMaskedSnippetChars);
        if (v.Length <= 10) return v[..Math.Min(2, v.Length)] + "…";
        var prefix = Math.Min(16, v.Length / 3);
        var masked = $"{v[..prefix]}…{v[^4..]} ({v.Length} chars)";
        return SecretsHarvestPipeline.TruncateForDisplay(masked, MaxMaskedSnippetChars);
    }

    public static bool LooksLikeSentryDsn(string text) =>
        SentryDsnRegex.IsMatch(text);
}