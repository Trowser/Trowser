using System.Text.Json;
using System.Text.RegularExpressions;

namespace Trowser.Security;

/// <summary>
/// Learns rotating response fields from two identical replays and normalizes bodies
/// before auth-control comparisons. Used by <see cref="AuthControlIdentifier"/>.
/// </summary>
public static class AuthzVolatileResponseLearn
{
    public const int MinTokenLength = 16;
    public const int MaxTokenMasks = 16;
    public const int AnchorLength = 48;
    public const double MaxMaskedBodyFraction = 0.5;

    private const string VolatilePlaceholder = "__VOLATILE__";
    private const string ScrubPlaceholder = "__SCRUB__";

    private static readonly Regex TokenRunPattern = new(
        @"[A-Za-z0-9+/=_:.\-]{16,}",
        RegexOptions.Compiled);

    private static readonly Regex AnchorEmbeddedTokenScrub = new(
        @"[A-Za-z0-9+/=_:.\-]{16,}",
        RegexOptions.Compiled);

    private static readonly Regex QuotedHtmlAttributePattern = new(
        @"([\w:-]+)\s*=\s*""([^""]*)""",
        RegexOptions.Compiled);

    private static readonly Regex AttributeValueAnchorPattern = new(
        @"^[\w:-]+=""$",
        RegexOptions.Compiled);

    public sealed class AnchoredTokenMask
    {
        public required string Anchor { get; init; }
    }

    public sealed class LearnResult
    {
        public List<string> JsonIgnoreFields { get; init; } = [];
        public List<AnchoredTokenMask> TokenMasks { get; init; } = [];
        /// <summary>Caps exceeded — callers should compare strictly (no learned masks).</summary>
        public bool Unstable { get; init; }
        /// <summary>Some rotating fields were dropped because the slot cap was exceeded.</summary>
        public bool MaskCapped { get; init; }
        public bool HasEffectiveMasks => !Unstable && (JsonIgnoreFields.Count > 0 || TokenMasks.Count > 0);
        public int MaskCount => JsonIgnoreFields.Count + TokenMasks.Count;
    }

    /// <summary>
    /// Diff two baseline bodies and return fields/anchors safe to ignore on mutation probes.
    /// </summary>
    public static LearnResult Learn(string? bodyA, string? bodyB)
    {
        var a = bodyA ?? "";
        var b = bodyB ?? "";
        var jsonFields = new List<string>();

        if (TryParseJson(a, out var docA) && TryParseJson(b, out var docB))
        {
            using (docA)
            using (docB)
            {
                CollectDifferingTokenJsonFields(docA.RootElement, docB.RootElement, "", jsonFields);
            }
        }

        var discoveredMasks = MergeMaskLists(
            DiscoverQuotedHtmlAttributeMasks(a, b),
            DiscoverAnchoredTokenMasks(a, b).Where(m => IsAttributeValueAnchor(m.Anchor)).ToList());

        if (MaskedFractionTooHigh(a, discoveredMasks))
            return new LearnResult { Unstable = true };

        var jsonBudget = jsonFields.Count;
        var tokenBudget = Math.Max(0, MaxTokenMasks - jsonBudget);
        var maskCapped = discoveredMasks.Count > tokenBudget;
        var tokenMasks = PrioritizeMasks(discoveredMasks)
            .Take(tokenBudget)
            .ToList();

        return new LearnResult
        {
            JsonIgnoreFields = jsonFields,
            TokenMasks = tokenMasks,
            MaskCapped = maskCapped
        };
    }

    public static string NormalizeBody(string? body, LearnResult? learn, IReadOnlyList<string>? scrubValues)
    {
        var s = body ?? "";
        s = ScrubLiteralValues(s, scrubValues);
        if (learn == null || learn.Unstable)
            return s;

        s = ApplyTokenMasks(s, learn.TokenMasks);
        return s;
    }

    public static string ScrubLiteralValues(string body, IReadOnlyList<string>? values)
    {
        if (string.IsNullOrEmpty(body) || values == null || values.Count == 0)
            return body;

        var s = body;
        foreach (var value in values)
        {
            if (string.IsNullOrEmpty(value) || value.Length < MinTokenLength)
                continue;
            s = s.Replace(value, ScrubPlaceholder, StringComparison.Ordinal);
        }

        return s;
    }

    /// <summary>
    /// Compare bodies for auth-control after normalization and optional JSON ignore paths.
    /// </summary>
    public static bool BodiesMatchForAuthControl(
        string? baselineBody,
        string? probeBody,
        LearnResult? learn,
        AuthzBodyMatchOptions baseOptions,
        IReadOnlyList<string>? scrubValues)
    {
        var left = NormalizeBody(baselineBody, learn, scrubValues);
        var right = NormalizeBody(probeBody, learn, scrubValues);

        var options = baseOptions;
        if (learn is { Unstable: false } && learn.JsonIgnoreFields.Count > 0)
        {
            // A non-empty IgnoreFields replaces the matcher defaults, so carry them over explicitly.
            var merged = baseOptions.IgnoreFields.Count == 0
                         && baseOptions.Strategy == AuthzBodyMatchStrategy.NormalizedJson
                ? new List<string>(AuthzBodyMatcher.DefaultIgnoreFieldNames)
                : new List<string>(baseOptions.IgnoreFields);
            foreach (var f in learn.JsonIgnoreFields)
            {
                if (!merged.Contains(f, StringComparer.OrdinalIgnoreCase))
                    merged.Add(f);
            }

            options = new AuthzBodyMatchOptions
            {
                Strategy = baseOptions.Strategy,
                IgnoreFields = merged
            };
        }

        return AuthzBodyMatcher.BodiesMatch(left, right, options);
    }

    private static bool IsTokenCharsetChar(char ch) =>
        ch is >= '0' and <= '9'
            or >= 'A' and <= 'Z'
            or >= 'a' and <= 'z'
            or '+' or '/' or '=' or '_' or ':' or '.' or '-';

    internal static bool IsVolatileAttributeValue(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return false;
        if (value.StartsWith("v1.", StringComparison.Ordinal))
            return value.Length >= MinTokenLength;
        return IsTokenLike(value);
    }

    internal static bool IsTokenLike(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length < MinTokenLength)
            return false;

        var hasDigitOrSymbol = false;
        foreach (var ch in value)
        {
            if (ch is >= '0' and <= '9')
            {
                hasDigitOrSymbol = true;
                continue;
            }

            if (ch is '+' or '/' or '=' or '_' or ':' or '.')
            {
                hasDigitOrSymbol = true;
                continue;
            }

            if (ch is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or '-')
                continue;

            return false;
        }

        // Reject readable words (letters/hyphens only) — rotating secrets carry digits or base64 punctuation.
        return hasDigitOrSymbol;
    }

    private static bool IsAttributeValueAnchor(string anchor) =>
        AttributeValueAnchorPattern.IsMatch(anchor);

    private static List<AnchoredTokenMask> MergeMaskLists(
        IReadOnlyList<AnchoredTokenMask> left,
        IReadOnlyList<AnchoredTokenMask> right)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var merged = new List<AnchoredTokenMask>();
        foreach (var mask in left.Concat(right))
        {
            if (seen.Add(mask.Anchor))
                merged.Add(mask);
        }

        return merged;
    }

    private static IEnumerable<AnchoredTokenMask> PrioritizeMasks(IReadOnlyList<AnchoredTokenMask> masks) =>
        masks.OrderBy(m => MaskPriority(m.Anchor))
            .ThenBy(m => m.Anchor, StringComparer.OrdinalIgnoreCase);

    private static int MaskPriority(string anchor)
    {
        if (anchor.Contains("context-token", StringComparison.OrdinalIgnoreCase))
            return 0;
        if (anchor.Contains("token", StringComparison.OrdinalIgnoreCase))
            return 1;
        if (anchor.Contains("csrf", StringComparison.OrdinalIgnoreCase)
            || anchor.Contains("nonce", StringComparison.OrdinalIgnoreCase))
            return 2;
        return 10;
    }

    internal static List<AnchoredTokenMask> DiscoverQuotedHtmlAttributeMasks(string a, string b)
    {
        var attrsA = GroupQuotedHtmlAttributeValues(a);
        var attrsB = GroupQuotedHtmlAttributeValues(b);
        var masks = new List<AnchoredTokenMask>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (name, valuesA) in attrsA)
        {
            if (!attrsB.TryGetValue(name, out var valuesB))
                continue;
            if (valuesA.Count != valuesB.Count)
                continue;

            var anchor = $"{name}=\"";

            for (var i = 0; i < valuesA.Count; i++)
            {
                if (valuesA[i] == valuesB[i])
                    continue;
                if (!IsVolatileAttributeValue(valuesA[i]) || !IsVolatileAttributeValue(valuesB[i]))
                    continue;

                if (seen.Add(anchor))
                    masks.Add(new AnchoredTokenMask { Anchor = anchor });
                break;
            }

            if (seen.Contains(anchor))
                continue;

            // Fast twin replays can return the same v1.* envelope; still mask on replay-heavy pages.
            if (valuesA.All(IsJwtEnvelope) && valuesB.All(IsJwtEnvelope) && seen.Add(anchor))
                masks.Add(new AnchoredTokenMask { Anchor = anchor });
        }

        return masks;
    }

    private static bool IsJwtEnvelope(string value) =>
        value.StartsWith("v1.", StringComparison.Ordinal) && value.Length >= 32;

    private static Dictionary<string, List<string>> GroupQuotedHtmlAttributeValues(string body)
    {
        var grouped = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (Match match in QuotedHtmlAttributePattern.Matches(body))
        {
            var name = match.Groups[1].Value;
            var value = match.Groups[2].Value;
            if (!grouped.TryGetValue(name, out var list))
            {
                list = [];
                grouped[name] = list;
            }

            list.Add(value);
        }

        return grouped;
    }

    internal static List<AnchoredTokenMask> DiscoverAnchoredTokenMasks(string a, string b)
    {
        var byAnchor = new Dictionary<string, (string valA, string valB)>(StringComparer.Ordinal);
        IndexTokenOccurrences(a, byAnchor, useA: true);
        IndexTokenOccurrences(b, byAnchor, useA: false);

        var masks = new List<AnchoredTokenMask>();
        foreach (var (anchor, pair) in byAnchor)
        {
            if (pair.Item1 == pair.Item2)
                continue;
            if (!IsVolatileAttributeValue(pair.Item1) || !IsVolatileAttributeValue(pair.Item2))
                continue;
            masks.Add(new AnchoredTokenMask { Anchor = anchor });
        }

        return masks
            .OrderBy(m => a.IndexOf(m.Anchor, StringComparison.Ordinal))
            .ToList();
    }

    private static void IndexTokenOccurrences(
        string body,
        Dictionary<string, (string valA, string valB)> byAnchor,
        bool useA)
    {
        foreach (var occ in FindTokenOccurrences(body))
        {
            if (!byAnchor.TryGetValue(occ.Anchor, out var pair))
                pair = ("", "");

            byAnchor[occ.Anchor] = useA
                ? (occ.Value, pair.Item2)
                : (pair.Item1, occ.Value);
        }
    }

    private readonly struct TokenOccurrence(string anchor, string value)
    {
        public string Anchor { get; } = anchor;
        public string Value { get; } = value;
    }

    private static IEnumerable<TokenOccurrence> FindTokenOccurrences(string body)
    {
        if (string.IsNullOrEmpty(body))
            yield break;

        for (var i = 0; i < body.Length;)
        {
            if (i > 0 && IsTokenCharsetChar(body[i - 1]))
            {
                i++;
                continue;
            }

            var m = TokenRunPattern.Match(body, i);
            if (!m.Success || m.Index != i)
            {
                i++;
                continue;
            }

            var token = m.Value;
            if (IsTokenLike(token))
                yield return new TokenOccurrence(ExtractAnchor(body, i), token);

            i += Math.Max(1, m.Length);
        }
    }

    private static string ApplyTokenMasks(string body, IReadOnlyList<AnchoredTokenMask> masks)
    {
        if (masks.Count == 0 || string.IsNullOrEmpty(body))
            return body;

        var result = body;
        foreach (var mask in masks)
        {
            var searchFrom = 0;
            while (searchFrom < result.Length)
            {
                var idx = result.IndexOf(mask.Anchor, searchFrom, StringComparison.Ordinal);
                if (idx < 0)
                    break;

                var valueStart = idx + mask.Anchor.Length;
                if (TryMaskQuotedAttributeValue(result, valueStart, out var replaced, out var newSearchFrom))
                {
                    result = replaced;
                    searchFrom = newSearchFrom;
                }
                else
                {
                    var m = TokenRunPattern.Match(result, valueStart);
                    if (m.Success && m.Index == valueStart && IsVolatileAttributeValue(m.Value))
                    {
                        result = string.Concat(result.AsSpan(0, m.Index), VolatilePlaceholder, result.AsSpan(m.Index + m.Length));
                        searchFrom = m.Index + VolatilePlaceholder.Length;
                    }
                    else
                    {
                        searchFrom = idx + 1;
                    }
                }
            }
        }

        return result;
    }

    private static bool TryMaskQuotedAttributeValue(
        string body,
        int valueStart,
        out string replaced,
        out int searchFrom)
    {
        replaced = body;
        searchFrom = valueStart;
        if (valueStart <= 0 || valueStart >= body.Length || body[valueStart - 1] != '"')
            return false;

        var endQuote = body.IndexOf('"', valueStart);
        if (endQuote <= valueStart)
            return false;

        // The anchor is an attribute name shared by unrelated elements (value=", content=");
        // their readable values can carry identity data and must stay in the comparison.
        if (!IsVolatileAttributeValue(body.Substring(valueStart, endQuote - valueStart)))
        {
            searchFrom = endQuote;
            return true;
        }

        replaced = string.Concat(body.AsSpan(0, valueStart), VolatilePlaceholder, body.AsSpan(endQuote));
        searchFrom = valueStart + VolatilePlaceholder.Length;
        return true;
    }

    private static bool MaskedFractionTooHigh(string body, IReadOnlyList<AnchoredTokenMask> masks)
    {
        if (string.IsNullOrEmpty(body) || masks.Count <= 1)
            return false;

        var maskedBytes = 0;
        foreach (var mask in masks)
        {
            var idx = body.IndexOf(mask.Anchor, StringComparison.Ordinal);
            if (idx < 0)
                continue;
            var tokenStart = idx + mask.Anchor.Length;
            var m = TokenRunPattern.Match(body, tokenStart);
            if (m.Success && m.Index == tokenStart)
                maskedBytes += m.Length;
        }

        return (double)maskedBytes / body.Length > MaxMaskedBodyFraction;
    }

    private static void CollectDifferingTokenJsonFields(
        JsonElement a,
        JsonElement b,
        string path,
        List<string> ignores)
    {
        if (a.ValueKind != b.ValueKind)
            return;

        switch (a.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var prop in a.EnumerateObject())
                {
                    if (!b.TryGetProperty(prop.Name, out var bProp))
                        continue;

                    var childPath = string.IsNullOrEmpty(path) ? prop.Name : $"{path}.{prop.Name}";
                    if (prop.Value.ValueKind == JsonValueKind.String && bProp.ValueKind == JsonValueKind.String)
                    {
                        var sa = prop.Value.GetString() ?? "";
                        var sb = bProp.GetString() ?? "";
                        if (sa != sb && IsTokenLike(sa) && IsTokenLike(sb))
                        {
                            if (!ignores.Contains(prop.Name, StringComparer.OrdinalIgnoreCase))
                                ignores.Add(prop.Name);
                            if (!string.IsNullOrEmpty(path) && !ignores.Contains(childPath, StringComparer.OrdinalIgnoreCase))
                                ignores.Add(childPath);
                        }
                    }
                    else
                    {
                        CollectDifferingTokenJsonFields(prop.Value, bProp, childPath, ignores);
                    }
                }
                break;

            case JsonValueKind.Array:
            {
                var arrA = a.EnumerateArray().ToList();
                var arrB = b.EnumerateArray().ToList();
                var n = Math.Min(arrA.Count, arrB.Count);
                for (var i = 0; i < n; i++)
                    CollectDifferingTokenJsonFields(arrA[i], arrB[i], $"{path}[{i}]", ignores);
                break;
            }
        }
    }

    private static bool IsHtmlAttrNameChar(char ch) =>
        char.IsAsciiLetterOrDigit(ch) || ch is '-' or ':' or '_';

    /// <summary>
    /// When the token starts immediately inside a quoted attribute value, anchor on <c>attr="</c> or <c>attr='</c>.
    /// </summary>
    private static string? TryExtractHtmlAttributeAnchor(string body, int tokenStart)
    {
        if (tokenStart <= 0)
            return null;

        if (body[tokenStart - 1] is not '"' and not '\'')
            return null;

        var eqPos = tokenStart - 2;
        if (eqPos < 0 || body[eqPos] != '=')
            return null;

        var nameEnd = eqPos - 1;
        if (nameEnd < 0)
            return null;

        var nameStart = nameEnd;
        while (nameStart >= 0 && IsHtmlAttrNameChar(body[nameStart]))
            nameStart--;

        if (nameStart == nameEnd)
            return null;

        nameStart++;
        return body.Substring(nameStart, tokenStart - nameStart);
    }

    private static string ExtractAnchor(string body, int tokenStart)
    {
        var attrAnchor = TryExtractHtmlAttributeAnchor(body, tokenStart);
        if (!string.IsNullOrEmpty(attrAnchor))
            return attrAnchor;

        const int maxLookback = 160;
        var from = Math.Max(0, tokenStart - maxLookback);
        var segment = body.Substring(from, tokenStart - from);

        var valueDouble = segment.LastIndexOf("value=\"", StringComparison.OrdinalIgnoreCase);
        if (valueDouble >= 0)
        {
            var nameDouble = segment.LastIndexOf("name=\"", StringComparison.OrdinalIgnoreCase);
            if (nameDouble >= 0 && nameDouble < valueDouble)
                return segment[nameDouble..];
            return segment[valueDouble..];
        }

        var valueSingle = segment.LastIndexOf("value='", StringComparison.OrdinalIgnoreCase);
        if (valueSingle >= 0)
        {
            var nameSingle = segment.LastIndexOf("name='", StringComparison.OrdinalIgnoreCase);
            if (nameSingle >= 0 && nameSingle < valueSingle)
                return segment[nameSingle..];
            return segment[valueSingle..];
        }

        var anchorFrom = Math.Max(0, tokenStart - AnchorLength);
        var raw = body.Substring(anchorFrom, tokenStart - anchorFrom);
        return AnchorEmbeddedTokenScrub.Replace(raw, "");
    }

    private static bool TryParseJson(string body, out JsonDocument doc)
    {
        doc = null!;
        if (string.IsNullOrWhiteSpace(body))
            return false;

        var trimmed = body.TrimStart();
        if (trimmed.Length == 0 || (trimmed[0] != '{' && trimmed[0] != '['))
            return false;

        try
        {
            doc = JsonDocument.Parse(body);
            return true;
        }
        catch
        {
            return false;
        }
    }
}