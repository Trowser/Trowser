using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Trowser.Security;

/// <summary>
/// A literal value found in a script, JSON body, or text, with the key it was assigned to.
/// Gates read <see cref="Value"/> raw; reports only ever see a redacted form.
/// </summary>
internal sealed class SecretCandidate
{
    /// <summary><c>js-literal</c>, <c>json-leaf</c>, <c>kv-text</c>, <c>env-line</c>, or <c>header</c>.</summary>
    public string Container { get; init; } = "";

    /// <summary>Nearest key or assignment target (last segment of <see cref="KeyPath"/>).</summary>
    public string? Key { get; init; }

    /// <summary>JSON path or member expression, e.g. <c>config.algolia.apiKey</c>.</summary>
    public string? KeyPath { get; init; }

    public string Value { get; init; } = "";

    /// <summary>False when the literal is part of a concatenation or is itself an object key.</summary>
    public bool IsWholeLiteral { get; init; } = true;
}

/// <summary>
/// Extracts <see cref="SecretCandidate"/>s. JavaScript is handled by a small tokenizer that walks
/// quoted string literals and records the preceding <c>key:</c> / <c>key =</c> token; identifiers,
/// calls, and template literals with <c>${</c> are never values.
/// </summary>
internal static class SecretsHarvestCandidates
{
    public const int MaxLiteralLength = 4096;

    public static List<SecretCandidate> ExtractJsLiterals(string text, int maxCandidates = 20_000)
    {
        var list = new List<SecretCandidate>();
        if (string.IsNullOrEmpty(text)) return list;
        var n = text.Length;
        var i = 0;
        while (i < n && list.Count < maxCandidates)
        {
            var c = text[i];
            if (c == '/' && i + 1 < n)
            {
                var next = text[i + 1];
                if (next == '/')
                {
                    var nl = text.IndexOf('\n', i);
                    i = nl < 0 ? n : nl + 1;
                    continue;
                }
                if (next == '*')
                {
                    var end = text.IndexOf("*/", i + 2, StringComparison.Ordinal);
                    i = end < 0 ? n : end + 2;
                    continue;
                }
                i = IsRegexStart(text, i) ? SkipRegex(text, i) : i + 1;
                continue;
            }

            if (c is not ('"' or '\'' or '`'))
            {
                i++;
                continue;
            }

            var start = i + 1;
            var j = start;
            var hasInterpolation = false;
            var hasEscape = false;
            var brokenLine = false;
            while (j < n)
            {
                var d = text[j];
                if (d == '\\')
                {
                    hasEscape = true;
                    j += 2;
                    continue;
                }
                if (d == c) break;
                if (c != '`' && d is '\n' or '\r')
                {
                    brokenLine = true;
                    break;
                }
                if (c == '`' && d == '$' && j + 1 < n && text[j + 1] == '{')
                {
                    hasInterpolation = true;
                    j = SkipInterpolation(text, j + 2);
                    continue;
                }
                j++;
            }

            if (j >= n) break;
            if (brokenLine)
            {
                // Lost sync (regex literal or unusual syntax): resume on the next line.
                i = j + 1;
                continue;
            }

            var len = j - start;
            if (!hasInterpolation && len is > 0 and <= MaxLiteralLength)
            {
                var raw = text.Substring(start, len);
                var value = hasEscape ? Unescape(raw) : raw;
                var isObjectKey = NextSignificantChar(text, j + 1) == ':' && PrevSignificantChar(text, i - 1) is '{' or ',';
                var concatenated = PrevSignificantChar(text, i - 1) == '+' || NextSignificantChar(text, j + 1) == '+';
                var (key, keyPath) = isObjectKey ? (null, null) : KeyBefore(text, i);
                list.Add(new SecretCandidate
                {
                    Container = "js-literal",
                    Key = key,
                    KeyPath = keyPath,
                    Value = value,
                    IsWholeLiteral = !isObjectKey && !concatenated
                });
            }

            i = j + 1;
        }

        return list;
    }

    /// <summary>Every string leaf of a JSON document, with its key path (depth-limited).</summary>
    public static List<SecretCandidate> ExtractJsonLeaves(string json, int maxDepth = 12, int maxCandidates = 5_000)
    {
        var list = new List<SecretCandidate>();
        if (!LooksLikeJson(json)) return list;
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                AllowTrailingCommas = true,
                CommentHandling = JsonCommentHandling.Skip,
                MaxDepth = 256
            });
            Walk(doc.RootElement, "", null, 0, maxDepth, maxCandidates, list);
        }
        catch (JsonException)
        {
            // Not JSON after all.
        }
        return list;
    }

    public static bool LooksLikeJson(string? text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        var t = text.AsSpan().TrimStart();
        return t.Length > 1 && (t[0] == '{' || t[0] == '[');
    }

    private static void Walk(JsonElement el, string path, string? key, int depth, int maxDepth, int max, List<SecretCandidate> list)
    {
        if (depth > maxDepth || list.Count >= max) return;
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var prop in el.EnumerateObject())
                {
                    var childPath = path.Length == 0 ? prop.Name : $"{path}.{prop.Name}";
                    Walk(prop.Value, childPath, prop.Name, depth + 1, maxDepth, max, list);
                }
                break;
            case JsonValueKind.Array:
                var idx = 0;
                foreach (var item in el.EnumerateArray())
                {
                    Walk(item, $"{path}[{idx}]", key, depth + 1, maxDepth, max, list);
                    if (++idx >= 500) break;
                }
                break;
            case JsonValueKind.String:
                var s = el.GetString();
                if (string.IsNullOrEmpty(s)) return;
                // JSON-in-a-string (SSR state, config blobs) is walked as well.
                if (s.Length < 200_000 && LooksLikeJson(s) && depth < maxDepth)
                {
                    try
                    {
                        using var inner = JsonDocument.Parse(s);
                        Walk(inner.RootElement, path, key, depth + 1, maxDepth, max, list);
                        return;
                    }
                    catch (JsonException)
                    {
                        // Plain string that starts with a brace.
                    }
                }
                if (s.Length <= MaxLiteralLength)
                    list.Add(new SecretCandidate { Container = "json-leaf", Key = key, KeyPath = path, Value = s });
                break;
        }
    }

    private static readonly Regex KeyValueText = new(
        @"(?<![A-Za-z0-9_$])[""']?([A-Za-z_$][\w$.-]{1,60})[""']?\s*[:=]\s*[""']([^""'\r\n]{6,300})[""']",
        RegexOptions.Compiled, TimeSpan.FromSeconds(2));

    private static readonly Regex EnvLine = new(
        @"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]{2,60})[ \t]*=[ \t]*([^\s""'#]{6,300})[ \t]*\r?$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(2));

    /// <summary><c>key: "value"</c>, <c>key = 'value'</c>, and <c>.env</c>-style lines in free text.</summary>
    public static List<SecretCandidate> ExtractKeyValueText(string text, int maxCandidates = 2_000)
    {
        var list = new List<SecretCandidate>();
        if (string.IsNullOrEmpty(text)) return list;
        try
        {
            foreach (Match m in KeyValueText.Matches(text))
            {
                if (list.Count >= maxCandidates) break;
                var keyPath = m.Groups[1].Value;
                var after = m.Index + m.Length;
                var concatenated = after < text.Length && NextSignificantChar(text, after) == '+';
                list.Add(new SecretCandidate
                {
                    Container = "kv-text",
                    Key = LastSegment(keyPath),
                    KeyPath = keyPath,
                    Value = m.Groups[2].Value,
                    IsWholeLiteral = !concatenated
                });
            }
            foreach (Match m in EnvLine.Matches(text))
            {
                if (list.Count >= maxCandidates) break;
                list.Add(new SecretCandidate
                {
                    Container = "env-line",
                    Key = m.Groups[1].Value,
                    KeyPath = m.Groups[1].Value,
                    Value = m.Groups[2].Value
                });
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // Partial results are fine.
        }
        return list;
    }

    private static readonly Regex Base64Shape = new(
        @"^[A-Za-z0-9+/_-]{20,}={0,2}$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>One level of base64 (or base64url) that decodes to printable UTF-8 text.</summary>
    public static bool TryDecodeBase64Printable(string? value, out string decoded)
    {
        decoded = "";
        if (string.IsNullOrEmpty(value) || value.Length < 20 || value.Length > 8192) return false;
        if (!Base64Shape.IsMatch(value)) return false;
        // Pure hex or pure letters decode "successfully" but are not base64 payloads.
        if (value.All(char.IsLetter) || value.All(Uri.IsHexDigit)) return false;
        var s = value.TrimEnd('=').Replace('-', '+').Replace('_', '/');
        if (s.Length % 4 == 1) return false;
        s = s.PadRight(s.Length + (4 - s.Length % 4) % 4, '=');
        byte[] bytes;
        try { bytes = Convert.FromBase64String(s); }
        catch (FormatException) { return false; }
        if (bytes.Length < 12) return false;
        string text;
        try { text = StrictUtf8.GetString(bytes); }
        catch (DecoderFallbackException) { return false; }
        var printable = 0;
        foreach (var ch in text)
        {
            if (ch is '\t' or '\n' or '\r' || (ch >= ' ' && ch != '\u007f' && !char.IsControl(ch)))
                printable++;
            else
                return false;
        }
        if (printable < 12) return false;
        var alnum = text.Count(char.IsLetterOrDigit);
        if (alnum < text.Length / 2) return false;
        decoded = text;
        return true;
    }

    private static string? LastSegment(string? keyPath)
    {
        if (string.IsNullOrEmpty(keyPath)) return keyPath;
        var t = keyPath.TrimEnd('.');
        var dot = t.LastIndexOf('.');
        return dot >= 0 ? t[(dot + 1)..] : t;
    }

    private static char PrevSignificantChar(string text, int k)
    {
        while (k >= 0 && char.IsWhiteSpace(text[k])) k--;
        return k >= 0 ? text[k] : '\0';
    }

    private static char NextSignificantChar(string text, int k)
    {
        while (k < text.Length && char.IsWhiteSpace(text[k])) k++;
        return k < text.Length ? text[k] : '\0';
    }

    /// <summary>The key a literal starting at <paramref name="quotePos"/> is assigned to, if any.</summary>
    private static (string? Key, string? KeyPath) KeyBefore(string text, int quotePos)
    {
        var k = quotePos - 1;
        while (k >= 0 && char.IsWhiteSpace(text[k])) k--;
        if (k < 0) return (null, null);
        var ch = text[k];

        if (ch == ':')
        {
            if (k > 0 && text[k - 1] == ':') return (null, null);
            k--;
            while (k >= 0 && char.IsWhiteSpace(text[k])) k--;
            if (k < 0) return (null, null);
            var key = ReadKeyBackwards(text, k);
            return (LastSegment(key), key);
        }

        if (ch == '=')
        {
            if (k > 0 && "=!<>+-*/%&|^?".Contains(text[k - 1])) return (null, null);
            k--;
            while (k >= 0 && char.IsWhiteSpace(text[k])) k--;
            if (k < 0) return (null, null);
            if (text[k] == ']')
            {
                // obj["key"] = "value"
                var q = k - 1;
                if (q >= 0 && text[q] is '"' or '\'')
                {
                    var key = ReadQuotedBackwards(text, q);
                    return (key, key);
                }
                return (null, null);
            }
            var path = ReadKeyBackwards(text, k);
            return (LastSegment(path), path);
        }

        if (ch == ',')
        {
            // set("X-Api-Key", "value"), setItem("token", "value")
            k--;
            while (k >= 0 && char.IsWhiteSpace(text[k])) k--;
            if (k < 0 || text[k] is not ('"' or '\'')) return (null, null);
            var name = ReadQuotedBackwards(text, k);
            if (name == null) return (null, null);
            var open = k - name.Length - 1;
            if (PrevSignificantChar(text, open - 1) != '(') return (null, null);
            return (name, name);
        }

        return (null, null);
    }

    private static string? ReadKeyBackwards(string text, int k)
    {
        if (text[k] is '"' or '\'')
            return ReadQuotedBackwards(text, k);
        var end = k;
        while (k >= 0 && end - k < 120 && (char.IsLetterOrDigit(text[k]) || text[k] is '_' or '$' or '.'))
            k--;
        if (k == end) return null;
        var key = text[(k + 1)..(end + 1)].Trim('.');
        return key.Length == 0 || char.IsDigit(key[0]) ? null : key;
    }

    private static string? ReadQuotedBackwards(string text, int closeQuote)
    {
        var q = text[closeQuote];
        var limit = Math.Max(0, closeQuote - 100);
        for (var p = closeQuote - 1; p >= limit; p--)
        {
            if (text[p] is '\n' or '\r') return null;
            if (text[p] == q)
            {
                var key = text[(p + 1)..closeQuote];
                return key.Length == 0 ? null : key;
            }
        }
        return null;
    }

    private static bool IsRegexStart(string text, int slash)
    {
        var k = slash - 1;
        while (k >= 0 && char.IsWhiteSpace(text[k])) k--;
        if (k < 0) return true;
        var p = text[k];
        if ("(,=:[!&|?{};+-*%<>~^".Contains(p)) return true;
        if (!char.IsLetter(p)) return false;
        var end = k;
        while (k >= 0 && char.IsLetter(text[k])) k--;
        var word = text[(k + 1)..(end + 1)];
        return word is "return" or "typeof" or "case" or "in" or "of" or "void" or "delete";
    }

    private static int SkipRegex(string text, int slash)
    {
        var j = slash + 1;
        var inClass = false;
        while (j < text.Length)
        {
            var d = text[j];
            if (d == '\\') { j += 2; continue; }
            if (d is '\n' or '\r') return slash + 1;
            if (d == '[') inClass = true;
            else if (d == ']') inClass = false;
            else if (d == '/' && !inClass) return j + 1;
            j++;
        }
        return text.Length;
    }

    private static int SkipInterpolation(string text, int j)
    {
        var depth = 1;
        while (j < text.Length)
        {
            var d = text[j];
            if (d == '{') depth++;
            else if (d == '}' && --depth == 0) return j + 1;
            j++;
        }
        return text.Length;
    }

    private static string Unescape(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        for (var i = 0; i < raw.Length; i++)
        {
            var c = raw[i];
            if (c != '\\' || i + 1 >= raw.Length)
            {
                sb.Append(c);
                continue;
            }
            var e = raw[++i];
            switch (e)
            {
                case 'n': sb.Append('\n'); break;
                case 't': sb.Append('\t'); break;
                case 'r': sb.Append('\r'); break;
                case 'u' when i + 4 < raw.Length
                              && int.TryParse(raw.AsSpan(i + 1, 4), System.Globalization.NumberStyles.HexNumber, null, out var u):
                    sb.Append((char)u);
                    i += 4;
                    break;
                case 'x' when i + 2 < raw.Length
                              && int.TryParse(raw.AsSpan(i + 1, 2), System.Globalization.NumberStyles.HexNumber, null, out var x):
                    sb.Append((char)x);
                    i += 2;
                    break;
                default: sb.Append(e); break;
            }
        }
        return sb.ToString();
    }
}
