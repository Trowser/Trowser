using System.Globalization;
using System.Text.RegularExpressions;

namespace Trowser.Laws;

/// <summary>
/// Reads numbers and money amounts out of page text the way a tester reads them:
/// <c>$1,234.50</c>, <c>1.234,50 €</c>, <c>1 234,50 kr</c>, <c>CHF 1'234.50</c>, <c>(12.00)</c>, <c>−5</c>.
/// </summary>
internal static class LawNumberParser
{
    // Space-grouped (1 234 567,89) first, then plain digits with . and , separators.
    private static readonly Regex TokenRegex = new(
        @"\d{1,3}(?:[ '’]\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)*",
        RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex ExponentRegex = new(
        @"^\s*[-+]?\d+(?:\.\d+)?[eE][-+]?\d+\s*$",
        RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    private static readonly HashSet<string> CurrencyWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "kr", "kr.", ":-", "zł", "kč", "ft", "fr", "fr.", "lei", "лв", "руб", "р", "₽"
    };

    // Common ISO 4217 codes. A list, not "any three capitals", so SKU123 or ABC 12 are not read as money.
    private static readonly HashSet<string> IsoCodes = new(StringComparer.Ordinal)
    {
        "USD", "EUR", "GBP", "JPY", "CNY", "CHF", "SEK", "NOK", "DKK", "ISK", "PLN", "CZK", "HUF", "RON", "BGN",
        "CAD", "AUD", "NZD", "HKD", "SGD", "INR", "KRW", "TWD", "THB", "MYR", "IDR", "PHP", "VND", "BRL", "MXN",
        "ARS", "CLP", "COP", "PEN", "ZAR", "TRY", "ILS", "AED", "SAR", "QAR", "EGP", "NGN", "KES", "UAH", "RUB"
    };

    private readonly record struct Token(double Value, int Start, int End, bool NearCurrency);

    /// <summary>The last number in <paramref name="text"/>, or false when there is none.</summary>
    public static bool TryParseNumber(string? text, out double value, string? culture = null)
    {
        value = double.NaN;
        if (string.IsNullOrWhiteSpace(text))
            return false;
        if (ExponentRegex.IsMatch(text))
            return double.TryParse(text.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out value);

        var tokens = Tokenize(text, culture);
        if (tokens.Count == 0)
            return false;
        value = tokens[^1].Value;
        return true;
    }

    /// <summary>The amount next to a currency sign or code; otherwise the last number.</summary>
    public static bool TryParseMoney(string? text, out double value, string? culture = null)
    {
        value = double.NaN;
        if (string.IsNullOrWhiteSpace(text))
            return false;
        var tokens = Tokenize(text, culture);
        if (tokens.Count == 0)
            return false;
        var money = tokens.LastOrDefault(t => t.NearCurrency);
        value = money.NearCurrency ? money.Value : tokens[^1].Value;
        return true;
    }

    /// <summary>Every number in <paramref name="text"/>, in order.</summary>
    public static IReadOnlyList<double> ParseAll(string? text, string? culture = null) =>
        string.IsNullOrWhiteSpace(text) ? [] : Tokenize(text, culture).Select(t => t.Value).ToList();

    private static List<Token> Tokenize(string raw, string? culture)
    {
        var text = Normalize(raw);
        var tokens = new List<Token>();
        foreach (Match m in TokenRegex.Matches(text))
        {
            // Skip digits glued to letters (SKU123, v2, H1) — they are identifiers, not amounts.
            if (m.Index > 0 && char.IsLetter(text[m.Index - 1]) && !IsCurrencyWordEnd(text, m.Index))
                continue;
            var end = m.Index + m.Length;
            if (end < text.Length && char.IsLetter(text[end]) && !IsCurrencyWordStart(text, end))
                continue;

            if (!TryInterpret(m.Value, culture, out var v))
                continue;

            var nearCurrency = IsNearCurrency(text, m.Index, end);
            var sign = SignOf(text, m.Index, end);
            // "(12.00)" is an accounting negative; "Cart (3)" is a count.
            var negative = sign == Sign.Minus
                || (sign == Sign.Parentheses && (nearCurrency || m.Value.IndexOfAny(['.', ',']) >= 0));
            tokens.Add(new Token(negative ? -v : v, m.Index, end, nearCurrency));
        }

        return tokens;
    }

    private static string Normalize(string s) =>
        s.Replace('\u00A0', ' ')
            .Replace('\u202F', ' ')
            .Replace('\u2009', ' ')
            .Replace('\u2007', ' ')
            .Replace('\u2212', '-')
            .Replace('\uFE63', '-')
            .Replace('\uFF0D', '-');

    private static bool TryInterpret(string token, string? culture, out double value)
    {
        value = double.NaN;
        var spaceGrouped = token.IndexOfAny([' ', '\'', '’']) >= 0;
        var s = token.Replace(" ", "").Replace("'", "").Replace("’", "");

        var lastDot = s.LastIndexOf('.');
        var lastComma = s.LastIndexOf(',');
        if (lastDot < 0 && lastComma < 0)
            return double.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out value);

        char? decimalSep;
        if (lastDot >= 0 && lastComma >= 0)
        {
            decimalSep = lastDot > lastComma ? '.' : ',';
        }
        else
        {
            var sep = lastDot >= 0 ? '.' : ',';
            var count = s.Count(c => c == sep);
            var digitsAfter = s.Length - s.LastIndexOf(sep) - 1;
            if (count > 1)
                decimalSep = null;
            else if (spaceGrouped || digitsAfter != 3 || s.StartsWith("0" + sep, StringComparison.Ordinal))
                decimalSep = sep;
            else
                decimalSep = ResolveAmbiguous(sep, culture);
        }

        var groupSep = decimalSep == '.' ? ',' : '.';
        if (decimalSep == null)
            groupSep = lastDot >= 0 ? '.' : ',';

        var intPart = decimalSep is { } d ? s[..s.LastIndexOf(d)] : s;
        var fracPart = decimalSep is { } d2 ? s[(s.LastIndexOf(d2) + 1)..] : "";
        if (intPart.Contains(decimalSep ?? '\0') || fracPart.Contains(groupSep))
            return false;
        if (!ValidGrouping(intPart, groupSep))
            return false;

        var normalized = intPart.Replace(groupSep.ToString(), "") + (fracPart.Length > 0 ? "." + fracPart : "");
        return double.TryParse(normalized, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out value);
    }

    /// <summary><c>1,234</c> or <c>1.234</c>: the site culture decides; without one, <c>,</c> groups and <c>.</c> is decimal.</summary>
    private static char? ResolveAmbiguous(char sep, string? culture)
    {
        if (!string.IsNullOrWhiteSpace(culture))
        {
            try
            {
                var nf = CultureInfo.GetCultureInfo(culture).NumberFormat;
                if (nf.NumberDecimalSeparator == sep.ToString())
                    return sep;
                if (nf.NumberGroupSeparator == sep.ToString())
                    return null;
            }
            catch (CultureNotFoundException)
            {
                /* fall through to the invariant rule */
            }
        }

        return sep == '.' ? '.' : null;
    }

    private static bool ValidGrouping(string intPart, char groupSep)
    {
        if (!intPart.Contains(groupSep))
            return true;
        var groups = intPart.Split(groupSep);
        if (groups[0].Length is < 1 or > 3)
            return false;
        for (var i = 1; i < groups.Length; i++)
        {
            if (groups[i].Length != 3)
                return false;
        }
        return true;
    }

    private enum Sign { None, Minus, Parentheses }

    private static Sign SignOf(string text, int start, int end)
    {
        var i = start - 1;
        var scanned = 0;
        var sawSpace = false;
        var sawCurrency = false;
        while (i >= 0 && scanned < 6)
        {
            var c = text[i];
            if (c == '-')
            {
                // "Items 3 - 5" is a range, not -5; "- $5" and "-5" are negative.
                if (sawSpace && !sawCurrency)
                    return Sign.None;
                return i == 0 || !char.IsLetterOrDigit(text[i - 1]) ? Sign.Minus : Sign.None;
            }
            if (c == '(')
                return HasClosingParen(text, end) ? Sign.Parentheses : Sign.None;
            if (c == ' ')
            {
                sawSpace = true;
            }
            else if (char.GetUnicodeCategory(c) == UnicodeCategory.CurrencySymbol || char.IsUpper(c))
            {
                sawCurrency = true;
            }
            else
            {
                break;
            }
            i--;
            scanned++;
        }

        // Trailing minus as some ledgers print it: 12.00-
        return end < text.Length && text[end] == '-' && (end + 1 == text.Length || !char.IsLetterOrDigit(text[end + 1]))
            ? Sign.Minus
            : Sign.None;
    }

    private static bool HasClosingParen(string text, int end)
    {
        for (var i = end; i < text.Length && i < end + 6; i++)
        {
            if (text[i] == ')')
                return true;
            if (char.IsDigit(text[i]))
                return false;
        }
        return false;
    }

    private static bool IsNearCurrency(string text, int start, int end)
    {
        for (var i = start - 1; i >= 0 && i >= start - 3; i--)
        {
            if (char.GetUnicodeCategory(text[i]) == UnicodeCategory.CurrencySymbol)
                return true;
            if (char.IsLetter(text[i]))
                return IsCurrencyWordEnd(text, i + 1);
            if (char.IsDigit(text[i]))
                break;
        }

        for (var i = end; i < text.Length && i <= end + 2; i++)
        {
            if (char.GetUnicodeCategory(text[i]) == UnicodeCategory.CurrencySymbol)
                return true;
            if (char.IsLetter(text[i]) || text[i] == ':')
                return IsCurrencyWordStart(text, i);
            if (char.IsDigit(text[i]))
                break;
        }

        return false;
    }

    private static bool IsCurrencyWordEnd(string text, int endExclusive)
    {
        var i = endExclusive;
        while (i > 0 && char.IsLetter(text[i - 1]))
            i--;
        var word = text[i..endExclusive];
        return IsCurrencyWord(word);
    }

    private static bool IsCurrencyWordStart(string text, int start)
    {
        var i = start;
        while (i < text.Length && (char.IsLetter(text[i]) || text[i] is '.' or ':' or '-'))
            i++;
        var word = text[start..i].TrimEnd('.');
        return IsCurrencyWord(word) || IsCurrencyWord(text[start..i]);
    }

    private static bool IsCurrencyWord(string word)
    {
        if (word.Length == 0)
            return false;
        if (CurrencyWords.Contains(word))
            return true;
        return IsoCodes.Contains(word);
    }
}
