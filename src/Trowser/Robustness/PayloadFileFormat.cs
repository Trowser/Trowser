using System.IO;
using System.Text;
using System.Text.Json;

namespace Trowser.Robustness;

/// <summary>A parsed payload file.</summary>
public sealed class PayloadFile
{
    public string? Name { get; set; }
    public string? Description { get; set; }
    public List<string> Tags { get; set; } = [];
    public List<string> Payloads { get; set; } = [];
    public int DuplicatesRemoved { get; set; }
    public int LinesRead { get; set; }
}

/// <summary>
/// Reads and writes payload lists in the formats wordlists ship in.
/// <para><b>.txt</b> (SecLists, PayloadsAllTheThings Intruder, Burp, ffuf/wfuzz): one payload per line.
/// Only the BOM and <c>\r</c> are stripped; spaces are payload. Blank lines are skipped unless
/// <c>#! keep-empty: true</c>. Comments are <c>#</c> alone or <c>#</c> followed by a space, so
/// <c>#"&gt;&lt;script&gt;</c> and <c>//evil.com</c> stay payloads. Header lines at the top:
/// <c>#! name:</c>, <c>#! description:</c>, <c>#! tags:</c>, <c>#! keep-empty:</c>.</para>
/// <para><b>.json</b>: a string array, or <c>{ name, description, tags, payloads }</c> (use it for
/// payloads that contain newlines).</para>
/// </summary>
public static class PayloadFileFormat
{
    public const long MaxFileBytes = 10 * 1024 * 1024;
    public const int MaxPayloads = 100_000;

    public static PayloadFile Read(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
            throw new FileNotFoundException($"Payload file not found: {path}");
        if (info.Length > MaxFileBytes)
            throw new InvalidDataException(
                $"{info.Name} is {info.Length / (1024 * 1024)} MB; payload files are limited to {MaxFileBytes / (1024 * 1024)} MB. Split it or take a subset.");
        var text = File.ReadAllText(path, Encoding.UTF8);
        return path.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ? ParseJson(text) : ParseText(text);
    }

    public static PayloadFile ParseText(string text)
    {
        var file = new PayloadFile();
        if (text.Length > 0 && text[0] == '\uFEFF')
            text = text[1..];

        var lines = text.Split('\n');
        var lineCount = lines.Length;
        if (lineCount > 0 && lines[^1].Length == 0)
            lineCount--; // trailing newline

        var keepEmpty = false;
        var inHeader = true;
        var raw = new List<string>();
        for (var i = 0; i < lineCount; i++)
        {
            var line = lines[i].EndsWith('\r') ? lines[i][..^1] : lines[i];
            file.LinesRead++;

            if (inHeader && line.StartsWith("#!", StringComparison.Ordinal) && TryParseHeader(line, file, ref keepEmpty))
                continue;
            if (line == "#" || line.StartsWith("# ", StringComparison.Ordinal))
                continue;
            if (line.Length == 0)
            {
                if (keepEmpty) { inHeader = false; raw.Add(""); }
                continue;
            }
            inHeader = false;
            raw.Add(line);
        }

        file.Payloads = Dedupe(raw, out var dupes);
        file.DuplicatesRemoved = dupes;
        return file;
    }

    private static bool TryParseHeader(string line, PayloadFile file, ref bool keepEmpty)
    {
        var body = line[2..].Trim();
        var colon = body.IndexOf(':');
        if (colon <= 0) return false;
        var key = body[..colon].Trim().ToLowerInvariant();
        var value = body[(colon + 1)..].Trim();
        switch (key)
        {
            case "name": file.Name = value; return true;
            case "description": file.Description = value; return true;
            case "tags":
                file.Tags = value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(t => t.ToLowerInvariant()).Distinct().ToList();
                return true;
            case "keep-empty": keepEmpty = value.Equals("true", StringComparison.OrdinalIgnoreCase); return true;
            default: return false;
        }
    }

    public static PayloadFile ParseJson(string text)
    {
        using var doc = JsonDocument.Parse(text, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        var file = new PayloadFile();
        var root = doc.RootElement;
        JsonElement arr;
        if (root.ValueKind == JsonValueKind.Array)
        {
            arr = root;
        }
        else if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("payloads", out var p) && p.ValueKind == JsonValueKind.Array)
        {
            arr = p;
            if (root.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String) file.Name = n.GetString();
            if (root.TryGetProperty("description", out var d) && d.ValueKind == JsonValueKind.String) file.Description = d.GetString();
            if (root.TryGetProperty("tags", out var t) && t.ValueKind == JsonValueKind.Array)
                file.Tags = t.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String)
                    .Select(x => x.GetString()!.Trim().ToLowerInvariant()).Where(x => x.Length > 0).Distinct().ToList();
        }
        else
        {
            throw new InvalidDataException("JSON payload file must be a string array or an object with a \"payloads\" array.");
        }

        var raw = new List<string>();
        foreach (var item in arr.EnumerateArray())
        {
            file.LinesRead++;
            raw.Add(item.ValueKind == JsonValueKind.String ? item.GetString()! : item.GetRawText());
        }
        file.Payloads = Dedupe(raw, out var dupes);
        file.DuplicatesRemoved = dupes;
        return file;
    }

    /// <summary>Values of one CSV column (RFC 4180 quoting). Empty cells are skipped.</summary>
    public static List<string> ReadCsvColumn(string text, int column, bool hasHeader)
    {
        var rows = ParseCsv(text);
        return rows.Skip(hasHeader ? 1 : 0)
            .Where(r => column < r.Count && r[column].Length > 0)
            .Select(r => r[column])
            .ToList();
    }

    /// <summary>First row of a CSV (for the column picker).</summary>
    public static List<string> ReadCsvHeader(string text) => ParseCsv(text).FirstOrDefault() ?? [];

    private static List<List<string>> ParseCsv(string text)
    {
        if (text.Length > 0 && text[0] == '\uFEFF') text = text[1..];
        var rows = new List<List<string>>();
        var row = new List<string>();
        var cell = new StringBuilder();
        var quoted = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < text.Length && text[i + 1] == '"') { cell.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else cell.Append(c);
                continue;
            }
            switch (c)
            {
                case '"' when cell.Length == 0: quoted = true; break;
                case ',': row.Add(cell.ToString()); cell.Clear(); break;
                case '\r': break;
                case '\n':
                    row.Add(cell.ToString()); cell.Clear();
                    rows.Add(row); row = [];
                    break;
                default: cell.Append(c); break;
            }
        }
        if (cell.Length > 0 || row.Count > 0)
        {
            row.Add(cell.ToString());
            rows.Add(row);
        }
        return rows;
    }

    /// <summary>
    /// True when the list round-trips through <c>.txt</c>: no newlines, and no line that would be
    /// read back as a comment or header.
    /// </summary>
    public static bool FitsText(IEnumerable<string> payloads) =>
        payloads.All(p => p.IndexOfAny(['\r', '\n']) < 0 && p != "#" && !p.StartsWith("# ", StringComparison.Ordinal) && !p.StartsWith("#!", StringComparison.Ordinal));

    public static string WriteText(PayloadFile file)
    {
        var sb = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(file.Name)) sb.Append("#! name: ").Append(OneLine(file.Name)).Append('\n');
        if (!string.IsNullOrWhiteSpace(file.Description)) sb.Append("#! description: ").Append(OneLine(file.Description)).Append('\n');
        if (file.Tags.Count > 0) sb.Append("#! tags: ").Append(string.Join(", ", file.Tags)).Append('\n');
        if (file.Payloads.Any(p => p.Length == 0)) sb.Append("#! keep-empty: true\n");
        foreach (var p in file.Payloads)
            sb.Append(p).Append('\n');
        return sb.ToString();
    }

    public static string WriteJson(PayloadFile file) =>
        JsonSerializer.Serialize(new
        {
            name = file.Name,
            description = file.Description,
            tags = file.Tags,
            payloads = file.Payloads,
        }, new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });

    private static string OneLine(string s) => s.Replace('\r', ' ').Replace('\n', ' ').Trim();

    internal static List<string> Dedupe(IEnumerable<string> items, out int duplicates)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var list = new List<string>();
        duplicates = 0;
        foreach (var s in items)
        {
            if (!seen.Add(s)) { duplicates++; continue; }
            if (list.Count >= MaxPayloads)
                throw new InvalidDataException($"Payload sets are limited to {MaxPayloads:N0} payloads.");
            list.Add(s);
        }
        return list;
    }
}
