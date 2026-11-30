using System.IO;
using Trowser.Robustness;
using Xunit;

namespace Trowser.Tests.Robustness;

public sealed class PayloadLibraryTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "trowser-payload-tests-" + Guid.NewGuid().ToString("N"));
    private readonly PayloadLibrary _lib;

    public PayloadLibraryTests()
    {
        Directory.CreateDirectory(_root);
        _lib = new PayloadLibrary(Path.Combine(_root, "Payloads"), Path.Combine(_root, "payload-library.json"),
            () => Path.Combine(_root, "corpora"));
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void Text_format_keeps_payload_lines_that_look_like_comments_or_urls()
    {
        var file = PayloadFileFormat.ParseText(
            "\uFEFF#! name: demo\r\n#! tags: Detect, xss\r\n# a comment\r\n#\r\n//evil.com\r\n#\"><script>\r\n  padded  \r\n\r\nx\r\nx\r\n#! name: late\r\n");

        Assert.Equal("demo", file.Name);
        Assert.Equal(["detect", "xss"], file.Tags);
        Assert.Equal(["//evil.com", "#\"><script>", "  padded  ", "x", "#! name: late"], file.Payloads);
        Assert.Equal(1, file.DuplicatesRemoved);
    }

    [Fact]
    public void Keep_empty_header_keeps_blank_lines()
    {
        var file = PayloadFileFormat.ParseText("#! keep-empty: true\n\na\n\n");
        Assert.Equal(["", "a"], file.Payloads);
    }

    [Fact]
    public void Json_format_accepts_array_and_object()
    {
        Assert.Equal(["a\nb", "c"], PayloadFileFormat.ParseJson("[\"a\\nb\", \"c\"]").Payloads);
        var obj = PayloadFileFormat.ParseJson("{\"name\":\"n\",\"description\":\"d\",\"tags\":[\"Destructive\"],\"payloads\":[\"1\",2]}");
        Assert.Equal(["1", "2"], obj.Payloads);
        Assert.Equal(["destructive"], obj.Tags);
        Assert.Throws<InvalidDataException>(() => PayloadFileFormat.ParseJson("{\"x\":1}"));
    }

    [Fact]
    public void Csv_column_honours_quotes()
    {
        var csv = "id,name\n1,\"a, b\"\n2,\"say \"\"hi\"\"\"\n";
        Assert.Equal(["a, b", "say \"hi\""], PayloadFileFormat.ReadCsvColumn(csv, 1, hasHeader: true));
    }

    [Fact]
    public void Oversized_file_is_refused()
    {
        var path = Path.Combine(_root, "big.txt");
        using (var fs = File.Create(path))
            fs.SetLength(PayloadFileFormat.MaxFileBytes + 1);
        Assert.Throws<InvalidDataException>(() => PayloadFileFormat.Read(path));
    }

    [Fact]
    public void Saved_set_survives_a_new_library_instance_and_is_listed()
    {
        _lib.Save("project/ids", ["1", "2", "2"], "ids", ["detect"]);

        var reopened = new PayloadLibrary(_lib.UserRoot, null);
        Assert.Equal(["1", "2"], reopened.Get("user/project/ids"));
        var info = reopened.List().Single(s => s.Id == "user/project/ids");
        Assert.True(info.Editable);
        Assert.Equal(2, info.Count);
        Assert.Equal("ids", info.Description);
    }

    [Fact]
    public void Lists_that_do_not_fit_txt_are_saved_as_json()
    {
        _lib.Save("multi", ["a\nb", "# not a comment", ""]);
        Assert.True(File.Exists(Path.Combine(_lib.UserRoot, "multi.json")));
        Assert.Equal(["a\nb", "# not a comment", ""], _lib.Get("user/multi"));
    }

    [Theory]
    [InlineData("../escape")]
    [InlineData("a/../../b")]
    [InlineData("C:\\temp\\x")]
    [InlineData("/abs")]
    [InlineData("a/b/c/d/e")]
    [InlineData("")]
    [InlineData("bad|name")]
    public void Save_rejects_names_that_leave_the_user_folder(string name)
    {
        Assert.Throws<ArgumentException>(() => _lib.Save(name, ["x"]));
    }

    [Fact]
    public void Existing_set_needs_overwrite()
    {
        _lib.Save("dup", ["1"]);
        Assert.Throws<ArgumentException>(() => _lib.Save("dup", ["2"]));
        _lib.Save("dup", ["2"], overwrite: true);
        Assert.Equal(["2"], _lib.Get("user/dup"));
    }

    [Fact]
    public void Bare_names_prefer_builtins_then_unique_library_sets()
    {
        Assert.Equal(FuzzerPayloads.Resolve("sqli-basic"), _lib.Get("sqli-basic"));

        _lib.Save("only-mine", ["z"]);
        Assert.Equal(["z"], _lib.Get("only-mine"));

        // "types" exists as starter/types; a user set with the same name makes it ambiguous.
        _lib.Save("types", ["t"]);
        var ex = Assert.Throws<ArgumentException>(() => _lib.Get("types"));
        Assert.Contains("ambiguous", ex.Message);
        Assert.Equal(["t"], _lib.Get("user/types"));
    }

    [Fact]
    public void Starter_sets_ship_and_are_non_destructive()
    {
        var starters = _lib.List().Where(s => s.Source == "starter").ToList();
        Assert.Equal("starter/quick-check", starters[0].Id);
        foreach (var id in new[] { "quick-check", "special-chars", "boundaries", "types", "sqli-detect", "xss-detect", "ssti-detect", "path-traversal-detect" })
            Assert.Contains(starters, s => s.Id == "starter/" + id && s.Count > 0 && !s.Destructive);

        var all = starters.SelectMany(s => _lib.Get(s.Id)).ToList();
        Assert.DoesNotContain(all, p => p.Contains("DROP ", StringComparison.OrdinalIgnoreCase) || p.Contains("xp_cmdshell", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(_lib.Get("starter/boundaries"), p => p.Length == 65536 && p.All(c => c == 'A'));
        Assert.Contains("\n", _lib.Get("starter/special-chars"));
    }

    [Fact]
    public void Extra_folders_and_corpora_are_read_in_place_and_stay_inside_their_root()
    {
        var ext = Path.Combine(_root, "seclists", "Fuzzing");
        Directory.CreateDirectory(ext);
        File.WriteAllText(Path.Combine(ext, "words.txt"), "alpha\nbeta\n");
        File.WriteAllText(Path.Combine(_root, "secret.txt"), "do-not-read\n");
        Directory.CreateDirectory(Path.Combine(_root, "corpora"));
        File.WriteAllText(Path.Combine(_root, "corpora", "redirect.txt"), "//evil.com\n");

        var folder = _lib.AddExtraFolder(Path.Combine(_root, "seclists"));
        Assert.Equal(["alpha", "beta"], _lib.Get($"ext/{folder.Label}/Fuzzing/words"));
        Assert.Equal(["//evil.com"], _lib.Get("corpora/redirect"));
        Assert.Throws<ArgumentException>(() => _lib.Get($"ext/{folder.Label}/../secret"));
        Assert.Throws<ArgumentException>(() => _lib.Get("corpora/../secret"));

        Assert.Contains(_lib.List(), s => s.Id == $"ext/{folder.Label}/Fuzzing/words");
        Assert.True(_lib.RemoveExtraFolder(folder.Label));
        Assert.Throws<ArgumentException>(() => _lib.Get($"ext/{folder.Label}/Fuzzing/words"));
    }

    [Fact]
    public void Delete_only_touches_user_sets()
    {
        _lib.Save("gone", ["1"]);
        Assert.True(_lib.Delete("user/gone", out _));
        Assert.False(_lib.Delete("starter/quick-check", out var error));
        Assert.NotNull(error);
        Assert.False(_lib.Delete("user/../payload-library", out _));
    }
}
