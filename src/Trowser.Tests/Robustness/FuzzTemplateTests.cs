using System.Text.Json;
using Trowser.Robustness;
using Xunit;

namespace Trowser.Tests.Robustness;

public class FuzzTemplateTests
{
    private static FuzzCompiledTemplate Compile(string url, string? body = null, Dictionary<string, string>? headers = null, bool json = false) =>
        FuzzCompiledTemplate.Compile(url, "POST", headers ?? new Dictionary<string, string>(), body, json);

    [Fact]
    public void Detects_location_per_marker()
    {
        var t = Compile(
            "https://app.test/users/§ID§?q=§Q§",
            "{\"name\":\"§NAME§\",\"age\":§AGE§}",
            new Dictionary<string, string> { ["X-Token"] = "§TOK§", ["Content-Type"] = "application/json" });

        Assert.Equal(FuzzLocation.UrlPath, t.Locations["ID"]);
        Assert.Equal(FuzzLocation.UrlQuery, t.Locations["Q"]);
        Assert.Equal(FuzzLocation.Header, t.Locations["TOK"]);
        Assert.Equal(FuzzLocation.JsonString, t.Locations["NAME"]);
        Assert.Equal(FuzzLocation.JsonValue, t.Locations["AGE"]);
    }

    [Fact]
    public void Form_body_is_detected_without_content_type()
    {
        var t = Compile("https://app.test/login", "user=§U§&pass=x");
        Assert.Equal(FuzzLocation.FormValue, t.Locations["U"]);
    }

    [Theory]
    [InlineData(FuzzLocation.JsonString, "a\"b\\c<d>", "a\\\"b\\\\c<d>")]
    [InlineData(FuzzLocation.JsonValue, "' OR 1=1", "\"' OR 1=1\"")]
    [InlineData(FuzzLocation.JsonValue, "[1,2]", "[1,2]")]
    [InlineData(FuzzLocation.UrlQuery, "a&b=#c", "a%26b%3D%23c")]
    [InlineData(FuzzLocation.FormValue, "x y", "x%20y")]
    [InlineData(FuzzLocation.Header, "v\r\nX-Evil: 1", "vX-Evil: 1")]
    [InlineData(FuzzLocation.Body, "<x>", "<x>")]
    public void Auto_encoding_escapes_for_context(FuzzLocation location, string payload, string expected)
    {
        Assert.Equal(expected, FuzzCompiledTemplate.Encode(payload, location, FuzzEncoding.Auto));
    }

    [Fact]
    public void Raw_encoding_keeps_payload_unchanged()
    {
        Assert.Equal("a\"&\r\n", FuzzCompiledTemplate.Encode("a\"&\r\n", FuzzLocation.JsonString, FuzzEncoding.Raw));
    }

    [Fact]
    public void Auto_encoded_json_string_keeps_body_valid()
    {
        var t = Compile("https://app.test/", "{\"q\":\"§Q§\"}", json: true);
        var body = FuzzCompiledTemplate.Render(t.Body!, s => FuzzCompiledTemplate.Encode("x\"}", s.Location, FuzzEncoding.Auto));
        using var doc = JsonDocument.Parse(body);
        Assert.Equal("x\"}", doc.RootElement.GetProperty("q").GetString());
    }

    [Fact]
    public void Bare_FUZZ_keywords_become_markers_word_bounded()
    {
        var t = Compile("https://app.test/?a=FUZZ&b=FUZZ2&c=FUZZY&d=§FUZZ3§", "{\"x\":\"{{FUZZ4}}\"}");
        Assert.Contains("FUZZ", t.MarkerNames);
        Assert.Contains("FUZZ2", t.MarkerNames);
        Assert.DoesNotContain("FUZZY", t.MarkerNames);
        Assert.Contains("FUZZ3", t.MarkerNames);
        Assert.Contains("FUZZ4", t.MarkerNames);
        Assert.Equal(new[] { "FUZZ", "FUZZ2" }, t.KeywordMarkers.OrderBy(x => x));
    }

    [Fact]
    public void FUZZ_keyword_is_not_recognized_by_the_shared_scanner_regex()
    {
        Assert.Empty(Trowser.Security.RequestMarkerSubstitute.ListMarkers("https://app.test/?q=FUZZ", null, null));
    }

    [Fact]
    public void Marker_parser_turns_burp_marks_into_named_positions_with_base_values()
    {
        var r = FuzzMarkerParser.Parse("GET https://a.test/?id=§42§&x=§§");
        Assert.Null(r.Error);
        Assert.Equal("GET https://a.test/?id=§P1§&x=§P2§", r.Text);
        Assert.Equal("42", r.Positions[0].BaseValue);
        Assert.Equal("", r.Positions[1].BaseValue);
    }

    [Fact]
    public void Marker_parser_reports_unmatched_mark()
    {
        Assert.NotNull(FuzzMarkerParser.Parse("a=§1").Error);
    }

    [Fact]
    public void AutoMark_marks_query_form_and_json_leaves()
    {
        var (url, body) = FuzzMarkerParser.AutoMark("https://a.test/p?x=1&y=two#h", "{\"n\":\"é\\\"q\",\"k\":5,\"o\":{\"b\":true},\"arr\":[null]}");
        Assert.Equal("https://a.test/p?x=§1§&y=§two§#h", url);
        Assert.Equal("{\"n\":\"§é\\\"q§\",\"k\":§5§,\"o\":{\"b\":§true§},\"arr\":[§null§]}", body);
        using var _ = JsonDocument.Parse(FuzzMarkerParser.Clear(body!));
    }

    [Fact]
    public void Editor_template_builds_options_with_base_values_and_locations()
    {
        var parsed = FuzzEditorTemplate.Parse(
            "POST https://a.test/api?id=§7§\nContent-Type: application/json\n\n{\"name\":\"§bob§\"}\n");
        Assert.Null(parsed.Error);
        Assert.Equal(2, parsed.Positions.Count);
        Assert.Equal(("P1", "7", FuzzLocation.UrlQuery), parsed.Positions[0]);
        Assert.Equal(FuzzLocation.JsonString, parsed.Positions[1].Location);

        var settings = new FuzzEditorSettings();
        settings.Positions["P2"] = new FuzzPositionSetting { PayloadSets = ["starter/types", "starter/boundaries"], Encoding = "raw" };
        var options = FuzzEditorTemplate.ToOptions(parsed, settings, allowDestructive: false);

        Assert.Equal("7", options.InjectionPoints["P1"].BaseValue);
        Assert.Equal(FuzzEditorTemplate.DefaultPayloadSet, options.InjectionPoints["P1"].PayloadSet);
        Assert.Equal(FuzzEncoding.Auto, options.InjectionPoints["P1"].Encoding);
        Assert.Equal("starter/types", options.InjectionPoints["P2"].PayloadSet);
        Assert.Equal(["starter/boundaries"], options.InjectionPoints["P2"].ExtraPayloadSets!);
        Assert.Equal(FuzzEncoding.Raw, options.InjectionPoints["P2"].Encoding);
        Assert.Equal("https://a.test/api?id=§P1§", options.Request.Url);
        Assert.Equal("{\"name\":\"§P2§\"}", options.Request.Body);
        Assert.Equal(1, options.MaxConcurrency);
    }

    [Fact]
    public void Editor_template_requires_absolute_url_and_a_position()
    {
        Assert.NotNull(FuzzEditorTemplate.Parse("GET /relative?a=§1§").Error);
        var noPositions = FuzzEditorTemplate.Parse("GET https://a.test/");
        Assert.Throws<ArgumentException>(() => FuzzEditorTemplate.ToOptions(noPositions, new FuzzEditorSettings(), false));
    }

    [Fact]
    public void Request_count_uses_library_ids_and_includes_calibration()
    {
        var options = new FuzzerOptions
        {
            Request = new FuzzerRequestTemplate { Url = "https://a.test/?a=FUZZ&b=§B§" },
            InjectionPoints = new Dictionary<string, FuzzerInjectionPoint>
            {
                ["B"] = new() { PayloadSet = "starter/types" },
            },
            PayloadSets = new Dictionary<string, List<string>> { ["mine"] = ["1", "2", "3"] },
            Calibrate = true,
        };
        var (requests, calibration) = RequestFuzzer.CountRequests(options);
        var types = PayloadLibrary.Default.Get("starter/types").Length;
        // FUZZ was added with the first custom set (3 payloads); sniper = sum of both positions.
        Assert.Equal(types + 3, requests);
        Assert.Equal(3, calibration);
    }
}
