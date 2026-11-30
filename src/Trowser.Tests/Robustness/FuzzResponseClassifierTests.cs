using Trowser.Robustness;
using Xunit;

namespace Trowser.Tests.Robustness;

public class FuzzResponseClassifierTests
{
    private static FuzzRequestResult Row(int index, int status, string payload, string position = "P1") => new()
    {
        Index = index,
        Status = status,
        StatusText = status >= 500 ? "Internal Server Error" : "OK",
        Payloads = new Dictionary<string, string> { [position] = payload },
        PayloadIndices = new Dictionary<string, int> { [position] = index },
        ResponseLength = 0,
    };

    private static FuzzCalibration Calibrated(string normalBody, int status = 200)
    {
        var cal = new FuzzCalibration();
        cal.Add(status, normalBody.Replace("{v}", "base"), "text/html", ["base"], 50);
        cal.Add(status, normalBody.Replace("{v}", "trwaaaa1111"), "text/html; charset=utf-8", ["trwaaaa1111"], 60);
        cal.Add(status, normalBody.Replace("{v}", "trwbbbb2222"), "text/html", ["trwbbbb2222"], 55);
        return cal;
    }

    [Fact]
    public void Echoed_input_and_normal_responses_are_baseline_like()
    {
        var page = "<html><body>Results for {v}. " + new string('x', 500) + "</body></html>";
        var classifier = new FuzzResponseClassifier(Calibrated(page), new FuzzerOptions());

        var row = Row(1, 200, "longpayloadvalue12345");
        classifier.Classify(row, page.Replace("{v}", "longpayloadvalue12345"), "text/html", "https://a.test/", null);

        Assert.Equal(FuzzCategory.BaselineLike, row.Category);
        Assert.False(row.Interesting);
    }

    [Fact]
    public void Server_errors_and_stack_traces_rank_high()
    {
        var classifier = new FuzzResponseClassifier(Calibrated("ok {v}"), new FuzzerOptions());
        var row = Row(1, 500, "'");
        classifier.Classify(row, "Traceback (most recent call last): boom", "text/plain", "https://a.test/", null);

        Assert.Equal(FuzzCategory.ServerError, row.Category);
        Assert.Contains(row.Reasons, r => r.Contains("Traceback"));
        Assert.True(row.Interesting);
    }

    [Fact]
    public void Error_pattern_already_on_the_baseline_is_ignored()
    {
        var page = "footer: SQL syntax help page {v}";
        var classifier = new FuzzResponseClassifier(Calibrated(page), new FuzzerOptions());
        var row = Row(1, 200, "abc");
        classifier.Classify(row, page.Replace("{v}", "abc"), "text/html", "https://a.test/", null);
        Assert.Equal(FuzzCategory.BaselineLike, row.Category);
    }

    [Fact]
    public void Unescaped_reflection_is_reported_but_escaped_is_not()
    {
        var classifier = new FuzzResponseClassifier(Calibrated("<p>{v}</p>"), new FuzzerOptions());

        var raw = Row(1, 200, "<b>trw1</b>");
        classifier.Classify(raw, "<p><b>trw1</b></p>", "text/html", "https://a.test/", null);
        Assert.Equal(FuzzCategory.ReflectedUnescaped, raw.Category);

        var escaped = Row(2, 200, "<b>trw1</b>");
        classifier.Classify(escaped, "<p>&lt;b&gt;trw1&lt;/b&gt;</p>", "text/html", "https://a.test/", null);
        Assert.NotEqual(FuzzCategory.ReflectedUnescaped, escaped.Category);
    }

    [Fact]
    public void Acceptable_statuses_become_expected_rejections()
    {
        var options = new FuzzerOptions { AcceptableResponseStatuses = [400] };
        var classifier = new FuzzResponseClassifier(Calibrated("ok {v}"), options);
        var row = Row(1, 400, "x");
        classifier.Classify(row, "bad request", "application/json", "https://a.test/", null);
        Assert.Equal(FuzzCategory.ExpectedRejection, row.Category);
        Assert.False(row.Interesting);

        var other = Row(2, 404, "y");
        new FuzzResponseClassifier(Calibrated("ok {v}"), new FuzzerOptions()).Classify(other, "nope", "text/html", "https://a.test/", null);
        Assert.Equal(FuzzCategory.StatusChange, other.Category);
    }

    [Fact]
    public void Client_failures_are_retest()
    {
        var classifier = new FuzzResponseClassifier(new FuzzCalibration(), new FuzzerOptions());
        var row = new FuzzRequestResult { Index = 1, Error = "Failed to fetch" };
        classifier.Classify(row, "", null, null, null);
        Assert.Equal(FuzzCategory.Retest, row.Category);
    }

    [Fact]
    public void Grep_match_and_extract()
    {
        var options = new FuzzerOptions { GrepMatch = "admin", GrepExtract = "id=(\\d+)" };
        var classifier = new FuzzResponseClassifier(Calibrated("ok {v}"), options);
        var row = Row(1, 200, "q");
        classifier.Classify(row, "ok q admin id=42", "text/html", "https://a.test/", null);
        Assert.Equal(FuzzCategory.GrepMatch, row.Category);
        Assert.Equal("42", row.Extract);
        Assert.Throws<ArgumentException>(() => FuzzResponseClassifier.ValidateRegex("(", "grepMatch"));
    }

    [Fact]
    public void Clusters_order_by_severity_then_rarity_and_collapse_baseline()
    {
        var rows = new List<FuzzRequestResult>();
        for (var i = 0; i < 10; i++) rows.Add(Withcat(Row(i, 200, "b" + i), FuzzCategory.BaselineLike));
        rows.Add(Withcat(Row(10, 400, "x", "P2"), FuzzCategory.StatusChange));
        rows.Add(Withcat(Row(11, 400, "y", "P2"), FuzzCategory.StatusChange));
        rows.Add(Withcat(Row(12, 500, "'", "P1"), FuzzCategory.ServerError));

        var clusters = FuzzResponseClusters.Build(rows);

        Assert.Equal([FuzzCategory.ServerError, FuzzCategory.StatusChange, FuzzCategory.BaselineLike], clusters.Select(c => c.Category));
        Assert.True(clusters[^1].Collapsed);
        Assert.Equal(10, clusters[^1].Count);
        Assert.Contains("position P2", clusters[1].Label);
        Assert.All(rows, r => Assert.NotNull(r.ClusterId));
    }

    private static FuzzRequestResult Withcat(FuzzRequestResult r, string category)
    {
        r.Category = category;
        return r;
    }
}
