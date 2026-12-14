using Trowser.Testing;
using Xunit;

namespace Trowser.Tests;

public class TestAssertWarnTests
{
    [Fact]
    public void Warn_IsCountedSeparately_AndDoesNotFailTheRun()
    {
        var log = new List<(string Text, string Color)>();
        var a = new TestAssert((t, c) => log.Add((t, c)));

        a.Pass("ok");
        a.Warn("worth a look", "because");

        Assert.Equal(1, a.PassCount);
        Assert.Equal(1, a.WarnCount);
        Assert.Equal(0, a.FailCount);
        Assert.True(a.AllPassed);
        Assert.Equal("warn", a.Results[1].Outcome);
        Assert.Contains(log, l => l.Text == "  WARN  worth a look");
        Assert.Contains(log, l => l.Text.Contains("because"));
    }

    [Fact]
    public void Summary_ShowsWarnings_AndSectionWarningCount()
    {
        var log = new List<string>();
        var a = new TestAssert((t, _) => log.Add(t));

        a.Section("Headers");
        a.Pass("one");
        a.Warn("two");
        a.Section("Cookies");
        a.Fail("three");
        a.Summary();

        Assert.Contains(log, l => l.Contains("Headers: 1/2 passed, 1 warning"));
        Assert.Contains(log, l => l.Contains("Cookies: 0/1 passed, 1 FAILED"));
        Assert.Contains(log, l => l.Contains("WARNINGS: 1/3"));
        Assert.DoesNotContain(log, l => l.Contains("ALL PASSED"));
        Assert.False(a.AllPassed);
    }
}
