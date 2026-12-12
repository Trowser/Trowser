using Trowser.LinkChecking;
using Xunit;

namespace Trowser.Tests.LinkChecking;

public sealed class LinkCheckResultTests
{
    [Fact]
    public void IsClean_false_when_partial_even_without_failures() =>
        Assert.False(new LinkCheckResult { Partial = true, Links = [] }.IsClean);
}