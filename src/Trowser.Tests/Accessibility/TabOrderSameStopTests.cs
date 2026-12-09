using Trowser.Accessibility;
using Xunit;

namespace Trowser.Tests.Accessibility;

public class TabOrderSameStopTests
{
    [Fact]
    public void SameStop_matches_when_only_signature_differs_by_position()
    {
        var forward = Step("main > a", "main > a@390,456", label: "", y: 450);
        var backward = Step("main > a", "main > a@390,285", label: "", y: 280);

        Assert.True(TabOrderChecker.SameStop(backward, forward));
    }

    [Fact]
    public void SameStop_matches_identical_signatures()
    {
        var a = Step("body > a", "body > a@10,20", "Go", 8);
        var b = Step("body > a", "body > a@10,20", "Go", 8);

        Assert.True(TabOrderChecker.SameStop(a, b));
    }

    [Fact]
    public void SameStop_matches_by_selector_when_forward_had_ref_but_backward_does_not()
    {
        var forward = Step("main > a", "main > a@390,456", label: "", refValue: 15);
        var backward = Step("main > a", "main > a@390,285", label: "", refValue: null);

        Assert.True(TabOrderChecker.SameStop(backward, forward));
    }

    [Fact]
    public void SameStop_matches_by_label_when_selector_unavailable()
    {
        var actual = new TabOrderStep { Signature = "x@1,1", Selector = "", Label = "Checkout" };
        var expected = new TabOrderStep { Signature = "y@2,2", Selector = "", Label = "Checkout" };

        Assert.True(TabOrderChecker.SameStop(actual, expected));
    }

    [Fact]
    public void SameStop_does_not_match_different_selectors_with_same_label()
    {
        var actual = Step("article:nth-of-type(1) > a", "article:nth-of-type(1) > a@1,1", "Read more", 1);
        var expected = Step("article:nth-of-type(2) > a", "article:nth-of-type(2) > a@2,2", "Read more", 2);

        Assert.False(TabOrderChecker.SameStop(actual, expected));
    }

    private static TabOrderStep Step(string selector, string signature, string label, int? refValue = null, double y = 0) =>
        new()
        {
            Selector = selector,
            Signature = signature,
            Label = label,
            Ref = refValue,
            Y = y
        };
}