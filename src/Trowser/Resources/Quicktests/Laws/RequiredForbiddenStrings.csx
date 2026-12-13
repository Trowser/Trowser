// @title Required / forbidden strings (Law template)
// @shadow light
// @effects none
// @see Capability/RequiredForbiddenStrings.csx

// "exception" alone matched words like "exceptional"; keep entries specific to error UIs.
var forbidden = new[] { "unknown error", "unhandled exception", "something went wrong" };
// Edit: strings your app must always show (empty = skip the required-strings Law).
var required = Array.Empty<string>();

Law("No forbidden strings on page")
    .OnPage("*")
    .Expect(p => forbidden.All(f => Must.NotContains(p.Text("body"), f)))
    .Severity(Severity.Low)
    .Tags("generic");

if (required.Length > 0)
{
    Law("Required strings present")
        .OnPage("*")
        .Expect(p => required.All(r => Must.Contains(p.Text("body"), r)));
}
