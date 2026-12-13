// Functional: Laws v2 — number formats, Must evidence, Every rows, page-vs-API, values that must not change.
// Each case has a clean twin that must pass, so a broken oracle cannot hide behind a failing Law.

await ResetBrowserState();
ResetLawMemory();

Law("Cart adds up")
    .OnPage("/laws-v2/cart*")
    .Expect("total = sum of lines", p => Must.ApproxEqual(p.Money("#total"), p.Amounts(".line .sum")))
    .Expect("every line is qty × price", p => p.Every(".line", row =>
        Must.ApproxEqual(row.Money(".sum"), row.Number(".qty") * row.Money(".price"))));

Law("Cart page shows the API total")
    .OnPage("/laws-v2/api*")
    .When(p => p.HasResponse("GET /api/laws-v2-cart*"))
    .Expect(p => Must.ApproxEqual(p.Money("#total"), p.Response("GET /api/laws-v2-cart*").Json.Number("total")));

Law("Signed-in user stays the same")
    .OnPage("/laws-v2/user*")
    .Expect(p => p.Session.Same("user", p.Text("#user")));

string Cart(string total, string secondSum) => MinimalHtml("Cart", $@"
    <div class=""line""><span class=""qty"">2</span> × <span class=""price"">1 000,00 kr</span> = <span class=""sum"">2 000,00 kr</span></div>
    <div class=""line""><span class=""qty"">1</span> × <span class=""price"">234,50 kr</span> = <span class=""sum"">{secondSum}</span></div>
    <p>Total: <b id=""total"">{total}</b></p>");

async Task<LawCheckResult> Check(string law)
{
    var summary = await CheckLaws(law, report: true);
    return summary.Results.Single(r => r.Name == law);
}

Assert.Section("Cart arithmetic with Swedish number format");
SetupPage(FixtureUrl("/laws-v2/cart-ok"), Cart("2 234,50 kr", "234,50 kr"), SecureHeaders());
await Navigate(FixtureUrl("/laws-v2/cart-ok"));
await WaitForIdle();
Assert.Equal("Pass", (await Check("Cart adds up")).Verdict.ToString(), "Clean cart holds");

SetupPage(FixtureUrl("/laws-v2/cart-bad"), Cart("2 334,50 kr", "334,50 kr"), SecureHeaders());
await Navigate(FixtureUrl("/laws-v2/cart-bad"));
await WaitForIdle();
var cart = await Check("Cart adds up");
Assert.Equal("Fail", cart.Verdict.ToString(), "Broken cart violates the Law");
Assert.Contains("every line is qty", cart.Message ?? "", "Row check named in message");
Assert.Contains("element 2 of 2", cart.Evidence ?? "", "Evidence points at the broken row");
Assert.Contains("234.5", cart.Evidence ?? "", "Evidence shows the parsed amount");

Assert.Section("Page vs API");
string ApiPage(string shown) => MinimalHtml("Api", $@"
    <p>Total: <b id=""total"">{shown}</b></p>
    <script>setTimeout(function() {{ fetch('/api/laws-v2-cart').then(function(r){{ return r.json(); }}); }}, 200);</script>");
void CartApi() => SetupApi("*/api/laws-v2-cart*", statusCode: 200, body: "{\"total\":42.5}"); // SetupPage clears mocks

SetupPage(FixtureUrl("/laws-v2/api-ok"), ApiPage("$42.50"), ScriptableHeaders());
CartApi();
await Navigate(FixtureUrl("/laws-v2/api-ok"));
await WaitForRequest("/api/laws-v2-cart", 5000);
await WaitForIdle();
Assert.Equal("Pass", (await Check("Cart page shows the API total")).Verdict.ToString(), "Page shows API total");

SetupPage(FixtureUrl("/laws-v2/api-bad"), ApiPage("$40.00"), ScriptableHeaders());
CartApi();
await Navigate(FixtureUrl("/laws-v2/api-bad"));
await WaitForRequest("/api/laws-v2-cart", 5000);
await WaitForIdle();
var api = await Check("Cart page shows the API total");
Assert.Equal("Fail", api.Verdict.ToString(), "Page and API disagree");
Assert.Contains("42.5", api.Evidence ?? "", "Evidence quotes the API value");

Assert.Section("A value that must not change across pages");
foreach (var (path, user) in new[] { ("/laws-v2/user-a", "alice"), ("/laws-v2/user-b", "alice") })
{
    SetupPage(FixtureUrl(path), MinimalHtml("User", $"<span id=\"user\">{user}</span>"), SecureHeaders());
    await Navigate(FixtureUrl(path));
    await WaitForIdle();
    Assert.Equal("Pass", (await Check("Signed-in user stays the same")).Verdict.ToString(), $"Same user on {path}");
}

SetupPage(FixtureUrl("/laws-v2/user-c"), MinimalHtml("User", "<span id=\"user\">bob</span>"), SecureHeaders());
await Navigate(FixtureUrl("/laws-v2/user-c"));
await WaitForIdle();
var user = await Check("Signed-in user stays the same");
Assert.Equal("Fail", user.Verdict.ToString(), "User changed mid-session");
Assert.Contains("alice", user.Evidence ?? "", "Evidence shows the first value");

ResetLawMemory();
Assert.Equal("Pass", (await Check("Signed-in user stays the same")).Verdict.ToString(), "Fresh session after ResetLawMemory");

Log("Laws v2 regression OK");
