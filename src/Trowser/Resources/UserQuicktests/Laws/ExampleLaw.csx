// @title Example user Law
// @shadow light
// @effects none

// Copy and edit under Documents\Trowser Quicktests\Laws\ — files here reload on save.
// Laws are pure checks: they read page/response/console facts. Code in a Law never acts on the page;
// transition Laws (Across / After) name an action that Trowser performs or watches you perform.
// Uncomment and adapt the examples below to your app (Site() scopes every Law after it to a host).

Law("Example: page has a main heading")
    .OnPage("*")
    .When(p => p.Exists("body"))
    .Expect(p => p.Count("h1") >= 1)
    .Severity(Severity.Info);

// Site("shop.example.com", culture: "sv-SE");   // culture: how to read 1,234 vs 1.234 on this site
//
// // Business arithmetic: the cart total equals the sum of its line totals.
// // p.Money reads "$1,234.50", "1 234,50 kr", "1.234,50 €"; Must.* explains a failure in the finding.
// Law("Cart adds up")
//     .OnPage("/cart*")
//     .When(p => p.Count(".cart-line") > 0)
//     .Expect("total = sum of lines", p => Must.ApproxEqual(p.Money(".cart-total"), p.Amounts(".cart-line .line-total")))
//     .Expect("badge = number of lines", p => Must.Equal(p.Number(".cart-badge"), (double)p.Count(".cart-line")))
//     .Severity(Severity.High);
//
// // Every row: each line's total is quantity × unit price.
// Law("Line totals are qty × price")
//     .OnPage("/cart*")
//     .Expect(p => p.Every(".cart-line", row =>
//         Must.ApproxEqual(row.Money(".line-total"), row.Number(".qty") * row.Money(".unit-price"))));
//
// // Page vs API: what the page shows matches what the server said.
// Law("Cart page shows the API total")
//     .OnPage("/cart*")
//     .When(p => p.HasResponse("GET /api/cart*"))
//     .Expect(p => Must.ApproxEqual(p.Money(".cart-total"), p.Response("GET /api/cart*").Json.Number("total")));
//
// // Across pages: the signed-in user never silently changes during a session.
// Law("Signed-in user stays the same")
//     .OnPage("*")
//     .When(p => p.Exists("#user-name"))
//     .Expect(p => p.Session.Same("user", p.Text("#user-name")));
//
// // API contract: successful order responses carry an id and non-negative total.
// Law("Order API returns id and total")
//     .OnResponse("POST /api/orders*")
//     .When(r => r.Status >= 200 && r.Status < 300)
//     .Expect(r => r.Json.HasValue("id") && r.Json.Number("total") >= 0);
//
// // Array contract: every item in a list response has a price.
// Law("Product list items all have a price")
//     .OnResponse("GET /api/products*")
//     .When(r => r.Status == 200 && r.Json.IsValid)
//     .Expect(r => r.Json.Each("items", item => item.HasValue("price")));
//
// // Session cookies are hardened.
// Law("Session cookie is HttpOnly")
//     .OnResponse("*")
//     .When(r => r.Cookie("session") != null)
//     .Expect(r => Must.Contains(r.Header("Set-Cookie"), "HttpOnly"));
//
// // On-demand checks run on Shadow "Check now", after scripts, or on the serendipity timer.
// Law("Logged-in pages show the user menu")
//     .OnDemand()
//     .When(p => p.Exists("[data-logged-in]"))
//     .Expect(p => p.Visible("#user-menu"));
//
// // Transition: b = the page before, a = after. Reloading must not lose the cart.
// // Runs on "Check transitions", CheckTransitionLaws() and Explore — Trowser reloads for you.
// Law("Reload keeps the cart")
//     .OnPage("/cart*")
//     .Across(Transition.Reload)
//     .Expect((b, a) => Must.Equal(b.Count(".cart-line"), a.Count(".cart-line")));
//
// // Action: checked every time YOU click Add to cart (and by Explore when it clicks it).
// Law("Add to cart adds exactly one")
//     .OnPage("/product/*")
//     .After(LawAction.Click("[data-test=add-to-cart]"))
//     .Expect((b, a) => Must.Equal(a.Number(".cart-badge"), b.Number(".cart-badge") + 1));
//
// // A double click on Save must not create two orders. Changes data: runs only at safety mode "active".
// Law("Double submit creates one order")
//     .OnPage("/checkout*")
//     .Across(Transition.DoubleSubmit("#place-order"))
//     .Expect((b, a) => Must.Equal(a.Count(".order-row"), b.Count(".order-row") + 1));

await CheckLaws();