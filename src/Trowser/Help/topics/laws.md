---
id: laws
title: Laws and proposals
chapter: Dialogs
order: 120
related: [shadow-findings, settings, safety-modes, script-console, quicktests]
---
### Why it is useful

A Law is a rule your application should always keep: "the cart total is the sum of its lines", "an order never comes back with a 500", "Add to cart adds exactly one". You write the rule once, and Trowser checks it everywhere while you test, not only where you remembered to look. It is property-based testing for everyday testing: you state the property, Trowser finds the counterexample.

### Three kinds of Law

**Page Laws** look at the page. Shadow checks them after every page you visit.

```csharp
Law("Cart adds up")
    .OnPage("/cart*")
    .Expect(p => Must.ApproxEqual(p.Money(".total"), p.Amounts(".line .price")));
```

**Traffic Laws** look at responses and console messages as they arrive.

```csharp
Law("Orders never fail")
    .OnResponse("POST /api/orders*")
    .Forbid(r => r.Status >= 500);
```

**Transition Laws** compare the page before (`b`) and after (`a`) something happens. That can be a reload, back and forward, a smaller viewport, a short offline spell, a double click on a submit button, or one of your own actions.

```csharp
Law("Add to cart adds exactly one")
    .OnPage("/product/*")
    .After(LawAction.Click("#add-to-cart"))
    .Expect((b, a) => Must.Equal(a.Number(".badge"), b.Number(".badge") + 1));
```

When *you* click **Add to cart**, Shadow checks the badge went up by one. You don't run anything; you just test as usual. To switch this off, use *Settings → Shadow*, or `.Passive(false)` on one Law.

### How to use it

- **Laws chip** in the status bar shows how your Laws are doing: holding, broken, and never exercised. Click it to open this tab.
- **Laws** tab:
  - Tick the Law files to use in this session; unticking a file skips all of its Laws on every site.
  - Each Law shows its state (*holding*, *violated*, *intermittent*, *never exercised* and why, *muted*) and the pages where it was checked, so you can see whether your Laws really looked at checkout.
  - **Check now** runs the page Laws on the current page.
  - **Check transitions** performs each transition and action Law on the current page and returns to it afterwards.
  - **Explore…** starts a short random walk on the current site: clicks, fills, reloads and back steps, with your Laws checked after every step. When a Law breaks, Trowser shrinks the steps to the shortest list that still breaks it and saves a repro script in the *Laws\repro* folder. Explore prints a seed; the same seed replays the same choices. It stays signed in as you (login and logout links are skipped) and leaves form submit buttons alone unless the [safety mode](#safety-modes) is *active*.
  - A broken Law opens into a card with the evidence, **Copy bug report**, the repro script if Explore made one, **Edit Law** and **Mute**.
- **Declare as Law** (right-click an element on the page) lets you pick what should hold for it: always visible, a number that is never negative or stays in a range, a format, stays the same after reload, or goes up by one when you click a button. The C# goes to the [Script Console](#script-console), where you can try it and then save it.
- **Proposals** tab — rules Trowser suggests from what it has seen: the fields an API response always has, prices and quantities that are never negative, fixed sets of values, formats such as email or ISO dates, table columns that are never empty, a page value that matches the API, and totals that add up. Facts that only describe your test data (a field that always had the same value, a list that happened never to be empty) are left out. The best ones are at the top. **Accept**, **Accept as Low**, **Edit**, **Refine**, **Reject**, or **Never similar** (stops proposals of that kind for that field). Proposals are kept between sessions and withdrawn when Trowser later sees a counterexample. At most 12 wait per site at a time, and at most 3 of one kind, so you see the best ones rather than all of them. Server errors and console errors are Shadow's job, so they are not proposed. **Clear All** (top of the dialog, on this tab) empties the list without rejecting anything: earlier rejections stay, and cleared rules may come back after new traffic. This needs *Laws mining* in [Experimental](#experimental).
- While mining, the AI Assistant may ask about the best new proposal with a short card (one at a time, at most five per session). Turn the cards off under *Laws mining* in [Experimental](#experimental).
- **Laws report** — every Law with where it held, where it broke, and why it never ran. It is part of the journal and session reports, and scripts can write it as JUnit for CI: `Trowser.exe --run flow.csx --junit laws.xml`. A script that ends with `await AssertLaws(allLoaded: true);` exits with code 1 when a Law broke, so you can record a flow once and let your Laws be the assertions.
- Write your own Laws as `.csx` files in the UserScripts *Laws* folder. Start from `ExampleLaw.csx`. It shows money in any common format (`p.Money`), every row (`p.Every`), the page compared with the API (`p.Response`), values remembered across pages (`p.Session`), and transition Laws.
- A failure that later holds again stays under Findings, marked *Intermittent*. Edit the Law or dismiss the finding to clear it.
- What Laws remember across pages (`p.Session`) lasts until you restart Trowser, edit the Law file, or start an Explore run.