// Functional: layout audit finds each kind of planted layout defect, in the pass that causes it.

await ResetBrowserState();

var html = MinimalHtml("Layout positive",
    @"<style>
        body { margin: 8px; font: 16px/1.4 sans-serif; }
        .clip { width: 72px; overflow: hidden; white-space: nowrap; border: 1px solid #ccc; }
        .wrap { position: relative; display: inline-block; margin: 4px 0; }
        .shield { position: absolute; inset: 0; }
        .cover { position: absolute; inset: 0; background: #fafafa; }
        .pair { position: relative; height: 30px; }
        .pair span { position: absolute; top: 0; }
        #lab-b { left: 30px; }
        #mobile-wide { width: 600px; height: 8px; background: #ddd; }
        #offscreen { position: absolute; left: -999px; top: 0; }
        #tight { width: 260px; height: 24px; overflow: hidden; line-height: 22px; }
        #nav-shrink { display: flex; flex-wrap: wrap; width: 100%; height: 22px; overflow: hidden; gap: 4px; }
        #nav-shrink a { white-space: nowrap; }
        @media (min-width: 500px) {
          #nav-shrink { height: auto; overflow: visible; flex-wrap: nowrap; }
        }
        #shadow-host { display: block; width: 200px; margin: 8px 0; }
      </style>
      <h1>Layout positive</h1>
      <div class=""clip"" id=""cut-label"">Extra long product title text</div>
      <div class=""wrap""><button id=""shielded"">Buy now</button><div class=""shield""></div></div>
      <div class=""wrap""><button id=""covered"">Pay</button><div class=""cover""></div></div>
      <div class=""pair""><span id=""lab-a"">Overlapping label one</span><span id=""lab-b"">Second label</span></div>
      <div id=""mobile-wide""></div>
      <a id=""offscreen"" href=""#x"">Hidden account link</a>
      <div id=""tight"">Fits at normal size only</div>
      <nav id=""nav-shrink"">
        <a href=""#n1"">Nav item one</a><a href=""#n2"">Nav item two</a><a href=""#n3"">Nav item three</a>
        <a href=""#n4"">Nav item four</a><a href=""#n5"">Nav item five</a><a href=""#n6"" id=""nav-six"">Nav item six</a>
      </nav>
      <div id=""shadow-host""></div>
      <script>
        (function () {
          var h = document.getElementById('shadow-host');
          var sr = h.attachShadow({ mode: 'open' });
          sr.innerHTML = '<div style=""height:20px;overflow:hidden;line-height:1.3;font:14px sans-serif""><span id=""shadow-cut"">Shadow line one. Shadow line two. Shadow line three.</span></div>';
        })();
      </script>",
    @"<meta name=""viewport"" content=""width=device-width, maximum-scale=1"">");
ClearMocks();
SetupPage(FixtureUrl("/layout-pos"), html, HtmlHeaders());
await Navigate(FixtureUrl("/layout-pos"));
await WaitForIdle();

var beforeVp = ViewportOverride;
var layout = await CheckLayout(new LayoutOptions { Passes = ["current", "SmallPhone", "textOnly"] });
Log(layout.Format(includeDetails: true));

LayoutFinding? Find(LayoutFindingKind kind, string selector) =>
    layout.Findings.FirstOrDefault(f => f.Kind == kind &&
        (f.Selector.Contains(selector) || f.Examples.Any(e => e.Contains(selector))));

Assert.True(layout.Passes.All(p => p.Status == "ok"), "All three passes completed");
Assert.True(Find(LayoutFindingKind.Clipped, "#cut-label") is { PresentAtCurrent: true }, "Clipped label found at the current size");
Assert.True(Find(LayoutFindingKind.ClickBlocked, "#shielded") is { Severity: LayoutSeverity.High }, "Button under an invisible layer is High");
Assert.True(Find(LayoutFindingKind.Covered, "#covered") is { Severity: LayoutSeverity.High }, "Button under an opaque layer is High");
Assert.True(Find(LayoutFindingKind.Collision, "#lab-") != null, "Overlapping labels found");
Assert.True(Find(LayoutFindingKind.HiddenFocusable, "#offscreen") != null, "Off-screen focusable link found");
Assert.True(layout.Findings.Any(f => f.Kind == LayoutFindingKind.ZoomBlocked), "maximum-scale=1 found");

var wide = Find(LayoutFindingKind.Sideways, "#mobile-wide");
Assert.True(wide != null && wide.Passes.Contains("SmallPhone") && !wide.PresentAtCurrent,
    "600px block scrolls sideways on a phone only");
var tight = Find(LayoutFindingKind.Clipped, "#tight");
Assert.True(tight != null && tight.Passes.SequenceEqual(["textOnly"]) && tight.Wcag.Contains("1.4.4"),
    "Fixed-height box clips only at 200% text (WCAG 1.4.4)");

var navLost = layout.Findings.FirstOrDefault(f => f.Kind == LayoutFindingKind.Lost &&
    f.Passes.Contains("SmallPhone") && !f.PresentAtCurrent &&
    (f.Related?.Contains("nav-shrink", StringComparison.Ordinal) == true ||
     f.Examples.Any(e => e.Contains("Nav item six", StringComparison.OrdinalIgnoreCase))));
Assert.True(navLost != null, "Nav links that vanish on a narrow viewport are Lost vs the baseline");
var shadowClip = layout.Findings.FirstOrDefault(f =>
    (f.Kind == LayoutFindingKind.Clipped || f.Kind == LayoutFindingKind.Lost) &&
    (f.Selector.Contains("shadow-cut") || f.Text.Contains("Shadow line", StringComparison.Ordinal)));
Assert.True(shadowClip != null && shadowClip.PresentAtCurrent,
    "Text clipped inside an open shadow root is reported");

Assert.Equal(beforeVp, ViewportOverride, "Viewport restored after the audit");
