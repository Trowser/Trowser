// Functional: layout audit false-positive guard — common intentional patterns must not be reported.

await ResetBrowserState();

var html = MinimalHtml("Layout FP",
    @"<style>
        body { margin: 0; font: 16px/1.4 sans-serif; }
        header { position: sticky; top: 0; background: #fff; height: 48px; z-index: 10; }
        main { padding: 16px; }
        .thumb { width: 48px; height: 48px; overflow: hidden; }
        .thumb img { width: 120px; height: 120px; }
        .acc-panel { max-height: 0; overflow: hidden; transition: none; }
        .lh1 { line-height: 1; font-size: 24px; }
        .box { width: 100px; height: 28px; overflow: hidden; }
        .ell { width: 90px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .sr-only { position: absolute; width: 1px; height: 1px; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; }
        .skip { position: absolute; left: -9999px; top: 0; }
        .skip:focus { left: 8px; }
        .track { position: relative; width: 300px; overflow: hidden; }
        .items { display: flex; }
        .items a { flex: 0 0 140px; display: block; padding: 8px 0; }
        .next { position: absolute; right: 0; top: 0; height: 100%; background: #eee; }
        .combo { position: relative; width: 240px; }
        .toggle { position: absolute; inset: 0; background: transparent; border: 0; padding: 0; }
        #combo-in { position: relative; width: 200px; }
        .scroller { max-width: 100%; overflow-x: auto; }
        .scroller table { width: 900px; }
        main { min-height: 100vh; box-sizing: border-box; position: relative; }
        .last { position: absolute; bottom: 4px; left: 16px; }
        #cookie-banner { position: fixed; left: 0; right: 0; bottom: 0; height: 72px; background: #222; color: #fff; z-index: 20; }
      </style>
      <a class=""skip"" href=""#main"">Skip to content</a>
      <header>Sticky nav</header>
      <main id=""main"">
        <h1>Clean layout page</h1>
        <div class=""thumb""><img src=""/t.png"" alt=""icon""></div>
        <button aria-expanded=""false"">Section</button>
        <div class=""acc-panel""><p>Collapsed accordion body</p></div>
        <div class=""box""><h2 class=""lh1"">Tight heading</h2></div>
        <div class=""ell"" title=""A deliberately truncated name"">A deliberately truncated name</div>
        <button>Search<span class=""sr-only""> the whole site</span></button>
        <div class=""track"">
          <div class=""items""><a href=""#1"">Item one</a><a href=""#2"">Item two</a><a href=""#3"">Item three</a><a href=""#4"">Item four</a><a href=""#5"">Item five</a></div>
          <button class=""next"" aria-label=""Next"">&gt;</button>
        </div>
        <div class=""combo""><button class=""toggle"" tabindex=""-1"" aria-label=""Open""></button><input id=""combo-in"" aria-label=""City""></div>
        <div class=""scroller""><table><tr><td>Wide table in its own scroll container</td></tr></table></div>
        <p>Visible body copy with enough room.</p>
        <a class=""last"" href=""#end"">Last link under the cookie bar</a>
        <p><a id=""under-cmp"" href=""#buy"">Link under CMP panel</a></p>
        <shadow-cmp></shadow-cmp>
        <motion-decoys></motion-decoys>
        <div class=""hdr-mock"" style=""position:relative;width:220px;height:44px;margin:12px 0"">
          <button type=""button"" id=""icon-login"" style=""width:44px;height:44px;background:#48f;border:0"" aria-label=""Log in"">
            <span style=""position:absolute;width:0;height:0;overflow:hidden"">Log in</span>
          </button>
          <span style=""position:absolute;left:52px;top:12px;line-height:20px"">English (US)</span>
        </div>
      </main>
      <div id=""cookie-banner"">We use cookies. <button>Accept all</button></div>
      <script>
        (function () {
          var cmp = 'shadow-cmp';
          if (!customElements.get(cmp)) {
            customElements.define(cmp, class extends HTMLElement {
              connectedCallback() {
                if (this.shadowRoot) return;
                var sr = this.attachShadow({ mode: 'open' });
                sr.innerHTML = '<section class=""banner panel"" style=""position:fixed;left:16px;right:16px;bottom:88px;background:#fff;border:2px solid #005;border-radius:8px;padding:12px;z-index:25;box-shadow:0 4px 12px rgba(0,0,0,.2)"">' +
                  '<p class=""ccm-text"">You are in control of your own cookies on this site.</p>' +
                  '<button type=""button"">Accept</button> <button type=""button"">Reject</button></section>';
              }
            });
          }
          var tag = 'motion-decoys';
          if (customElements.get(tag)) return;
          customElements.define(tag, class extends HTMLElement {
            connectedCallback() {
              if (this.shadowRoot) return;
              var sr = this.attachShadow({ mode: 'open' });
              sr.innerHTML = '<div style=""padding:8px""><a href=""#scroll1"" id=""shadow-scroll"" style=""display:inline-block;padding:8px 16px;background:#48f;color:#000"">Scroll one</a></div>';
            }
          });
        })();
      </script>");
ClearMocks();
SetupPage(FixtureUrl("/layout-fp"), html, HtmlHeaders());
MockResponse("*/t.png", statusCode: 200, body: "x",
    headers: new Dictionary<string, string> { ["Content-Type"] = "image/png" });
await Navigate(FixtureUrl("/layout-fp"));
await WaitForIdle();

Assert.Equal("sticky", await ExecuteJs("getComputedStyle(document.querySelector('header')).position"),
    "Fixture styles applied (no CSP blocking the inline style)");

var beforeVp = ViewportOverride;
var layout = await CheckLayout(new LayoutOptions { Passes = ["current", "SmallPhone", "zoom", "spacing"] });
Log(layout.Format(includeDetails: true));
var medPlus = layout.Findings.Where(f => f.Severity >= LayoutSeverity.Medium).ToList();
foreach (var f in medPlus)
    Log($"  UNEXPECTED [{f.Severity}] {f.Kind}: {f.Description}");
Assert.True(layout.Passes.All(p => p.Status == "ok"), "All passes completed");
Assert.True(layout.ControlsTested > 0, "Controls were hit-tested");
Assert.True(medPlus.Count == 0,
    $"False-positive fixture should have zero Medium+ layout findings, got {medPlus.Count}");
Assert.False(layout.Findings.Any(f => f.Severity >= LayoutSeverity.High &&
    (f.Kind == LayoutFindingKind.ClickBlocked || f.Kind == LayoutFindingKind.Covered) &&
    (f.Selector.Contains("shadow-scroll", StringComparison.Ordinal) || (f.Text?.Contains("Scroll one", StringComparison.Ordinal) ?? false))),
    "Controls inside an open shadow root must not look blocked by their own host");
Assert.False(layout.Findings.Any(f => f.Kind == LayoutFindingKind.Collision &&
    ((f.Text?.Contains("Log in", StringComparison.OrdinalIgnoreCase) ?? false) ||
     (f.Description?.Contains("English", StringComparison.OrdinalIgnoreCase) ?? false))),
    "Clipped or sr-only labels must not collide with visible text on screen");
Assert.True(layout.Findings.Any(f => f.Kind == LayoutFindingKind.Overlay && f.Severity == LayoutSeverity.Info),
    "Small cookie bar reported once as a consent banner (Info), not as covered controls");
Assert.False(layout.Findings.Any(f => f.Severity >= LayoutSeverity.Medium &&
    (f.Kind == LayoutFindingKind.Covered || f.Kind == LayoutFindingKind.ClickBlocked) &&
    f.Selector.Contains("under-cmp", StringComparison.Ordinal)),
    "Shadow CMP panel must not report the link underneath as Covered/ClickBlocked");
Assert.Equal(beforeVp, ViewportOverride, "Viewport restored after the audit");
