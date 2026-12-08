// Trowser layout audit: page-side measurement library.
// Injected by LayoutPage. Defines window.__trowserLayout for the duration of one audit run;
// LayoutPage.EndAsync removes it. Returns raw facts; severity and wording are decided in C# (LayoutRules).
(function () {
  'use strict';
  var VERSION = 3;
  // Keep an instance only while a run is in progress (it holds the stress undo list).
  if (window.__trowserLayout && window.__trowserLayout.version === VERSION && window.__trowserLayout.state) return 'OK';

  var SVG_NS = 'http://www.w3.org/2000/svg';
  var SKIP_TEXT = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1, TEXTAREA: 1, OPTION: 1, OPTGROUP: 1, SELECT: 1, TITLE: 1, IFRAME: 1, OBJECT: 1, CANVAS: 1, VIDEO: 1, AUDIO: 1, SUP: 1, SUB: 1, RT: 1, RP: 1 };
  var NO_STYLE = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1, LINK: 1, META: 1, BR: 1, WBR: 1 };
  var PSEUDO_SKIP = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1, TEXTAREA: 1, OPTION: 1, OPTGROUP: 1, SELECT: 1, TITLE: 1 };
  var CONTROL_SEL = 'a[href],button,input:not([type=hidden]),select,textarea,summary,' +
    '[role=button],[role=link],[role=checkbox],[role=radio],[role=switch],[role=tab],[role=menuitem],[role=option],[role=combobox]';
  var FOCUSABLE_SEL = 'a[href],button,input:not([type=hidden]),select,textarea,summary,[tabindex]';
  var ICON_FONT_RX = /material.?icons|material.?symbols|font.?awesome|\bfa-|icomoon|glyphicon|ionicons|feather|bootstrap-icons|remixicon|dashicons|fontello|icofont|line.?awesome|themify|simple-line-icons|eleganticons|eicons|codicon|octicon/i;
  var PUA_RX = /^[\s\uE000-\uF8FF]+$/;
  var TRACK_RX = /carousel|slider|slick|swiper|splide|glide|flickity|embla|marquee|ticker|slideshow|owl-|keen-slider|tns-|siema|scroller|logos?-?wall|infinite/i;
  var CONSENT_RX = /cookie|consent|gdpr|ccpa|samtyck|kakor|datenschutz|onetrust|cookiebot|didomi|usercentrics|sp_message|truste|\bcmp\b|privacy (settings|choices|preferences)|cookies? on (this|our|the) site/i;
  var CONSENT_PANEL_RX = /banner\.panel|cookie-consent|ikea-cookie|ccm-|cmpdialog|truste|onetrust|cookiebot|didomi|usercentrics|sp_message|cmp-/i;
  var CONSENT_SRC_RX = /sourcepoint|privacy-mgmt|onetrust|cookielaw|cookiebot|didomi|usercentrics|trustarc|quantcast|consensu|\/cmp|consent/i;
  var DISCLOSURE_RX = /more|less|expand|show|read|all|visa|mer|läs|weiter|mehr|plus|lire|ver|meer/i;
  var ALERT_CLASS_RX = /(^|[\s_-])(error|alert|invalid|danger)([\s_-]|$)/i;
  var MARK_OPEN = '[\u01A4\u00E0';
  var MAX_TEXT_NODES = 8000, MAX_CONTROLS = 3000, MAX_ISSUES = 400, MAX_RETRIES = 40, MAX_FOCUS_PROBES = 30;

  var L = { version: VERSION, state: null };

  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  // requestAnimationFrame does not fire in a hidden WebView; never wait on it alone.
  function frame() { return Promise.race([new Promise(function (r) { requestAnimationFrame(function () { r(); }); }), sleep(60)]); }
  function scrollToInstant(x, y) { window.scrollTo({ left: x, top: y, behavior: 'instant' }); }

  // Open shadow roots are walked; closed roots cannot be read from the light DOM.
  function eachRoot(root, fn) {
    if (!root) return;
    fn(root);
    try {
      var els = root.querySelectorAll('*');
      for (var i = 0; i < els.length; i++) {
        var sr = els[i].shadowRoot;
        if (sr) eachRoot(sr, fn);
      }
    } catch (e) { }
  }
  function queryDeep(sel, root) {
    root = root || document.body;
    var out = [];
    eachRoot(root, function (r) {
      try { r.querySelectorAll(sel).forEach(function (e) { out.push(e); }); } catch (e2) { }
    });
    return out;
  }
  function forEachTextNode(root, cb) {
    var n = 0;
    eachRoot(root, function (r) {
      var tw = document.createTreeWalker(r, NodeFilter.SHOW_TEXT, {
        acceptNode: function (node) { return node.nodeValue && /\S/.test(node.nodeValue) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT; }
      });
      for (var tn = tw.nextNode(); tn; tn = tw.nextNode()) {
        n++;
        if (cb(tn) === false) return;
      }
    });
    return n;
  }
  function noteShadowRoots(C) {
    var open = 0;
    eachRoot(document.body, function (r) { if (r.host) open++; });
    if (open) C.warnings.push(open + ' open shadow root(s) are included in this audit; closed shadow roots cannot be inspected.');
  }
  // scrollIntoView also scrolls inner containers and an overflow:hidden body; remember them so they can be put back.
  function centre(el, saved) {
    for (var a = el.parentElement; a && a !== document.documentElement; a = a.parentElement)
      if (!saved.has(a) && (a.scrollTop || a.scrollLeft || a.scrollHeight > a.clientHeight || a.scrollWidth > a.clientWidth)) saved.set(a, [a.scrollLeft, a.scrollTop]);
    el.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
  }
  function clean(s, n) { s = (s || '').replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '\u2026' : s; }

  // ---------- per-measure context with style / clip caches ----------

  function newCtx() {
    return { st: new Map(), vis: new Map(), vh: new Map(), clipC: new Map(), clipB: new Map(), fixedRoot: new Map(), chrome: new Map(), animated: null, issues: [], warnings: [] };
  }
  function resetGeometry(C) { C.vh = new Map(); C.clipC = new Map(); C.clipB = new Map(); }
  function cs(C, el) { var s = C.st.get(el); if (!s) { s = getComputedStyle(el); C.st.set(el, s); } return s; }

  function nid(node) {
    var S = L.state, id = S.ids.get(node);
    if (!id) { id = S.next++; S.ids.set(node, id); S.byId.set(id, new WeakRef(node)); }
    return id;
  }
  function deref(id) { var w = L.state && L.state.byId.get(id); return w ? w.deref() : null; }

  function rendered(C, el) {
    var v = C.vis.get(el);
    if (v !== undefined) return v;
    if (el.checkVisibility) v = el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true });
    else { var s = cs(C, el); v = s.display !== 'none' && s.visibility !== 'hidden' && parseFloat(s.opacity) > 0; }
    if (v && el.closest('[aria-hidden="true"],[inert]')) v = false;
    C.vis.set(el, v);
    return v;
  }

  function fixedRoot(C, el) {
    if (C.fixedRoot.has(el)) return C.fixedRoot.get(el);
    var res = null;
    var p = el.parentElement;
    if (cs(C, el).position === 'fixed') res = (p && fixedRoot(C, p)) || el;
    else if (p && p !== document.documentElement) res = fixedRoot(C, p);
    C.fixedRoot.set(el, res);
    return res;
  }

  function offscreen(C, el, r) {
    if (fixedRoot(C, el)) return r.right <= 0 || r.bottom <= 0 || r.left >= innerWidth || r.top >= innerHeight;
    var left = r.left + scrollX, right = r.right + scrollX, top = r.top + scrollY, bottom = r.bottom + scrollY;
    return right <= C.page.minX || bottom <= 0 || left >= C.page.reachW || top >= C.page.reachH + 1;
  }

  // Screen-reader-only and off-screen patterns. Off-screen is judged on the element's own box;
  // ancestors hide it only by clipping it away (a zero-size wrapper with visible overflow does not).
  function vhidden(C, el) {
    var v = C.vh.get(el);
    if (v !== undefined) return v;
    var r = el.getBoundingClientRect();
    v = clippedAway(C, el, r) || ((r.width > 0 || r.height > 0) && offscreen(C, el, r));
    for (var p = layoutParent(el); !v && p && p !== document.body && p !== document.documentElement; p = layoutParent(p)) {
      if (clippedAway(C, p, p.getBoundingClientRect())) v = true;
    }
    C.vh.set(el, v);
    return v;
  }
  function clippedAway(C, el, r) {
    var s = cs(C, el);
    if (s.position === 'absolute' || s.position === 'fixed') {
      var clip = s.clip;
      if (clip && clip !== 'auto' && clip.indexOf('rect(') === 0) {
        var n = (clip.match(/-?[\d.]+/g) || []).map(parseFloat);
        if (n.length === 4 && (Math.abs(n[2] - n[0]) <= 1 || Math.abs(n[1] - n[3]) <= 1)) return true;
      }
    }
    if (/inset\(\s*(50|100)%/.test(s.clipPath || '')) return true;
    if (r.width <= 1.5 && r.height <= 1.5 && (s.overflow !== 'visible' || /^(INPUT|SELECT|TEXTAREA|BUTTON|IMG)$/.test(el.tagName))) return true;
    return false;
  }

  function isIconFont(C, el, text) {
    if (PUA_RX.test(text)) return true;
    return ICON_FONT_RX.test(cs(C, el).fontFamily || '') || ICON_FONT_RX.test(el.className && el.className.baseVal === undefined ? el.className : '');
  }

  function paints(C, el, opaqueOnly) {
    var s = cs(C, el);
    if (parseFloat(s.opacity) < 0.05) return false;
    var bg = s.backgroundColor, m = bg && bg.match(/rgba?\(([^)]+)\)/);
    var alpha = 1;
    if (m) { var parts = m[1].split(/[,\s/]+/).filter(Boolean); alpha = parts.length > 3 ? parseFloat(parts[3]) : 1; }
    else if (bg === 'transparent') alpha = 0;
    if (alpha >= (opaqueOnly ? 0.85 : 0.05)) return true;
    if (s.backgroundImage && s.backgroundImage !== 'none') return true;
    if (opaqueOnly) return /^(IMG|VIDEO|CANVAS|IFRAME|svg)$/.test(el.tagName);
    if (/^(IMG|VIDEO|CANVAS|IFRAME|svg|INPUT|SELECT|TEXTAREA|BUTTON)$/.test(el.tagName)) return true;
    if (parseFloat(s.borderTopWidth) > 0 && !/rgba\(0, 0, 0, 0\)|transparent/.test(s.borderTopColor)) return true;
    if (s.boxShadow && s.boxShadow !== 'none') return true;
    for (var c = el.firstChild; c; c = c.nextSibling) if (c.nodeType === 3 && c.nodeValue.trim()) return true;
    return false;
  }

  // ---------- selectors that survive reloads ----------

  function stableId(id) {
    if (!id || id.length > 64 || /^\d/.test(id) || /[:\s]/.test(id)) return false;
    if (/\d{3,}/.test(id) || /[0-9a-f]{8,}/i.test(id)) return false;
    if (/\d/.test(id) && /[a-z]/.test(id) && /[A-Z]/.test(id)) return false;
    if (/^(radix|headlessui|react-aria|mui|ember|ext-gen|yui_|j_id|rc_|downshift|aria-)/i.test(id) && /\d/.test(id)) return false;
    return true;
  }
  function stableClass(c) {
    if (!c || c.length > 40 || /^(css|sc|jsx|emotion|styled|svelte|astro|ng-|_)/i.test(c)) return false;
    if (/__[a-z0-9]{4,}$/i.test(c) || /[A-Z0-9]{5,}/.test(c)) return false;
    return !/\d/.test(c) || /^[a-z]+(-[a-z]+)*-\d{1,2}$/i.test(c);
  }
  function testAttr(el) {
    var names = ['data-testid', 'data-test', 'data-test-id', 'data-qa', 'data-cy'];
    for (var i = 0; i < names.length; i++) { var v = el.getAttribute(names[i]); if (v && v.length < 80) return '[' + names[i] + '="' + CSS.escape(v) + '"]'; }
    return null;
  }
  function segment(el, withNth) {
    var tag = el.tagName.toLowerCase();
    if (el.namespaceURI === SVG_NS) tag = '*|' + tag;
    var cls = typeof el.className === 'string' ? el.className.split(/\s+/).filter(stableClass).slice(0, 2) : [];
    var seg = tag + cls.map(function (c) { return '.' + CSS.escape(c); }).join('');
    if (withNth && el.parentElement) {
      var n = 1, same = 0;
      for (var s = el.parentElement.firstElementChild; s; s = s.nextElementSibling) {
        if (s === el) break;
        if (s.tagName === el.tagName) n++;
      }
      for (var t = el.parentElement.firstElementChild; t; t = t.nextElementSibling) if (t.tagName === el.tagName) same++;
      if (same > 1) seg += ':nth-of-type(' + n + ')';
    }
    return seg;
  }
  function unique(sel, el) { try { var m = document.querySelectorAll(sel); return m.length === 1 && m[0] === el; } catch (e) { return false; } }
  function selectorFor(el) {
    if (!el || el.nodeType !== 1) return '';
    if (el === document.body) return 'body';
    if (el === document.documentElement) return 'html';
    var ta = testAttr(el);
    if (ta && unique(ta, el)) return ta;
    if (el.id && stableId(el.id) && unique('#' + CSS.escape(el.id), el)) return '#' + CSS.escape(el.id);
    var label = el.getAttribute('aria-label');
    if (label && label.length < 60) {
      var ls = el.tagName.toLowerCase() + '[aria-label="' + CSS.escape(label) + '"]';
      if (unique(ls, el)) return ls;
    }
    var parts = [], cur = el;
    for (var depth = 0; cur && cur !== document.documentElement && depth < 10; depth++) {
      var anchor = null;
      if (cur !== el) {
        var cta = testAttr(cur);
        if (cta && unique(cta, cur)) anchor = cta;
        else if (cur.id && stableId(cur.id) && unique('#' + CSS.escape(cur.id), cur)) anchor = '#' + CSS.escape(cur.id);
      }
      if (anchor) { parts.unshift(anchor); break; }
      parts.unshift(segment(cur, true));
      var sel = parts.join(' > ');
      if (unique(sel, el)) return sel;
      cur = cur.parentElement;
    }
    return parts.join(' > ');
  }
  // Component template: same tag/class path without positions, used to group repeated cards.
  function templateFor(el) {
    var parts = [];
    for (var cur = el, d = 0; cur && cur !== document.body && d < 4; cur = cur.parentElement, d++) parts.unshift(segment(cur, false));
    return parts.join(' > ');
  }
  function labelFor(el) {
    var t = el.getAttribute && (el.getAttribute('aria-label') || '');
    if (!t && el.tagName === 'INPUT') t = el.value || el.placeholder || el.name || '';
    if (!t) {
      var saved = L.state && L.state.stress && L.state.stress.kind === 'pseudo' ? L.state.stress.originalText(el) : null;
      t = saved != null ? saved : (el.textContent || '');
    }
    if (!t && el.getAttribute) t = el.getAttribute('title') || el.getAttribute('alt') || '';
    return clean(t, 80);
  }
  function describe(el) {
    if (!el) return null;
    var s = getComputedStyle(el);
    return { id: nid(el), sel: selectorFor(el), tag: el.tagName.toLowerCase(), text: labelFor(el), position: s.position };
  }
  function subjectInfo(C, el) {
    var ref = L.state.refs.get(el);
    var role = el.getAttribute('role') || '';
    return {
      id: nid(el), sel: selectorFor(el), tpl: templateFor(el), tag: el.tagName.toLowerCase(), role: role,
      text: labelFor(el), control: el.matches(CONTROL_SEL), alert: isAlert(el), ref: ref == null ? null : ref
    };
  }
  function isAlert(el) {
    if (el.closest('[role=alert],[role=alertdialog],[aria-live=assertive]')) return true;
    var inv = el.closest('[aria-invalid=true]');
    if (inv) return true;
    for (var a = el, d = 0; a && d < 3; a = a.parentElement, d++) if (typeof a.className === 'string' && ALERT_CLASS_RX.test(a.className)) return true;
    return false;
  }
  function emit(C, issue) { if (C.issues.length < MAX_ISSUES) C.issues.push(issue); else C.truncated = true; }

  function layoutParent(el) {
    if (!el) return null;
    if (el.parentElement) return el.parentElement;
    var root = el.getRootNode();
    return root && root.host ? root.host : null;
  }
  function inComposedTree(ancestor, node) {
    if (!ancestor || !node) return false;
    for (var n = node; n; n = layoutParent(n))
      if (n === ancestor) return true;
    return false;
  }

  // ---------- clipping chain ----------

  function establishesFixedCB(s) {
    return s.transform !== 'none' || (s.translate && s.translate !== 'none') || (s.scale && s.scale !== 'none') || (s.rotate && s.rotate !== 'none') ||
      s.filter !== 'none' || s.perspective !== 'none' || /paint|layout|strict|content/.test(s.contain || '') ||
      /transform|filter|perspective/.test(s.willChange || '') || (s.backdropFilter && s.backdropFilter !== 'none') ||
      (s.containerType && s.containerType !== 'normal');
  }
  function establishesAbsCB(s) { return s.position !== 'static' || establishesFixedCB(s); }

  function clipInfo(C, el) {
    var s = cs(C, el);
    if (s.display === 'inline' || s.display === 'contents') return null;
    var ox = s.overflowX, oy = s.overflowY, paint = /paint|strict|content/.test(s.contain || '');
    var hx = ox === 'hidden' || ox === 'clip' || paint, hy = oy === 'hidden' || oy === 'clip' || paint;
    var sx = ox === 'auto' || ox === 'scroll', sy = oy === 'auto' || oy === 'scroll';
    if (!hx && !hy && !sx && !sy) return null;
    var r = el.getBoundingClientRect(), l = r.left + el.clientLeft, t = r.top + el.clientTop;
    return {
      el: el, hx: hx, hy: hy, sx: sx, sy: sy, l: l, t: t, r: l + el.clientWidth, b: t + el.clientHeight,
      ellipsis: s.textOverflow === 'ellipsis', clamp: !!(s.webkitLineClamp && s.webkitLineClamp !== 'none')
    };
  }
  // Clippers of an element's border box, following the containing-block chain so that
  // absolute/fixed descendants are not treated as clipped by non-positioned overflow ancestors.
  function boxClippers(C, el) {
    var m = C.clipB.get(el);
    if (m) return m;
    var pos = cs(C, el).position, a = layoutParent(el);
    if (pos === 'fixed') { while (a && !establishesFixedCB(cs(C, a))) a = layoutParent(a); }
    else if (pos === 'absolute') { while (a && a !== document.body && !establishesAbsCB(cs(C, a))) a = layoutParent(a); }
    m = a ? contentClippers(C, a) : [];
    C.clipB.set(el, m);
    return m;
  }
  function contentClippers(C, a) {
    var m = C.clipC.get(a);
    if (m) return m;
    if (a === document.documentElement) m = [];
    else {
      var own = (a === document.body && !C.page.bodyClips) ? null : clipInfo(C, a);
      var up = a === document.body ? [] : boxClippers(C, a);
      m = own ? [own].concat(up) : up;
    }
    C.clipC.set(a, m);
    return m;
  }
  // Page edges that no scroll position reaches, as a pseudo-clipper in viewport coordinates.
  function pageClipper(C, el) {
    if (fixedRoot(C, el)) return { el: null, viewport: true, hx: true, hy: true, l: 0, t: 0, r: innerWidth, b: innerHeight };
    var P = C.page;
    return { el: null, page: true, hx: true, hy: !P.locked, l: P.minX - scrollX, t: P.reachTop - scrollY, r: P.reachW - scrollX, b: P.reachH - scrollY };
  }

  // Classify one rectangle against hidden clippers (bug judgement) and all clippers (what is painted).
  function rectState(rect, clippers) {
    var w = rect.right - rect.left, h = rect.bottom - rect.top;
    // J: narrowed by every clipper. E: narrowed only by clippers that cut on purpose (ellipsis, line clamp)
    // or reachably (scroll containers); outer clippers judge only what those leave painted.
    var hl = rect.left, ht = rect.top, hr = rect.right, hb = rect.bottom;
    var el_ = hl, et = ht, er = hr, eb = hb, by = null, axis = null, scrolledAway = false;
    for (var i = 0; i < clippers.length; i++) {
      var c = clippers[i];
      if (c.hx || c.sx) {
        var nl = Math.max(hl, c.l), nr = Math.min(hr, c.r);
        if (c.hx && !c.ellipsis) { if (!by && (nr - nl) < (hr - hl) - 3) { by = c; axis = 'x'; } }
        else { el_ = Math.max(el_, c.l); er = Math.min(er, c.r); if (c.sx && nr - nl <= 0.5) scrolledAway = true; }
        hl = nl; hr = nr;
      }
      if (c.hy || c.sy) {
        var nt = Math.max(ht, c.t), nb = Math.min(hb, c.b);
        if (c.hy && !c.clamp) { if (!by && (nb - nt) < (hb - ht) - 2) { by = c; axis = 'y'; } }
        else { et = Math.max(et, c.t); eb = Math.min(eb, c.b); if (c.sy && nb - nt <= 0.5) scrolledAway = true; }
        ht = nt; hb = nb;
      }
    }
    var visW = Math.max(0, hr - hl), visH = Math.max(0, hb - ht);
    var ew = Math.max(0, er - el_), eh = Math.max(0, eb - et);
    var state;
    if (scrolledAway && !by) state = 'full';
    // A quarter of a line box or less is mostly the empty band above or below the glyphs: hidden, not sliced.
    else if (visW <= 0.5 || visH <= 0.5 || (eh > 0 && visH / eh <= 0.25)) state = 'none';
    else if (by && (ew - visW > 3 || (eh > 0 && visH / eh < 0.8))) state = 'partial';
    else state = 'full';
    var vl = hl, vt = ht, vr = hr, vb = hb;
    return {
      state: state, by: state === 'full' ? null : by, axis: state === 'full' ? null : axis,
      cut: axis === 'x' ? ew - visW : eh - visH, size: axis === 'x' ? w : h,
      vis: { l: Math.max(vl, rect.left), t: Math.max(vt, rect.top), r: Math.min(vr, rect.right), b: Math.min(vb, rect.bottom) }
    };
  }

  function animatedSet(C) {
    if (C.animated) return C.animated;
    C.animated = new Set();
    try {
      document.getAnimations().forEach(function (a) {
        var t = a.effect && a.effect.target;
        if (t && a.playState === 'running') C.animated.add(t);
      });
    } catch (e) { }
    return C.animated;
  }
  // Carousels, marquees and horizontal scrollers clip on purpose.
  function isTrack(C, clip, el) {
    var c = clip.el;
    if (!c) {
      for (var a0 = el, d0 = 0; a0 && a0 !== document.body && d0 < 8; a0 = a0.parentElement, d0++) {
        var s0 = cs(C, a0);
        if (s0.transform !== 'none' || animatedSet(C).has(a0) || hint(a0)) return true;
      }
      return false;
    }
    if (C.trackMemo && C.trackMemo.has(c)) return C.trackMemo.get(c);
    var res = false;
    for (var a = c, d = 0; a && a !== document.body && d < 4 && !res; a = a.parentElement, d++) if (hint(a)) res = true;
    var s = cs(C, c);
    if (!res && s.scrollSnapType && s.scrollSnapType !== 'none') res = true;
    if (!res && clip.hx && c.scrollWidth > c.clientWidth * 1.5) res = overflowingItems(c) >= 2;
    if (!res) {
      for (var b = el; b && b !== c; b = b.parentElement) {
        var sb = cs(C, b);
        if ((sb.transform !== 'none' && b !== el) || animatedSet(C).has(b)) { res = true; break; }
      }
    }
    if (!C.trackMemo) C.trackMemo = new Map();
    C.trackMemo.set(c, res);
    return res;
  }
  // Items of a row (direct children, or children of a single wrapper) lying past the clipper's right edge,
  // at least one of them completely: the shape of a slide track rather than one long label.
  // Items past the container's right edge, looking at its children and inside wrappers (track > list > items).
  function overflowingItems(c) {
    var edge = c.getBoundingClientRect().right, best = 0;
    function count(items) {
      var beyond = 0, fully = 0;
      for (var i = 0; i < items.length && i < 200; i++) {
        var r = items[i].getBoundingClientRect();
        if (r.width === 0) continue;
        if (r.right > edge + 2) beyond++;
        if (r.left >= edge - 1) fully++;
      }
      return fully > 0 ? beyond : 0;
    }
    best = count(c.children);
    for (var k = 0; k < c.children.length && k < 6; k++) {
      var w = c.children[k];
      if (w.children.length >= 2) best = Math.max(best, count(w.children));
      if (w.children.length === 1 && w.firstElementChild.children.length >= 2) best = Math.max(best, count(w.firstElementChild.children));
    }
    return best;
  }
  function hint(a) {
    var cls = typeof a.className === 'string' ? a.className : '';
    return TRACK_RX.test(cls) || TRACK_RX.test(a.id || '') || TRACK_RX.test(a.getAttribute('aria-roledescription') || '') ||
      (a.getAttribute('role') === 'marquee');
  }
  // "Read more" excerpts and fades cut text vertically on purpose.
  function isDisclosure(C, c) {
    if (!c) return false;
    if (c.id) { try { if (document.querySelector('[aria-controls~="' + CSS.escape(c.id) + '"]')) return true; } catch (e) { } }
    var after = getComputedStyle(c, '::after').backgroundImage || '', before = getComputedStyle(c, '::before').backgroundImage || '';
    if (after.indexOf('gradient') >= 0 || before.indexOf('gradient') >= 0) return true;
    var s = cs(C, c);
    if (((s.maskImage || '') + (s.webkitMaskImage || '')).indexOf('gradient') >= 0) return true;
    for (var sib = c.nextElementSibling, n = 0; sib && n < 2; sib = sib.nextElementSibling, n++) {
      var btn = sib.matches('button,[role=button],a,[aria-expanded]') ? sib : sib.querySelector('button,[role=button],[aria-expanded]');
      if (btn && DISCLOSURE_RX.test(btn.textContent || btn.getAttribute('aria-label') || '')) return true;
    }
    var p = c.parentElement;
    return !!(p && p.querySelector(':scope > [aria-expanded]'));
  }

  // ---------- page facts ----------

  function pageFacts(C) {
    var de = document.documentElement, b = document.body;
    var x0 = scrollX, y0 = scrollY;
    scrollToInstant(1e7, y0); var maxX = scrollX;
    scrollToInstant(-1e7, y0); var minX = Math.min(0, scrollX);
    scrollToInstant(x0, y0);
    // In quirks mode the body, not html, reports the viewport size and scroll extent.
    var se = document.scrollingElement || de, vpW = se.clientWidth, vpH = se.clientHeight;
    var docH = Math.max(se.scrollHeight, de.scrollHeight, b ? b.scrollHeight : 0);
    var maxY = Math.max(0, se.scrollHeight - vpH);
    var canY = false;
    if (maxY > 2) {
      var probe = y0 < maxY - 1 ? Math.min(maxY, y0 + 40) : Math.max(0, y0 - 40);
      scrollToInstant(x0, probe); canY = Math.abs(scrollY - y0) > 1; scrollToInstant(x0, y0);
    }
    var hs = getComputedStyle(de), bs = b ? getComputedStyle(b) : hs;
    var bodyClips = !!b && hs.overflow !== 'visible' && bs.overflow !== 'visible';
    // The viewport takes html's overflow, or body's when html's is visible. "hidden" still allows
    // scrollTo(), so probing alone would miss it, but wheel, keyboard and touch cannot scroll.
    var vpOverflowY = hs.overflowY !== 'visible' ? hs.overflowY : (bodyClips ? 'visible' : bs.overflowY);
    var lockReason = null, lockedH = 0;
    if (bodyClips && (bs.overflowY === 'hidden' || bs.overflowY === 'clip') && b.scrollHeight > b.clientHeight + 10) { lockReason = 'body-clips'; lockedH = b.scrollHeight; }
    else if (b && bs.position === 'fixed' && b.scrollHeight > innerHeight + 10) { lockReason = 'body-fixed'; lockedH = b.scrollHeight; }
    else if (docH > innerHeight + 10 && (!canY || vpOverflowY === 'hidden' || vpOverflowY === 'clip')) { lockReason = 'root-overflow-hidden'; lockedH = docH; }
    if (lockReason) canY = false;
    var P = {
      url: location.href, title: document.title, vw: innerWidth, vh: innerHeight, cw: vpW, ch: vpH,
      scrollX: x0, scrollY: y0, maxX: maxX, minX: minX, maxY: canY ? maxY : 0, docW: se.scrollWidth, docH: docH,
      reachW: vpW + maxX, reachTop: lockReason ? y0 : 0,
      reachH: canY ? vpH + maxY : (lockReason ? y0 + vpH : docH),
      bodyClips: bodyClips, locked: !!lockReason, lockReason: lockReason, lockedH: lockedH,
      dir: getComputedStyle(de).direction
    };
    C.page = P;
    return P;
  }

  function zoomMeta() {
    var metas = document.querySelectorAll('meta[name=viewport]');
    for (var i = 0; i < metas.length; i++) {
      var c = (metas[i].getAttribute('content') || '').toLowerCase().replace(/\s+/g, '');
      if (/user-scalable=(no|0)/.test(c)) return 'user-scalable=no';
      var mm = c.match(/maximum-scale=([\d.]+)/);
      if (mm && parseFloat(mm[1]) < 2) return 'maximum-scale=' + mm[1];
    }
    return null;
  }

  // ---------- text walk: clipping, lost text, line rects for collisions ----------

  function textParentOk(C, p) {
    if (!p || SKIP_TEXT[p.tagName] || p.namespaceURI === SVG_NS) return false;
    if (p.isContentEditable) return false;
    if (!rendered(C, p) || vhidden(C, p)) return false;
    return true;
  }

  function baselineVisible(stat) {
    return stat === 'full' || stat === 'truncated' || stat === 'sliced';
  }

  function walkText(C, opts) {
    var S = L.state, base = S.base, baseText = base && base.text;
    var lines = [], status = opts.recordBaseline ? new WeakMap() : null;
    var bySubject = new Map(), count = 0, rg = document.createRange();
    forEachTextNode(document.body, function (tn) {
      if (++count > MAX_TEXT_NODES) { C.warnings.push('Text scan stopped at ' + MAX_TEXT_NODES + ' text nodes; the rest of the page was not checked for clipping or collisions.'); return false; }
      var p = tn.parentElement;
      if (!textParentOk(C, p)) return;
      if (isIconFont(C, p, tn.nodeValue)) return;
      rg.selectNodeContents(tn);
      var rects = rg.getClientRects();
      if (!rects.length) return;
      var clippers = contentClippers(C, p).concat([pageClipper(C, p)]);
      var full = 0, none = 0, partial = 0, worst = null, segs = [];
      var nRects = Math.min(rects.length, 60);
      for (var i = 0; i < nRects; i++) {
        var r = rects[i];
        if (r.width < 1 || r.height < 1) continue;
        var st = rectState(r, clippers);
        if (st.state === 'full') full++;
        else if (st.state === 'none') none++;
        else { partial++; if (!worst || st.cut > worst.cut) worst = st; }
        if (st.state !== 'none') {
          var v = st.vis;
          var vw = v.r - v.l, vh = v.b - v.t;
          if (vw > 1 && vh > 1 && vw * vh >= 36)
            segs.push({ node: tn, el: p, l: v.l + scrollX, t: v.t + scrollY, r: v.r + scrollX, b: v.b + scrollY, chrome: chromeOf(C, p) });
        }
        if (!worst && st.state === 'none' && st.by) worst = st;
      }
      var stat = (full + partial + none) === 0 ? 'none' : (partial > 0 ? 'sliced' : (none === 0 ? 'full' : (full === 0 ? 'hidden' : 'truncated')));
      if (stat === 'full' || stat === 'truncated' || stat === 'sliced')
        segs.forEach(function (seg) { lines.push(seg); });
      if (status) status.set(tn, stat);
      var subj = p.closest(CONTROL_SEL) || p;
      if (stat === 'sliced' || stat === 'truncated') {
        var by = worst && worst.by;
        if (!by) return;
        if (C.page.locked && (by.el === document.body || by.el === document.documentElement)) return; // reported as scroll-locked
        if (isTrack(C, by, p)) return;
        if (worst.axis === 'y' && isDisclosure(C, by.el)) return;
        if (by.viewport) return; // fixed panels are judged by checkFixedPanels
        var prev = bySubject.get(subj);
        if (!prev || worst.cut > prev.cut) bySubject.set(subj, { mode: stat, axis: worst.axis, cut: worst.cut, size: worst.size, by: by, self: by.el === p || by.el === subj, text: tn.nodeValue });
      } else if (stat === 'hidden' && baseText && baselineVisible(baseText.get(tn))) {
        var lb = worst && worst.by;
        if (lb && (lb.viewport || isTrack(C, lb, p) || (worst.axis === 'y' && isDisclosure(C, lb.el)))) return;
        if (lb && C.page.locked && (lb.el === document.body || lb.el === document.documentElement)) return;
        if (!bySubject.has(subj)) bySubject.set(subj, { lost: true, by: worst && worst.by, text: tn.nodeValue });
      }
    });
    bySubject.forEach(function (v, el) {
      var info = subjectInfo(C, el);
      if (v.text && !info.text) info.text = clean(v.text, 80);
      if (v.lost) {
        info.kind = 'lost';
        info.clipper = v.by && v.by.el ? describe(v.by.el) : null;
      } else {
        info.kind = 'clipped';
        info.mode = v.mode; info.axis = v.axis; info.cutPx = Math.round(v.cut); info.sizePx = Math.round(v.size); info.self = v.self;
        info.clipper = v.by.el ? describe(v.by.el) : null;
        info.edge = v.by.page ? 'page' : null;
      }
      emit(C, info);
    });
    return { lines: lines, status: status, textNodes: count };
  }

  // Controls whose own box is cut (icon buttons, inputs) — text inside controls is handled by walkText.
  function checkControlBoxes(C, opts) {
    var list = queryDeep('button,input:not([type=hidden]):not([type=checkbox]):not([type=radio]),select,textarea,[role=button]');
    var seen = new Set(C.issues.map(function (i) { return i.id; }));
    var baseCtl = L.state && L.state.base && L.state.base.controls;
    for (var i = 0; i < list.length && i < MAX_CONTROLS; i++) {
      var el = list[i];
      if (!rendered(C, el) || vhidden(C, el)) continue;
      var r = el.getBoundingClientRect();
      if (r.width < 4 || r.height < 4) continue;
      var st = rectState(r, boxClippers(C, el).concat([pageClipper(C, el)]));
      if (opts.recordBaseline && L.state.base) {
        if (!L.state.base.controls) L.state.base.controls = new WeakMap();
        L.state.base.controls.set(el, st.state);
      }
      if (st.state === 'none' && baseCtl && (baseCtl.get(el) === 'full' || baseCtl.get(el) === 'partial')) {
        if (st.by && (st.by.viewport || isTrack(C, st.by, el) || (st.axis === 'y' && isDisclosure(C, st.by.el)))) continue;
        var lost = subjectInfo(C, el);
        if (seen.has(lost.id)) continue;
        lost.kind = 'lost';
        lost.clipper = st.by && st.by.el ? describe(st.by.el) : null;
        lost.box = true;
        emit(C, lost);
        continue;
      }
      if (st.state !== 'partial' || !st.by || st.by.viewport) continue;
      if (st.cut < 4 && st.cut / st.size < 0.15) continue;
      if (isTrack(C, st.by, el)) continue;
      if (st.axis === 'y' && isDisclosure(C, st.by.el)) continue;
      var info = subjectInfo(C, el);
      if (seen.has(info.id)) continue;
      info.kind = 'clipped'; info.mode = 'sliced'; info.axis = st.axis; info.cutPx = Math.round(st.cut); info.sizePx = Math.round(st.size);
      info.clipper = st.by.el ? describe(st.by.el) : null; info.edge = st.by.page ? 'page' : null; info.box = true;
      emit(C, info);
    }
  }

  // Fixed panels (dialogs, drawers) that extend past the viewport: what is beyond the edge cannot be scrolled to.
  function checkFixedPanels(C) {
    var all = document.body.getElementsByTagName('*'), roots = [];
    for (var i = 0; i < all.length && i < 20000; i++) {
      var el = all[i];
      if (el.namespaceURI === SVG_NS) continue;
      if (cs(C, el).position !== 'fixed' || fixedRoot(C, el) !== el) continue;
      if (!rendered(C, el) || vhidden(C, el)) continue;
      var r = el.getBoundingClientRect();
      if (r.width < 40 || r.height < 40) continue;
      var visW = Math.min(r.right, innerWidth) - Math.max(r.left, 0), visH = Math.min(r.bottom, innerHeight) - Math.max(r.top, 0);
      if (visW <= 0 || visH <= 0) continue;
      if (visW * visH < r.width * r.height * 0.3 && visW * visH < innerWidth * innerHeight * 0.15) continue; // drawer peeking in
      if (r.bottom > innerHeight + 2 || r.right > innerWidth + 2) roots.push(el);
    }
    roots.forEach(function (root) {
      var items = root.querySelectorAll(CONTROL_SEL), cut = [], below = 0;
      for (var j = 0; j < items.length && j < 500; j++) {
        var it = items[j];
        if (!rendered(C, it)) continue;
        var inner = boxClippers(C, it).filter(function (c) { return c.el && root.contains(c.el); });
        if (inner.some(function (c) { return (c.sx || c.sy) && (c.el.scrollHeight > c.el.clientHeight + 2 || c.el.scrollWidth > c.el.clientWidth + 2); })) continue;
        var ir = it.getBoundingClientRect();
        if (ir.width < 2 || ir.height < 2) continue;
        if (rectState(ir, inner).state === 'none') continue;
        if (ir.bottom > innerHeight + 1 || ir.right > innerWidth + 1) { cut.push(it); below = Math.max(below, ir.bottom - innerHeight, ir.right - innerWidth); }
      }
      if (!cut.length) return;
      if (!C.unreachable) C.unreachable = new Set();
      cut.forEach(function (x) { C.unreachable.add(x); });
      var info = subjectInfo(C, root);
      info.kind = 'unreachable';
      info.count = cut.length;
      info.examples = cut.slice(0, 4).map(labelFor).filter(Boolean);
      info.overflowPx = Math.round(below);
      emit(C, info);
    });
  }

  function checkSideways(C) {
    var P = C.page;
    // RTL documents overflow to the left: their scroll range is negative.
    var total = Math.max(P.maxX, -P.minX);
    if (total <= 1) return;
    var leftward = -P.minX > P.maxX;
    var cw = P.cw, all = document.body.getElementsByTagName('*'), hits = [];
    var overBy = function (r) { return leftward ? -(r.left + scrollX) : r.right + scrollX - cw; };
    for (var i = 0; i < all.length && i < 20000; i++) {
      var el = all[i];
      if (el.namespaceURI === SVG_NS && el.tagName !== 'svg') continue;
      var r = el.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) continue;
      var over = overBy(r);
      if (over <= 1) continue;
      if (fixedRoot(C, el)) continue;
      if (boxClippers(C, el).some(function (c) { return c.hx || c.sx; })) continue;
      var p = el.parentElement;
      if (p && p !== document.body && p !== document.documentElement) {
        var pClips = clipInfo(C, p);
        if (overBy(p.getBoundingClientRect()) > 1 && !(pClips && (pClips.hx || pClips.sx))) continue;
      }
      hits.push({ el: el, over: over });
    }
    hits.sort(function (a, b) { return b.over - a.over; });
    hits.slice(0, 5).forEach(function (h) {
      var info = subjectInfo(C, h.el);
      info.kind = 'sideways';
      info.overflowPx = Math.round(h.over);
      info.pageOverflowPx = Math.round(total);
      info.hiddenCulprit = !rendered(C, h.el) || vhidden(C, h.el) || (h.el.getBoundingClientRect().width <= 1.5);
      emit(C, info);
    });
    if (!hits.length) emit(C, { kind: 'sideways', id: 0, sel: 'html', tpl: 'html', tag: 'html', text: '', overflowPx: Math.round(total), pageOverflowPx: Math.round(total) });
  }

  // In-flow content (a fixed body counts as in-flow) that the locked page keeps below the visible band.
  function belowLock(C, el) {
    var P = C.page;
    if (!P.locked) return false;
    var fr = fixedRoot(C, el);
    if (fr && fr !== document.body) return false;
    var r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return false;
    return fr ? r.top >= innerHeight : r.top + scrollY >= P.reachH;
  }
  function checkScrollLock(C, overlay) {
    var P = C.page;
    if (!P.locked) return;
    var controls = document.body.querySelectorAll(CONTROL_SEL), below = 0, examples = [];
    for (var i = 0; i < controls.length && i < MAX_CONTROLS; i++) {
      var el = controls[i];
      if (!rendered(C, el) || !belowLock(C, el)) continue;
      below++;
      if (examples.length < 4) examples.push(labelFor(el));
    }
    emit(C, {
      kind: 'scroll-locked', id: 0, sel: P.lockReason === 'body-clips' ? 'body' : 'html', tpl: 'html', tag: 'html', text: '',
      reason: P.lockReason, contentPx: Math.round(P.lockedH), viewportPx: P.vh, count: below, examples: examples,
      explained: !!(overlay && (overlay.kind === 'modal' || overlay.kind === 'consent' || overlay.kind === 'iframe'))
    });
  }

  // ---------- collisions ----------

  function graphicsList(C) {
    var out = [], all = queryDeep('img,svg,video,canvas,[role=img],i,span,input:not([type=hidden]),select,textarea');
    for (var i = 0; i < all.length && i < 4000; i++) {
      var el = all[i];
      if (el.tagName === 'svg' && el.parentElement && el.parentElement.closest('svg')) continue;
      if (!rendered(C, el) || vhidden(C, el)) continue;
      var r = el.getBoundingClientRect();
      if (r.width < 4 || r.height < 4) continue;
      if (el.tagName === 'I' || el.tagName === 'SPAN') {
        if (r.width > 64 || r.height > 64 || /\S/.test(el.textContent) || !paints(C, el, false)) continue;
      } else if (/^(IMG|svg|VIDEO|CANVAS)$/.test(el.tagName) && (r.width > 96 || r.height > 96)) continue;
      out.push({ el: el, l: r.left + scrollX, t: r.top + scrollY, r: r.right + scrollX, b: r.bottom + scrollY });
    }
    return out;
  }

  function coveredBetween(C, a, b, cx, cy) {
    // True when an opaque box paints between the two texts, i.e. one text is covered rather than colliding.
    var vx = cx - scrollX, vy = cy - scrollY;
    if (vx >= 0 && vy >= 0 && vx < innerWidth && vy < innerHeight) {
      var stack = document.elementsFromPoint(vx, vy), ia = stack.indexOf(a), ib = stack.indexOf(b);
      if (ia < 0 || ib < 0) return false;
      var top = Math.min(ia, ib), bottom = stack[Math.max(ia, ib)];
      // The upper text's own box (a button with a background) hides the lower one.
      for (var u = stack[top]; u && u !== document.body && !u.contains(bottom); u = u.parentElement)
        if (paints(C, u, true)) return true;
      for (var k = top + 1; k < Math.max(ia, ib); k++) {
        var e = stack[k];
        if (e.contains(bottom)) continue;
        if (paints(C, e, true)) return true;
      }
      return false;
    }
    var chains = [a, b];
    for (var j = 0; j < 2; j++) {
      for (var x = chains[j]; x && x !== document.body; x = x.parentElement) {
        if (x.contains(chains[1 - j])) break;
        var s = cs(C, x);
        if (s.position !== 'static' && paints(C, x, true)) {
          var r = x.getBoundingClientRect();
          if (vx >= r.left && vx <= r.right && vy >= r.top && vy <= r.bottom) return true;
        }
      }
    }
    return false;
  }

  // Calls fn for every pair of items sharing a grid cell; a pair spanning several cells may be seen more than once.
  function gridPairs(items, cell, fn) {
    var grid = new Map();
    for (var i = 0; i < items.length; i++) {
      var it = items[i], x0 = Math.floor(it.l / cell), x1 = Math.floor(it.r / cell), y0 = Math.floor(it.t / cell), y1 = Math.floor(it.b / cell);
      if ((x1 - x0 + 1) * (y1 - y0 + 1) > 24) { x1 = x0 + 5; y1 = y0 + 3; }
      for (var gx = x0; gx <= x1; gx++) for (var gy = y0; gy <= y1; gy++) {
        var k = gx + ',' + gy, list = grid.get(k);
        if (!list) { list = []; grid.set(k, list); }
        list.push(i);
      }
    }
    grid.forEach(function (list) {
      for (var a = 0; a < list.length; a++) for (var b = a + 1; b < list.length; b++) fn(items[list[a]], items[list[b]]);
    });
  }

  // Collisions need intersecting range boxes *and* both strings painted at the overlap (not sr-only / clipped-away).
  function textShownAtPoint(line, cx, cy) {
    if (!line || !line.node) return false;
    try {
      var rg = document.caretRangeFromPoint(cx, cy);
      if (!rg) return false;
      var c = rg.startContainer;
      for (var n = c; n; n = n.nodeType === 3 ? n.parentElement : layoutParent(n)) {
        if (n === line.node) return true;
        if (n === line.el) return false;
      }
    } catch (e) { }
    return false;
  }
  function textShownInOverlap(line, vl, vt, vr, vb) {
    var ll = Math.max(vl, line.l - scrollX), lt = Math.max(vt, line.t - scrollY);
    var lr = Math.min(vr, line.r - scrollX), lb = Math.min(vb, line.b - scrollY);
    if (lr - ll < 2 || lb - lt < 2) return false;
    var pts = [[(ll + lr) / 2, (lt + lb) / 2], [ll + 3, lt + 3], [lr - 3, lb - 3], [ll + 3, lb - 3]];
    for (var i = 0; i < pts.length; i++) {
      var x = pts[i][0], y = pts[i][1];
      if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) continue;
      if (textShownAtPoint(line, x, y)) return true;
    }
    return false;
  }
  function checkCollisions(C, lines, opts) {
    var S = L.state, pairs = new Map(), keys = new Set();
    gridPairs(lines, 96, function (A, B) {
      if (A.chrome !== B.chrome) return;
      var ox = Math.min(A.r, B.r) - Math.max(A.l, B.l), oy = Math.min(A.b, B.b) - Math.max(A.t, B.t);
      if (ox <= 4 || oy <= 0) return;
      var hA = A.b - A.t, hB = B.b - B.t, minH = Math.min(hA, hB);
      var minArea = Math.min((A.r - A.l) * hA, (B.r - B.l) * hB);
      if (oy < 0.35 * minH || ox * oy < 0.25 * minArea) return;
      if (A.node === B.node && Math.abs(A.t - B.t) < 1) return;
      var ol = Math.max(A.l, B.l), ot = Math.max(A.t, B.t), or_ = Math.min(A.r, B.r), ob = Math.min(A.b, B.b);
      var cx = (ol + or_) / 2, cy = (ot + ob) / 2;
      var vl = ol - scrollX, vt = ot - scrollY, vr = or_ - scrollX, vb = ob - scrollY;
      if (vr - vl < 2 || vb - vt < 2) return;
      if (vhidden(C, A.el) || vhidden(C, B.el)) return;
      // Require caret to confirm painted text in the overlap region (drops geometry-only sr-only collisions).
      if (!textShownInOverlap(A, vl, vt, vr, vb) && !textShownInOverlap(B, vl, vt, vr, vb)) return;
      if (A.el !== B.el && coveredBetween(C, A.el, B.el, cx, cy)) return;
      var ia = nid(A.node), ib = nid(B.node), key = ia < ib ? ia + '-' + ib : ib + '-' + ia;
      keys.add(key);
      var ea = A.el, eb = B.el, pk = nid(ea) < nid(eb) ? nid(ea) + '-' + nid(eb) : nid(eb) + '-' + nid(ea);
      var ratio = (ox * oy) / minArea;
      var prev = pairs.get(pk);
      if (!prev || ratio > prev.ratio) pairs.set(pk, { a: ea, b: eb, ratio: ratio, same: ea === eb, text: A.node.nodeValue });
    });
    if (opts.recordBaseline) S.base.collide = keys;
    pairs.forEach(function (p) {
      var info = subjectInfo(C, p.a);
      info.kind = 'collision';
      info.other = p.same ? null : describe(p.b);
      info.sameElement = p.same;
      info.ratio = Math.round(p.ratio * 100) / 100;
      if (!info.text) info.text = clean(p.text, 80);
      emit(C, info);
    });

    if (!opts.stress && !opts.recordBaseline) return;
    var graphics = graphicsList(C), base = S.base && S.base.graphic, gkeys = new Set(), gl = [];
    if (!graphics.length) { if (opts.recordBaseline) S.base.graphic = gkeys; return; }
    lines.forEach(function (ln) { gl.push({ line: ln, l: ln.l, t: ln.t, r: ln.r, b: ln.b }); });
    graphics.forEach(function (g) { gl.push({ g: g, l: g.l, t: g.t, r: g.r, b: g.b }); });
    var found = new Map();
    gridPairs(gl, 96, function (X, Y) {
      var ln = X.line || Y.line, g = X.g || Y.g;
      if (!ln || !g) return;
      if (g.el.contains(ln.el) || ln.el.contains(g.el) && /^(INPUT|SELECT|TEXTAREA)$/.test(g.el.tagName)) return;
      if (ln.chrome !== chromeOf(C, g.el)) return; // a fixed layer over the page covers, it does not collide
      var ox = Math.min(ln.r, g.r) - Math.max(ln.l, g.l), oy = Math.min(ln.b, g.b) - Math.max(ln.t, g.t);
      if (ox <= 3 || oy <= 3) return;
      var minArea = Math.min((ln.r - ln.l) * (ln.b - ln.t), (g.r - g.l) * (g.b - g.t));
      if (ox * oy < 0.3 * minArea) return;
      var key = nid(ln.node) + '~' + nid(g.el);
      gkeys.add(key);
      if (opts.stress && base && !base.has(key) && !found.has(ln.el)) found.set(ln.el, g.el);
    });
    if (opts.recordBaseline) { S.base.graphic = gkeys; return; }
    found.forEach(function (gel, tel) {
      var info = subjectInfo(C, tel);
      info.kind = 'collision';
      info.other = describe(gel);
      info.graphic = true;
      emit(C, info);
    });
  }

  // ---------- overlays ----------

  function layerNames(el) {
    return el.tagName.toLowerCase() + ' ' + (el.id || '') + ' ' + (typeof el.className === 'string' ? el.className : '') + ' ' +
      (el.getAttribute('aria-label') || '') + ' ' + (el.title || '');
  }
  // Content rendered in shadow DOM (custom elements) can't be inspected for paint, so assume it paints.
  function opaqueHost(el) { return !!el.shadowRoot || el.tagName.indexOf('-') > 0; }

  function consentMarkers(el) {
    var n = layerNames(el);
    return CONSENT_RX.test(n) || CONSENT_PANEL_RX.test(n);
  }
  function consentTextAndButtons(el) {
    var text = clean(el.innerText || el.textContent || '', 400);
    if (!/\S/.test(text) && el.shadowRoot) text = clean(el.shadowRoot.innerText || el.shadowRoot.textContent || '', 400);
    var hasBtn = !!(el.querySelector && el.querySelector('button,[role=button]'));
    if (!hasBtn && el.shadowRoot) hasBtn = !!el.shadowRoot.querySelector('button,[role=button]');
    return { text: text, hasBtn: hasBtn };
  }
  // Outermost cookie/consent panel that contains el (any size; works across shadow roots).
  function consentLayer(C, el) {
    if (!el || el === document.body || el === document.documentElement) return null;
    if (!C.consentMemo) C.consentMemo = new Map();
    if (C.consentMemo.has(el)) return C.consentMemo.get(el);
    var best = null, bestArea = 0;
    for (var a = el; a && a !== document.body && a !== document.documentElement; a = layoutParent(a)) {
      var named = consentMarkers(a);
      var tb = consentTextAndButtons(a);
      var consentish = named || (tb.hasBtn && CONSENT_RX.test(tb.text));
      if (a.matches && a.matches('dialog,[role=dialog],[aria-modal=true]')) consentish = true;
      if (!consentish) continue;
      var r = a.getBoundingClientRect();
      var area = Math.max(0, r.width) * Math.max(0, r.height);
      if (area >= bestArea) { best = a; bestArea = area; }
    }
    C.consentMemo.set(el, best);
    return best;
  }
  function layerRoot(C, h) {
    var root = null;
    for (var a = h; a && a !== document.documentElement && a !== document.body; a = layoutParent(a)) {
      var s = cs(C, a);
      if (s.position === 'fixed') root = a;
      else if (!root && s.position === 'absolute') {
        var r = a.getBoundingClientRect();
        if (r.width * r.height >= innerWidth * innerHeight * 0.5) root = a;
      }
    }
    if (!root && h.matches && h.matches('dialog:modal')) root = h;
    return root;
  }

  // A layer is an overlay only if it sits on top of page content; a fixed background
  // behind the page wins hit tests only where nothing else is.
  function coversContent(C, root) {
    var rr = root.getBoundingClientRect(), n = 0;
    var cands = document.body.querySelectorAll(CONTROL_SEL + ',h1,h2,h3,p,li,img');
    for (var i = 0; i < cands.length && i < 3000 && n < 40; i++) {
      var el = cands[i];
      if (root.contains(el) || el.contains(root)) continue;
      var r = el.getBoundingClientRect();
      var x = (r.left + r.right) / 2, y = (r.top + r.bottom) / 2;
      if (r.width < 4 || r.height < 4 || x < rr.left || x > rr.right || y < rr.top || y > rr.bottom || x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) continue;
      n++;
      var h = document.elementFromPoint(x, y);
      if (h && root.contains(h)) return true;
    }
    return false;
  }

  function detectOverlay(C) {
    var counts = new Map(), covers = new Map(), total = 0, modal = null;
    try { modal = document.querySelector('dialog:modal'); } catch (e) { }
    if (!modal) {
      var am = document.querySelectorAll('[aria-modal=true]');
      for (var m = 0; m < am.length; m++) if (rendered(C, am[m]) && !vhidden(C, am[m])) { modal = am[m]; break; }
    }
    for (var i = 1; i <= 6; i++) for (var j = 1; j <= 6; j++) {
      var px = innerWidth * i / 7, py = innerHeight * j / 7, h = elementFromPointDeep(px, py);
      total++;
      if (!h) continue;
      var root = layerRoot(C, h);
      if (!root) continue;
      counts.set(root, (counts.get(root) || 0) + 1);
    }
    counts.forEach(function (n, el) { covers.set(el, coversContent(C, el)); });
    var best = null, bestN = 0;
    counts.forEach(function (n, el) { if (n > bestN && covers.get(el)) { best = el; bestN = n; } });
    var coverage = bestN / total;
    if (modal && (!best || !modal.contains(best) && !best.contains(modal))) { best = modal; coverage = Math.max(coverage, 0.3); }
    var consentHits = new Map(), consentCand = null, consentCandN = 0;
    for (var ci = 1; ci <= 6; ci++) for (var cj = 1; cj <= 6; cj++) {
      var ch = elementFromPointDeep(innerWidth * ci / 7, innerHeight * cj / 7);
      if (!ch) continue;
      var cl = consentLayer(C, ch);
      if (cl && rendered(C, cl)) consentHits.set(cl, (consentHits.get(cl) || 0) + 1);
    }
    consentHits.forEach(function (n, el) { if (n > consentCandN) { consentCand = el; consentCandN = n; } });
    if (consentCand && (consentCandN >= 2 || !best || coverage < 0.3)) {
      var cr = consentCand.getBoundingClientRect();
      var carea = Math.max(0, Math.min(cr.right, innerWidth) - Math.max(cr.left, 0)) * Math.max(0, Math.min(cr.bottom, innerHeight) - Math.max(cr.top, 0));
      if (carea >= innerWidth * innerHeight * 0.01) {
        best = consentCand;
        coverage = Math.max(coverage, carea / (innerWidth * innerHeight));
      }
    }
    if (!best || (coverage < 0.3 && best !== modal && !consentMarkers(best))) return null;
    var controls = document.body.querySelectorAll(CONTROL_SEL), inside = 0, outside = 0;
    for (var k = 0; k < controls.length && k < MAX_CONTROLS; k++) {
      if (!rendered(C, controls[k])) continue;
      if (best.contains(controls[k])) inside++; else outside++;
    }
    if (best !== modal && inside + outside > 10 && inside >= 0.6 * (inside + outside)) return null;
    var kind, text = '';
    var frameEl = best.tagName === 'IFRAME' ? best : null;
    if (!frameEl && !/\S/.test(best.textContent || '')) {
      var inner = best.querySelector('iframe');
      if (inner && rendered(C, inner)) frameEl = inner;
    }
    if (frameEl) {
      var src = frameEl.getAttribute('src') || '';
      kind = CONSENT_SRC_RX.test(src) || CONSENT_RX.test(layerNames(frameEl) + ' ' + layerNames(best)) ? 'consent' : 'iframe';
      text = frameEl.title || src;
    } else {
      var orig = L.state && L.state.stress ? L.state.stress.originalText(best) : null;
      text = clean(orig || best.innerText || best.textContent || '', 400);
      var hasButton = !!best.querySelector('button,[role=button],a[href]');
      var anyPaint = paints(C, best, false) || opaqueHost(best);
      var sampled = anyPaint ? [] : best.querySelectorAll('*');
      for (var q = 0; q < sampled.length && q < 300 && !anyPaint; q++)
        if (rendered(C, sampled[q]) && (paints(C, sampled[q], false) || opaqueHost(sampled[q]))) anyPaint = true;
      var named = consentMarkers(best);
      if (!anyPaint) kind = 'invisible';
      else if (named || (hasButton && CONSENT_RX.test(text))) kind = 'consent';
      else kind = 'modal';
    }
    return { el: best, kind: kind, coverage: coverage, text: clean(text, 160) };
  }

  // ---------- hit tests ----------

  function visibleRects(C, el) {
    var clippers = boxClippers(C, el), out = [];
    var rects = cs(C, el).display === 'inline' ? el.getClientRects() : [el.getBoundingClientRect()];
    for (var i = 0; i < rects.length && i < 4; i++) {
      var r = rects[i], l = Math.max(r.left, 0), t = Math.max(r.top, 0), rr = Math.min(r.right, innerWidth), b = Math.min(r.bottom, innerHeight);
      for (var k = 0; k < clippers.length; k++) {
        var c = clippers[k];
        if (c.hx || c.sx) { l = Math.max(l, c.l); rr = Math.min(rr, c.r); }
        if (c.hy || c.sy) { t = Math.max(t, c.t); b = Math.min(b, c.b); }
      }
      if (rr - l >= 3 && b - t >= 3) out.push({ l: l, t: t, r: rr, b: b });
    }
    return out;
  }
  function samplePoints(C, el) {
    var pts = [];
    visibleRects(C, el).forEach(function (r) {
      var cx = (r.l + r.r) / 2, cy = (r.t + r.b) / 2;
      pts.push([cx, cy]);
      if (r.r - r.l >= 16) { pts.push([r.l + (r.r - r.l) * 0.25, cy]); pts.push([r.l + (r.r - r.l) * 0.75, cy]); }
    });
    return pts.slice(0, 7);
  }
  // document.elementFromPoint retargets to shadow hosts; pierce open roots for hit testing.
  function elementFromPointDeep(x, y) {
    var h = document.elementFromPoint(x, y);
    if (!h) return null;
    while (h.shadowRoot) {
      var inner = h.shadowRoot.elementFromPoint(x, y);
      if (!inner || inner === h) break;
      h = inner;
    }
    return h;
  }
  function isShadowHostOf(host, el) {
    if (!host || !el) return false;
    for (var r = el.getRootNode(); r && r.host; r = r.host.getRootNode())
      if (r.host === host) return true;
    return false;
  }
  function relation(el, h) {
    if (!h) return 'none';
    if (h === el || el.contains(h)) return 'self';
    if (isShadowHostOf(h, el)) return 'self';
    if (h.contains(el)) return 'ancestor';
    var lab = h.closest && h.closest('label');
    if (lab && (lab.control === el || lab.contains(el))) return 'self';
    if (el.labels) for (var i = 0; i < el.labels.length; i++) if (el.labels[i] === h || el.labels[i].contains(h)) return 'self';
    if (el.id && h.closest && h.closest('label[for="' + CSS.escape(el.id) + '"]')) return 'self';
    return 'other';
  }
  function hitTest(C, el) {
    var pts = samplePoints(C, el);
    if (!pts.length) return null;
    var others = new Map(), other = 0;
    for (var i = 0; i < pts.length; i++) {
      var h = elementFromPointDeep(pts[i][0], pts[i][1]), rel = relation(el, h);
      if (rel === 'self') return { ok: true };
      if (rel === 'other') { other++; others.set(h, (others.get(h) || 0) + 1); }
    }
    if (other === 0 || other < Math.ceil(pts.length / 2)) return { ok: true };
    var blocker = null, n = 0;
    others.forEach(function (c, h) { if (c > n) { blocker = h; n = c; } });
    return { ok: false, blocker: blocker };
  }
  // Nearest fixed or sticky ancestor-or-self.
  function chromeOf(C, el) {
    if (!el || el === document.body || el === document.documentElement) return null;
    if (C.chrome.has(el)) return C.chrome.get(el);
    var p = cs(C, el).position;
    var res = (p === 'fixed' || p === 'sticky') ? el : chromeOf(C, el.parentElement);
    C.chrome.set(el, res);
    return res;
  }
  function hittable(C, el) {
    if (!rendered(C, el) || vhidden(C, el)) return false;
    if (el.disabled || el.getAttribute('aria-disabled') === 'true') return false;
    if (cs(C, el).pointerEvents === 'none') return false;
    var r = el.getBoundingClientRect();
    return r.width >= 4 && r.height >= 4 && r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth;
  }

  // Empty, transparent controls stretched behind other controls (combobox toggles, card hit areas) are not
  // something a person sees or aims at, so being under another element is not a problem for them.
  function hitArea(C, el) {
    if (el.children.length || /\S/.test(el.textContent || '') || /^(INPUT|SELECT|TEXTAREA|IMG)$/.test(el.tagName)) return false;
    var s = cs(C, el);
    if (s.backgroundImage && s.backgroundImage !== 'none') return false;
    var m = (s.backgroundColor || '').match(/rgba?\(([^)]+)\)/);
    if (m) { var parts = m[1].split(/[,\s/]+/).filter(Boolean); if ((parts.length > 3 ? parseFloat(parts[3]) : 1) >= 0.05) return false; }
    if (parseFloat(s.borderTopWidth) > 0 && !/rgba\(0, 0, 0, 0\)|transparent/.test(s.borderTopColor)) return false;
    if (s.boxShadow && s.boxShadow !== 'none') return false;
    var pb = getComputedStyle(el, '::before').content, pa = getComputedStyle(el, '::after').content;
    if ((pb && pb !== 'none' && pb !== 'normal') || (pa && pa !== 'none' && pa !== 'normal')) return false;
    return true;
  }

  async function checkHits(C, opts, overlay) {
    var S = L.state, x0 = scrollX, y0 = scrollY, tested = new Set(), blocked = [], suppressed = 0, retries = 0, consent = new Map(), inner = new Map();
    var controls = queryDeep(CONTROL_SEL);
    var screens = Math.max(0, Math.min(opts.scrollScreens || 0, 20));
    for (var s = 0; s <= screens; s++) {
      if (s > 0) {
        var before = scrollY;
        scrollToInstant(x0, y0 + s * Math.round(innerHeight * 0.9));
        if (Math.abs(scrollY - before) < 2) break;
        await frame();
        resetGeometry(C);
      }
      for (var i = 0; i < controls.length && i < MAX_CONTROLS; i++) {
        var el = controls[i];
        if (tested.has(el) || !hittable(C, el) || hitArea(C, el)) continue;
        tested.add(el);
        var res = hitTest(C, el);
        if (!res || res.ok) continue;
        if (overlay && inComposedTree(overlay.el, res.blocker) && !inComposedTree(overlay.el, el)) { suppressed++; continue; }
        var cl = consentLayer(C, res.blocker);
        if (cl) {
          if (!inComposedTree(cl, el)) consent.set(cl, (consent.get(cl) || 0) + 1);
          continue;
        }
        // Carousel and marquee items pass under the track's own arrows and play buttons by design.
        if (boxClippers(C, el).some(function (c) { return (c.hx || c.sx) && isTrack(C, c, el); })) continue;
        blocked.push({ el: el, blocker: res.blocker, sy: scrollY });
      }
    }
    var untested = 0;
    for (var u = 0; u < controls.length && u < MAX_CONTROLS; u++) {
      var ue = controls[u];
      if (tested.has(ue) || !rendered(C, ue) || vhidden(C, ue) || ue.disabled || hitArea(C, ue)) continue;
      var ur = ue.getBoundingClientRect();
      if (ur.width >= 4 && ur.height >= 4 && ur.top >= innerHeight) untested++;
    }
    // Content scrolled under sticky or fixed chrome: retry with the element centred, as a person would.
    var confirmed = [];
    for (var b = 0; b < blocked.length; b++) {
      var item = blocked[b], chrome = chromeOf(C, item.blocker);
      if (chrome && !chrome.contains(item.el)) {
        if (retries++ >= MAX_RETRIES) { C.warnings.push('Stopped re-checking controls under sticky or fixed elements after ' + MAX_RETRIES + ' retries.'); break; }
        centre(item.el, inner);
        await frame();
        resetGeometry(C);
        var again = hitTest(C, item.el);
        if (!again || again.ok) continue;
        item.blocker = again.blocker;
        item.afterScroll = true;
        item.chrome = !!chromeOf(C, again.blocker);
      }
      confirmed.push(item);
    }
    // Second sample: drop anything that was a transition or a late render.
    if (confirmed.length) {
      await sleep(200);
      await frame();
      var keep = [];
      for (var c = 0; c < confirmed.length; c++) {
        var it = confirmed[c];
        if (it.afterScroll) { centre(it.el, inner); await frame(); }
        else if (Math.abs(scrollY - it.sy) > 1) { scrollToInstant(x0, it.sy); await frame(); }
        resetGeometry(C);
        var r2 = hitTest(C, it.el);
        if (r2 && !r2.ok) { it.blocker = r2.blocker; keep.push(it); }
      }
      confirmed = keep;
    }
    inner.forEach(function (p, el) { el.scrollLeft = p[0]; el.scrollTop = p[1]; });
    scrollToInstant(x0, y0);
    resetGeometry(C);
    confirmed = confirmed.filter(function (it) {
      var cl2 = consentLayer(C, it.blocker);
      if (!cl2) return true;
      if (inComposedTree(cl2, it.el)) return false;
      consent.set(cl2, (consent.get(cl2) || 0) + 1);
      return false;
    });
    confirmed.forEach(function (it) {
      var info = subjectInfo(C, it.el), bl = it.blocker;
      var invisible = !paints(C, bl, false);
      info.kind = invisible ? 'click-blocked' : 'covered';
      info.blocker = describe(bl);
      info.blocker.invisible = invisible;
      info.blocker.pointerEvents = cs(C, bl).pointerEvents;
      info.afterScroll = !!it.afterScroll;
      info.chrome = !!it.chrome;
      emit(C, info);
    });
    var banner = null, bannerN = 0;
    consent.forEach(function (n, el) { if (n > bannerN) { banner = el; bannerN = n; } });
    return { tested: tested.size, suppressed: suppressed, untested: untested, consent: banner, consentSuppressed: bannerN };
  }

  // Keyboard-focusable elements that are off-screen and stay off-screen when focused (not a skip link).
  async function checkHiddenFocusables(C) {
    var list = document.body.querySelectorAll(FOCUSABLE_SEL), cands = [];
    for (var i = 0; i < list.length && i < 6000 && cands.length < MAX_FOCUS_PROBES; i++) {
      var el = list[i];
      if (el.tabIndex < 0 || el.disabled || el.closest('[aria-hidden="true"],[inert]')) continue;
      if (!rendered(C, el)) continue;
      if (!vhidden(C, el)) continue;
      if (belowLock(C, el) || (C.unreachable && C.unreachable.has(el))) continue; // already reported
      // Content clipped inside a carousel or collapsed panel is a different pattern, and inside a scroll
      // container focus scrolls it into view; only positioned-away elements count.
      if (boxClippers(C, el).some(function (c) { return c.el && (c.hx || c.hy || c.sx || c.sy); })) continue;
      cands.push(el);
    }
    if (!cands.length) return;
    var prev = document.activeElement, x0 = scrollX, y0 = scrollY, groups = new Map(), unfocused = false;
    for (var ci = 0; ci < cands.length && !unfocused; ci++) {
      var el = cands[ci];
      try { el.focus({ preventScroll: true }); } catch (e) { continue; }
      if (document.activeElement !== el) continue;
      // Without document focus :focus never matches, so reveal-on-focus links would all look hidden.
      if (!el.matches(':focus')) { unfocused = true; break; }
      // Focus handlers often reveal the element on the next render, then transition it in.
      await frame();
      if (document.activeElement !== el) continue;
      for (var a = el, d = 0; a && d < 6; a = a.parentElement, d++) {
        try { a.getAnimations().forEach(function (an) { if (an.constructor && an.constructor.name === 'CSSTransition') an.finish(); }); } catch (e) { }
      }
      var C2 = newCtx(); C2.page = C.page;
      if (!vhidden(C2, el)) continue;
      var container = el;
      while (container.parentElement && container.parentElement !== document.body && vhidden(C2, container.parentElement)) container = container.parentElement;
      var g = groups.get(container);
      if (!g) { g = []; groups.set(container, g); }
      g.push(el);
    }
    try {
      if (prev && prev !== document.body && prev.focus) prev.focus({ preventScroll: true });
      else if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
    } catch (e) { }
    if (Math.abs(scrollX - x0) > 1 || Math.abs(scrollY - y0) > 1) scrollToInstant(x0, y0);
    if (unfocused) { C.warnings.push('Hidden focusable elements were not checked: the page does not have focus, so :focus styles do not apply.'); return; }
    if (groups.size) { await sleep(150); await frame(); }
    // Something that is on screen now was only passing through (a header sliding back in, for example).
    var C3 = newCtx(); C3.page = C.page;
    groups.forEach(function (els, container) {
      els = els.filter(function (e) { return e.isConnected && vhidden(C3, e); });
      if (!els.length) return;
      var info = subjectInfo(C, els.length === 1 ? els[0] : container);
      info.kind = 'hidden-focusable';
      info.count = els.length;
      info.examples = els.slice(0, 4).map(labelFor).filter(Boolean);
      if (els.length > 1) info.container = true;
      emit(C, info);
    });
  }

  // ---------- one measurement ----------

  function layoutSignature() {
    var de = document.documentElement, b = document.body;
    return de.scrollHeight + 'x' + de.scrollWidth + ':' + (b ? b.getElementsByTagName('*').length : 0);
  }
  async function settle(maxMs) {
    try { if (document.fonts && document.fonts.status !== 'loaded') await Promise.race([document.fonts.ready, sleep(2000)]); } catch (e) { }
    await frame(); await frame();
    var last = layoutSignature(), t0 = performance.now();
    while (performance.now() - t0 < maxMs) {
      await sleep(120); await frame();
      var sig = layoutSignature();
      if (sig === last) break;
      last = sig;
    }
  }

  function geometry(opts) {
    var C = newCtx();
    pageFacts(C);
    var walk = walkText(C, opts);
    checkControlBoxes(C, opts);
    noteShadowRoots(C);
    checkFixedPanels(C);
    checkSideways(C);
    checkCollisions(C, walk.lines, opts);
    return { C: C, walk: walk };
  }
  function issueKey(i) { return i.kind + ':' + i.id + ':' + (i.other ? i.other.id : ''); }

  L.measure = async function (opts) {
    var S = L.state;
    if (!S) throw new Error('Layout audit was not started on this page (it may have navigated).');
    var t0 = performance.now();
    await settle(opts.settleMs || 1500);
    if (S.stress) opts.stress = true;
    if (opts.recordBaseline) S.base = { text: null, collide: new Set(), graphic: new Set() };
    var first = geometry(opts);
    await sleep(200); await frame();
    var second = geometry({ stress: opts.stress, recordBaseline: false });
    var again = new Set(second.C.issues.map(issueKey));
    var C = first.C;
    C.issues = C.issues.filter(function (i) { return again.has(issueKey(i)); });
    if (opts.recordBaseline) S.base.text = first.walk.status;
    var overlay = detectOverlay(C);
    checkScrollLock(C, overlay);
    var hits = { tested: 0, suppressed: 0, untested: 0 };
    if (opts.hits !== false) hits = await checkHits(C, opts, overlay);
    if (opts.focus !== false) {
      if (hits.tested) { C.st = new Map(); resetGeometry(C); }
      await checkHiddenFocusables(C);
    }
    var z = zoomMeta();
    if (z) emit(C, { kind: 'zoom-blocked', id: 0, sel: 'meta[name=viewport]', tpl: 'meta', tag: 'meta', text: '', reason: z });
    if (overlay) {
      var o = subjectInfo(C, overlay.el);
      o.kind = 'overlay'; o.overlayKind = overlay.kind; o.coverage = Math.round(overlay.coverage * 100) / 100;
      o.text = overlay.text; o.suppressed = hits.suppressed + (hits.consentSuppressed || 0);
      emit(C, o);
    } else if (hits.consent) {
      var cb = subjectInfo(C, hits.consent), br = hits.consent.getBoundingClientRect();
      var area = Math.max(0, Math.min(br.right, innerWidth) - Math.max(br.left, 0)) * Math.max(0, Math.min(br.bottom, innerHeight) - Math.max(br.top, 0));
      cb.kind = 'overlay'; cb.overlayKind = 'consent'; cb.coverage = Math.round(area / (innerWidth * innerHeight) * 100) / 100;
      cb.text = clean((S.stress && S.stress.originalText(hits.consent)) || hits.consent.innerText || hits.consent.textContent || '', 160);
      cb.suppressed = hits.consentSuppressed;
      emit(C, cb);
    }
    var frames = 0;
    document.querySelectorAll('iframe').forEach(function (f) {
      var r = f.getBoundingClientRect();
      if (r.width >= 100 && r.height >= 100 && rendered(C, f)) frames++;
    });
    if (C.truncated) C.warnings.push('More than ' + MAX_ISSUES + ' raw issues; the rest were dropped.');
    var P = C.page;
    return JSON.stringify({
      url: P.url, title: P.title, viewportW: P.vw, viewportH: P.vh, docW: P.docW, docH: P.docH, dir: P.dir,
      scrollX: P.scrollX, scrollY: P.scrollY, iframes: frames, controlsTested: hits.tested, controlsUntested: hits.untested, textNodes: first.walk.textNodes,
      ms: Math.round(performance.now() - t0), issues: C.issues, warnings: C.warnings
    });
  };

  // ---------- stress passes: apply and restore exactly ----------

  function pseudoSkip(t) {
    t = t.trim();
    if (!t) return true;
    if (/^[\d\s.,\u20AC$\u00A3\u00A5%+\-\/:\\()]+$/.test(t)) return true;
    if (t.indexOf('@') >= 0 && t.indexOf('.') >= 0 && !/\s/.test(t)) return true;
    if (/^(https?:\/\/|www\.)/i.test(t)) return true;
    return false;
  }
  function pseudoExpand(text) {
    var t = text.trim();
    if (!t || pseudoSkip(t)) return text;
    // Translations lengthen every word rather than adding one unbreakable run, so pad per word.
    var len = t.length, factor = len <= 10 ? 2 : len <= 20 ? 1.8 : len <= 70 ? 1.5 : 1.3;
    var body = text.replace(/[^\s]+/g, function (w) {
      return w + new Array(Math.ceil(w.length * (factor - 1)) + 1).join('\u00FD');
    });
    var lead = body.match(/^\s*/)[0], trail = body.match(/\s*$/)[0];
    return lead + MARK_OPEN + body.slice(lead.length, body.length - trail.length) + ']' + trail;
  }

  L.applyStress = function (kind) {
    var S = L.state;
    if (!S) throw new Error('Layout audit was not started on this page.');
    if (S.stress) L.restoreStress();
    var undo = [], st = { kind: kind, undo: undo, originalText: function () { return null; } };
    if (kind === 'textOnly') {
      // Read every computed size first, then write 2x in px: em children must not compound.
      var all = [document.documentElement, document.body].concat(Array.prototype.slice.call(document.body.getElementsByTagName('*'), 0, 20000));
      // Line height scales too (resolved px x2), so the pass tests boxes that cannot grow with text
      // rather than reporting every px line-height as overlapping lines.
      var sizes = [];
      all.forEach(function (el) {
        if (!el.style || el.namespaceURI === SVG_NS || NO_STYLE[el.tagName]) return;
        var s = getComputedStyle(el), px = parseFloat(s.fontSize), lh = parseFloat(s.lineHeight);
        if (px > 0) sizes.push([el, px, lh > 0 ? lh : 0]);
      });
      sizes.forEach(function (e) {
        var el = e[0];
        var u = {
          el: el, attr: el.getAttribute('style'),
          props: ['font-size', 'line-height'].map(function (n) { return [n, el.style.getPropertyValue(n), el.style.getPropertyPriority(n)]; })
        };
        el.style.setProperty('font-size', (e[1] * 2) + 'px', 'important');
        if (e[2]) el.style.setProperty('line-height', (e[2] * 2) + 'px', 'important');
        u.written = el.getAttribute('style');
        undo.push(u);
      });
    } else if (kind === 'spacing') {
      var s = document.createElement('style');
      s.id = '__trowser_layout_spacing';
      s.textContent = 'body *:not(svg):not(svg *){line-height:1.5!important;letter-spacing:0.12em!important;word-spacing:0.16em!important}body p{margin-bottom:2em!important}';
      (document.head || document.documentElement).appendChild(s);
      undo.push({ style: s });
    } else if (kind === 'pseudo') {
      var C = newCtx();
      var tw = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
      for (var tn = tw.nextNode(), n = 0; tn && n < 20000; tn = tw.nextNode(), n++) {
        var p = tn.parentElement;
        if (!p || !/\S/.test(tn.nodeValue) || PSEUDO_SKIP[p.tagName] || p.namespaceURI === SVG_NS) continue;
        if (p.closest('code,pre,kbd,samp,var,[translate=no],.notranslate,[contenteditable]')) continue;
        if (isIconFont(C, p, tn.nodeValue)) continue;
        var orig = tn.nodeValue, next = pseudoExpand(orig);
        if (next === orig) continue;
        undo.push({ node: tn, orig: orig, next: next });
        tn.nodeValue = next;
      }
      document.querySelectorAll('input[type=submit],input[type=button],input[type=reset]').forEach(function (inp) {
        var had = inp.hasAttribute('value'), v = inp.getAttribute('value');
        var label = had ? v : inp.value;
        var next = pseudoExpand(label || '');
        if (!label || next === label) return;
        undo.push({ input: inp, had: had, v: v });
        inp.setAttribute('value', next);
      });
      st.originalText = function (el) {
        if (!el.contains) return null;
        var parts = [];
        for (var k = 0; k < undo.length && parts.length < 20; k++) if (undo[k].node && el.contains(undo[k].node)) parts.push(undo[k].orig);
        return parts.length ? parts.join(' ') : null;
      };
    } else if (kind === 'rtl') {
      var de = document.documentElement, had = de.hasAttribute('dir'), prev = de.getAttribute('dir');
      var flip = getComputedStyle(de).direction === 'rtl' ? 'ltr' : 'rtl';
      undo.push({ dir: true, had: had, v: prev });
      de.setAttribute('dir', flip);
      st.flippedTo = flip;
    } else throw new Error('Unknown stress kind: ' + kind);
    S.stress = st;
    return JSON.stringify({ kind: kind, changed: undo.length, flippedTo: st.flippedTo || null });
  };

  L.restoreStress = function () {
    var S = L.state, problems = [];
    if (!S || !S.stress) return JSON.stringify({ restored: true, problems: problems });
    var st = S.stress, undo = st.undo, skipped = 0;
    for (var i = undo.length - 1; i >= 0; i--) {
      var u = undo[i];
      try {
        if (u.style) u.style.remove();
        else if (u.node) { if (u.node.nodeValue === u.next) u.node.nodeValue = u.orig; else skipped++; }
        else if (u.input) { if (u.had) u.input.setAttribute('value', u.v); else u.input.removeAttribute('value'); }
        else if (u.dir) { if (u.had) document.documentElement.setAttribute('dir', u.v); else document.documentElement.removeAttribute('dir'); }
        else if (u.el) {
          if (u.el.getAttribute('style') === u.written) {
            if (u.attr === null) u.el.removeAttribute('style'); else u.el.setAttribute('style', u.attr);
          } else {
            // The page rewrote the inline style during the pass: undo only our two properties.
            u.props.forEach(function (p) { if (p[1]) u.el.style.setProperty(p[0], p[1], p[2]); else u.el.style.removeProperty(p[0]); });
            if (u.attr === null && u.el.getAttribute('style') === '') u.el.removeAttribute('style');
          }
        }
      } catch (e) { skipped++; }
    }
    S.stress = null;
    if (st.kind === 'pseudo') {
      var left = 0, tw = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
      for (var tn = tw.nextNode(); tn; tn = tw.nextNode()) if (tn.nodeValue.indexOf(MARK_OPEN) >= 0) left++;
      if (left) problems.push(left + ' text node(s) still contain pseudo-localised text (the page re-rendered them during the pass).');
    }
    if (st.kind === 'spacing' && document.getElementById('__trowser_layout_spacing')) problems.push('Spacing stylesheet could not be removed.');
    if (skipped && st.kind !== 'pseudo') problems.push(skipped + ' change(s) could not be undone.');
    return JSON.stringify({ restored: problems.length === 0, problems: problems });
  };

  // ---------- evidence ----------

  L.markEvidence = async function (id) {
    var el = deref(id);
    if (!el || !el.isConnected) return 'MISSING';
    L.clearEvidence(true);
    if (L.state && !L.state.innerScroll) L.state.innerScroll = new Map();
    var inner = L.state ? L.state.innerScroll : new Map();
    centre(el, inner);
    await frame(); await sleep(120); await frame(); await sleep(80); await frame();
    var r = el.getBoundingClientRect();
    var visW = Math.min(r.right, innerWidth) - Math.max(r.left, 0);
    var visH = Math.min(r.bottom, innerHeight) - Math.max(r.top, 0);
    if (visW < 4 || visH < 4) return 'OFFSCREEN';
    var s = document.createElement('style');
    s.id = '__trowser_layout_evidence_style';
    s.textContent = '[data-trowser-layout-evidence]{outline:3px solid #e91e63!important;outline-offset:2px!important}';
    (document.head || document.documentElement).appendChild(s);
    el.setAttribute('data-trowser-layout-evidence', '');
    await frame(); await frame();
    r = el.getBoundingClientRect();
    visW = Math.min(r.right, innerWidth) - Math.max(r.left, 0);
    visH = Math.min(r.bottom, innerHeight) - Math.max(r.top, 0);
    if (visW < 4 || visH < 4) return 'OFFSCREEN';
    return 'OK';
  };
  L.clearEvidence = function (keepScroll) {
    document.querySelectorAll('[data-trowser-layout-evidence]').forEach(function (e) { e.removeAttribute('data-trowser-layout-evidence'); });
    var s = document.getElementById('__trowser_layout_evidence_style');
    if (s) s.remove();
    if (!keepScroll && L.state) {
      if (L.state.innerScroll) { L.state.innerScroll.forEach(function (p, el) { el.scrollLeft = p[0]; el.scrollTop = p[1]; }); L.state.innerScroll = null; }
      scrollToInstant(L.state.scroll.x, L.state.scroll.y);
    }
    return 'OK';
  };

  // ---------- run lifecycle ----------

  L.begin = function (cfg) {
    var refs = new WeakMap();
    (cfg && cfg.refs || []).forEach(function (pair) {
      try { var el = document.querySelector(pair[1]); if (el && !refs.has(el)) refs.set(el, pair[0]); } catch (e) { }
    });
    L.state = { ids: new WeakMap(), byId: new Map(), next: 1, base: null, stress: null, refs: refs, scroll: { x: scrollX, y: scrollY } };
    return JSON.stringify({ url: location.href, readyState: document.readyState, hasBody: !!document.body });
  };
  L.restoreScroll = function () { if (L.state) scrollToInstant(L.state.scroll.x, L.state.scroll.y); return 'OK'; };
  L.end = function () {
    var out = { restored: true, problems: [] };
    if (L.state && L.state.stress) out = JSON.parse(L.restoreStress());
    L.clearEvidence();
    delete window.__trowserLayout;
    return JSON.stringify(out);
  };

  L.breakpoints = function () {
    var min = [], max = [], blocked = 0;
    function num(v, unit) { var n = parseFloat(v); return unit === 'px' ? n : n * 16; }
    function parse(text) {
      if (!text) return;
      var m, rx = /\((min|max)-width\s*:\s*([\d.]+)(px|em|rem)\s*\)/gi;
      while ((m = rx.exec(text))) (m[1].toLowerCase() === 'min' ? min : max).push(Math.round(num(m[2], m[3].toLowerCase())));
      var rx2 = /\(\s*width\s*(>=|>|<=|<)\s*([\d.]+)(px|em|rem)\s*\)/gi;
      while ((m = rx2.exec(text))) {
        var v = num(m[2], m[3].toLowerCase());
        if (m[1] === '>=') min.push(Math.round(v)); else if (m[1] === '>') min.push(Math.floor(v) + 1);
        else if (m[1] === '<=') max.push(Math.round(v)); else max.push(Math.ceil(v) - 1);
      }
    }
    function visit(rules, depth) {
      if (!rules || depth > 6) return;
      for (var j = 0; j < rules.length; j++) {
        var r = rules[j];
        if (typeof CSSContainerRule !== 'undefined' && r instanceof CSSContainerRule) continue;
        if (r.media && r.media.mediaText) parse(r.media.mediaText);
        if (r.cssRules) visit(r.cssRules, depth + 1);
        if (r.styleSheet) { try { visit(r.styleSheet.cssRules, depth + 1); } catch (e) { blocked++; } }
      }
    }
    for (var i = 0; i < document.styleSheets.length; i++) {
      var sheet = document.styleSheets[i];
      try { if (sheet.media && sheet.media.mediaText) parse(sheet.media.mediaText); visit(sheet.cssRules, 0); }
      catch (e) { blocked++; }
    }
    return JSON.stringify({ min: min, max: max, blockedSheets: blocked });
  };

  window.__trowserLayout = L;
  return 'OK';
})();
