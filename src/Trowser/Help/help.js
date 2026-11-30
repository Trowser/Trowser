(function () {
  'use strict';
  var links = Array.prototype.slice.call(document.querySelectorAll('#toc-list a[data-id]'));
  var sections = Array.prototype.slice.call(document.querySelectorAll('section.topic'));
  var content = document.getElementById('content');
  var filter = document.getElementById('filter');

  function markActive(id) {
    links.forEach(function (a) {
      var on = a.getAttribute('data-id') === id;
      a.classList.toggle('active', on);
      if (on) a.scrollIntoView({ block: 'nearest' });
    });
  }

  function show(id) {
    var el = document.getElementById(id);
    if (!el) return;
    if (el.classList.contains('hidden')) { filter.value = ''; applyFilter(); }
    el.scrollIntoView({ block: 'start' });
    markActive(id);
  }

  // Called by the viewer when F1 is pressed while Help is already open.
  window.trowserHelpGo = function (id) {
    if (location.hash === '#' + id) show(id);
    else location.hash = id;
  };

  window.addEventListener('hashchange', function () { show(decodeURIComponent(location.hash.slice(1))); });

  function applyFilter() {
    var q = filter.value.trim().toLowerCase();
    sections.forEach(function (s) {
      var match = !q || s.textContent.toLowerCase().indexOf(q) >= 0;
      s.classList.toggle('hidden', !match);
    });
    links.forEach(function (a) {
      var s = document.getElementById(a.getAttribute('data-id'));
      a.classList.toggle('hidden', !!s && s.classList.contains('hidden'));
    });
    document.querySelectorAll('.chapter').forEach(function (c) {
      c.classList.toggle('hidden', !c.querySelector('a:not(.hidden)'));
    });
  }
  filter.addEventListener('input', applyFilter);

  // Highlight the topic at the top of the reading area while scrolling.
  content.addEventListener('scroll', function () {
    var top = content.getBoundingClientRect().top + 40;
    var current = null;
    sections.forEach(function (s) {
      if (!s.classList.contains('hidden') && s.getBoundingClientRect().top <= top) current = s.id;
    });
    if (current) markActive(current);
  }, { passive: true });

  document.getElementById('back').addEventListener('click', function () { history.back(); });
  document.getElementById('forward').addEventListener('click', function () { history.forward(); });
  document.getElementById('home').addEventListener('click', function () { window.trowserHelpGo('start'); });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      if (filter.value) { filter.value = ''; applyFilter(); }
      else if (window.chrome && chrome.webview) chrome.webview.postMessage('close');
      e.preventDefault();
    } else if (e.key === 'f' && e.ctrlKey && !e.shiftKey && !e.altKey) {
      filter.focus();
      filter.select();
      e.preventDefault();
    }
  });

  show(decodeURIComponent(location.hash.slice(1)) || 'start');
})();
