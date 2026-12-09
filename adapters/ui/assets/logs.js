// logs.js: Settings, Logs. The filter is the page's address; new lines
// arrive while Live is on:
//
//   - /settings/logs/events is a WebSocket on which the console says
//     the journal of f's units has new lines (its watcher asks f-confd
//     every two seconds while a page listens). The page then fetches
//     what came after its newest line, with its own filter, and puts it
//     on top. A socket that closes is opened again, a little later each
//     time. This is the Leases page's pattern; when the console has one
//     shared stream, the watcher becomes a topic of it and only
//     listen() below changes.
//   - The exports are the same filter, as text or as JSON lines.
//
// No framework, no dependency; loaded after console.js.
(function () {
  'use strict';
  var doc = document;
  var root = doc.documentElement;
  var MOST_ROWS = 1000;
  var live = true;
  var busy = false;
  var again = false;
  var wait = 1000;

  function $(sel) { return doc.querySelector(sel); }

  function query() {
    var q = new URLSearchParams(location.search);
    q.delete('after');
    return q;
  }

  function setCount() {
    var n = doc.querySelectorAll('#logs-rows tr[data-log-row]').length;
    var el = $('#logs-count');
    if (el) el.textContent = n + (n === 1 ? ' line' : ' lines');
    var empty = $('#logs-empty');
    if (empty && n > 0) empty.hidden = true;
  }

  function fetchNew() {
    var page = $('#logs-page');
    if (!page || !live) return;
    if (busy) { again = true; return; }
    busy = true;
    var q = query();
    if (page.dataset.cursor) q.set('after', page.dataset.cursor);
    fetch('/settings/logs/rows?' + q.toString(),
          { credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (j) {
          busy = false;
          if (j.cursor) page.dataset.cursor = j.cursor;
          if (j.html) {
            var body = $('#logs-rows');
            body.insertAdjacentHTML('afterbegin', j.html);
            var rows = body.querySelectorAll('tr[data-log-row]');
            for (var i = MOST_ROWS; i < rows.length; i += 1) {
              rows[i].remove();
            }
            if (window.Console && window.Console.renderTimes) {
              window.Console.renderTimes(body);
            }
            setCount();
            root.dataset.logsTold = String(Date.now());
          }
          if (again) { again = false; fetchNew(); }
        })
        .catch(function () { busy = false; });
  }

  function listen() {
    var url = (location.protocol === 'https:' ? 'wss://' : 'ws://') +
              location.host + '/settings/logs/events';
    var ws;
    try {
      ws = new WebSocket(url);
    } catch (e) {
      root.dataset.logsStream = 'closed';
      return;
    }
    ws.onopen = function () {
      wait = 1000;
      root.dataset.logsStream = 'open';
    };
    ws.onmessage = function () { fetchNew(); };
    ws.onclose = function () {
      root.dataset.logsStream = 'closed';
      setTimeout(listen, wait);
      wait = Math.min(wait * 2, 30000);
    };
  }

  function initFilter() {
    var form = $('#logs-filter');
    if (!form) return;
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var q = query();
      ['unit', 'prio', 'q'].forEach(function (k) { q.delete(k); });
      var unit = $('#logs-unit').value;
      if (unit) q.set('unit', unit);
      q.set('prio', $('#logs-prio').value);
      var text = $('#logs-q').value.trim();
      if (text) q.set('q', text);
      location.search = q.toString();
    });
    doc.querySelectorAll('a[data-export]').forEach(function (a) {
      var base = a.getAttribute('href');
      var q = query().toString();
      if (q) a.setAttribute('href', base + '&' + q);
    });
  }

  function initLive() {
    var button = $('#logs-live');
    if (!button) return;
    button.addEventListener('click', function () {
      live = !live;
      button.setAttribute('aria-pressed', live ? 'true' : 'false');
      $('#logs-dot').dataset.state = live ? 'live' : 'paused';
      $('#logs-live-word').textContent = live ? 'live' : 'paused';
      if (live) fetchNew();
    });
  }

  function init() {
    initFilter();
    initLive();
    listen();
    root.dataset.logsReady = 'true';
  }
  function start() {
    if (window.Console) { init(); return; }
    setTimeout(start, 20);
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
