// leases.js: Traffic, Leases. The list is a live region of the console
// (console.js: data-poll, data-flash, data-keys); this file makes it as
// live as the box can say:
//
//   - /traffic/leases/events is a WebSocket on which the console says
//     a lease changed, the moment it sees dnsmasq write its lease file.
//     The list and the events are then fetched at once
//     (console:poll-now), with this page's own filter. A socket that
//     closes is opened again, a little later each time; the regions'
//     own polling goes on meanwhile.
//   - "Expires in" counts down every second, between two fetches.
//   - The events read like a log, the newest at the bottom, where the
//     panel opens and stays while the reader is there (tail.js).
//   - Copy puts a lease's address, MAC and name on the clipboard.
//
// No framework, no dependency; loaded after console.js and tail.js.
(function () {
  'use strict';
  var doc = document;
  var root = doc.documentElement;

  function $(sel, scope) { return (scope || doc).querySelector(sel); }

  function $$(sel, scope) {
    return Array.prototype.slice.call((scope || doc).querySelectorAll(sel));
  }

  // As LeaseCountdown (leases_page.cc) writes it.
  function countdown(s) {
    if (s < 0) s = 0;
    var pad = function (n) { return (n < 10 ? '0' : '') + n; };
    if (s < 60) return s + 's';
    if (s < 3600) return Math.floor(s / 60) + 'm ' + pad(s % 60) + 's';
    if (s < 86400) {
      return Math.floor(s / 3600) + 'h ' + pad(Math.floor(s % 3600 / 60)) +
             'm';
    }
    return Math.floor(s / 86400) + 'd ' + Math.floor(s % 86400 / 3600) + 'h';
  }

  function tick() {
    var now = Math.floor(Date.now() / 1000);
    $$('[data-expires]').forEach(function (el) {
      var at = Number(el.dataset.expires);
      if (!(at > 0)) return;
      el.textContent = at <= now ? 'expired' : countdown(at - now);
    });
  }

  function refresh() {
    ['#leases-rows', '#lease-events'].forEach(function (sel) {
      var el = $(sel);
      if (el) {
        el.dispatchEvent(new CustomEvent('console:poll-now'));
      }
    });
  }

  var wait = 1000;

  function listen() {
    var url = (location.protocol === 'https:' ? 'wss://' : 'ws://') +
              location.host + '/traffic/leases/events';
    var ws;
    try {
      ws = new WebSocket(url);
    } catch (e) {
      root.dataset.leasesStream = 'closed';
      return;
    }
    ws.onopen = function () {
      wait = 1000;
      root.dataset.leasesStream = 'open';
    };
    ws.onmessage = function () {
      // For the browser check: when the page was told.
      root.dataset.leasesTold = String(Date.now());
      refresh();
    };
    ws.onclose = function () {
      root.dataset.leasesStream = 'closed';
      setTimeout(listen, wait);
      wait = Math.min(wait * 2, 30000);
    };
  }

  function copied(button, words) {
    var was = button.getAttribute('aria-label');
    button.setAttribute('aria-label', words);
    button.dataset.copied = 'true';
    setTimeout(function () {
      button.setAttribute('aria-label', was);
      delete button.dataset.copied;
    }, 1500);
  }

  function copy(button) {
    var text = button.dataset.copy;
    var done = function () { copied(button, 'Copied'); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () {
        copied(button, 'Not copied: the browser said no');
      });
      return;
    }
    var area = doc.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.className = 'c-visually-hidden';
    doc.body.appendChild(area);
    area.select();
    var ok = false;
    try { ok = doc.execCommand('copy'); } catch (e) { ok = false; }
    doc.body.removeChild(area);
    if (ok) done(); else copied(button, 'Not copied: the browser said no');
  }

  function init() {
    var page = $('#leases-page');
    if (!page) return;
    page.addEventListener('click', function (e) {
      var button = e.target.closest('[data-copy]');
      if (button) {
        // A row is selected by a click: the button is not a row's.
        e.stopPropagation();
        copy(button);
      }
    }, true);
    doc.addEventListener('console:polled', tick);
    var events = $('#lease-events');
    if (events && window.Tail) {
      var tail = window.Tail.attach(events, {
        rows: 'tr[data-key]',
        key: function (row) { return row.dataset.key; },
        jump: $('#lease-events-jump'),
        noun: ['event', 'events'],
        keys: $('#lease-events-panel')
      });
      events.addEventListener('console:polled', function () {
        tail.changed();
      });
    }
    setInterval(tick, 1000);
    tick();
    listen();
    root.dataset.leasesReady = 'true';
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
