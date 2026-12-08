// updates.js: Settings, Updates. Counts the confirm window down, asks
// for the page's moving part again while an update is in hand, and
// waits through the restart the update makes of this console.
//
// The update restarts the process that serves this page, and a
// restarted console has no session (they are held in memory only), so
// a request in the middle of it either fails or is sent to the sign-in
// page. Neither is an error of the update: the page says the console
// is restarting, keeps asking, and offers to sign in again once the
// console answers with its sign-in page. f-update's own state is on
// disk, so what the page shows after is where the update is.
(function () {
  'use strict';

  var doc = document;
  var live = doc.getElementById('updates-live');
  if (!live) return;
  var note = doc.getElementById('upd-reconnect');
  var signin = doc.getElementById('upd-signin');
  var timer = null;
  var asking = false;

  function clock(s) {
    if (s < 0) s = 0;
    var m = Math.floor(s / 60);
    var r = s % 60;
    return m + ':' + (r < 10 ? '0' : '') + r;
  }

  function tick() {
    var now = Math.floor(Date.now() / 1000);
    Array.prototype.forEach.call(
      doc.querySelectorAll('[data-countdown]'), function (el) {
        el.textContent = clock(Number(el.dataset.countdown) - now);
      });
  }

  function isLive() {
    var st = doc.getElementById('upd-state');
    return st && st.dataset.live === 'true';
  }

  function say(state) {
    if (!note) return;
    if (state === 'ok') {
      note.hidden = true;
      return;
    }
    note.hidden = false;
    var text = note.querySelector('[data-reconnect-text]');
    if (state === 'signin') {
      text.textContent = 'The console restarted with the new version. ' +
        'Sign in again to see the rest of the update and confirm it.';
      if (signin) signin.hidden = false;
    } else {
      text.textContent = 'The console is restarting with the new ' +
        'version. Waiting for it to answer again.';
      if (signin) signin.hidden = true;
    }
  }

  function refresh() {
    if (asking) return;
    asking = true;
    fetch('/settings/updates?part=live', {
      credentials: 'same-origin',
      headers: { 'Accept': 'text/html' },
    }).then(function (r) {
      if (r.redirected && /\/(login|setup)/.test(r.url)) {
        say('signin');
        return null;
      }
      if (!r.ok) throw new Error(String(r.status));
      return r.text();
    }).then(function (html) {
      asking = false;
      if (html === null) return;
      say('ok');
      live.innerHTML = html;
      tick();
      schedule();
    }).catch(function () {
      asking = false;
      say('restarting');
      schedule(3000);
    });
  }

  function schedule(ms) {
    if (timer) clearTimeout(timer);
    timer = null;
    if (isLive() || ms) timer = setTimeout(refresh, ms || 2000);
  }

  // A button of this page posted (data-stay): what it started is shown
  // at once, and followed.
  doc.addEventListener('console:posted', function (e) {
    var el = e.detail && e.detail.el;
    if (!el || !live.contains(el)) return;
    setTimeout(refresh, 300);
  });

  // The channel: one choice, sent as it is made.
  doc.addEventListener('console:choice', function (e) {
    if (!e.detail || e.detail.name !== 'channel') return;
    var token = doc.querySelector('meta[name="csrf-token"]');
    fetch('/settings/updates/channel', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json',
                 'X-CSRF-Token': token ? token.content : '' },
      body: JSON.stringify({ channel: e.detail.value }),
    }).then(function (r) { return r.json(); }).then(function () {
      setTimeout(refresh, 300);
    }).catch(function () { setTimeout(refresh, 300); });
  });

  // Install asks first (data-confirm), and a button that asks first is
  // not held by its form's typed fields (widgets.js): the window is
  // judged here, before the question, so a wrong one is said where it
  // is typed.
  doc.addEventListener('click', function (e) {
    var btn = e.target.closest && e.target.closest('#upd-install');
    if (!btn || !window.ConsoleWidgets) return;
    var form = btn.closest('form');
    if (form && !window.ConsoleWidgets.check(form)) {
      e.preventDefault();
      e.stopImmediatePropagation();
    }
  }, true);

  setInterval(tick, 1000);
  tick();
  schedule();
}());
