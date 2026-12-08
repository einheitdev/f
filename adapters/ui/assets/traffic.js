// traffic.js: Traffic. On Drops, the zone picker in the toolbar:
// choosing a zone makes it the page's zone filter, which is a chip
// like any other and is taken away by its own button. On Connections,
// "Forget all" behind a word that has to be typed, and Enter in the
// timeouts sheet.
(function () {
  'use strict';
  var doc = document;

  function initDrops() {
    var picker = doc.querySelector('#drops-zone');
    if (!picker) return;
    var input = picker.querySelector('input[name="zone"]');
    input.addEventListener('change', function () {
      if (!input.value) return;
      var q = new URLSearchParams(location.search);
      q.delete('zone');
      q.append('zone', input.value);
      location.search = q.toString();
    });
  }

  // Every flow at once is asked for in words: the dialog's button does
  // nothing until the word is typed, and the server checks it again.
  function forgetAll(button) {
    var word = button.dataset.word;
    window.Console.ask({
      title: 'Forget every tracked flow?',
      kind: 'immediate',
      effect: 'fd forgets them at once: there is no confirm window and ' +
          'nothing to revert. Under a stateful policy every open ' +
          'connection through this box stalls until its ends give up ' +
          'or start again, the one this page is served over included.',
      ok: 'Forget every flow',
      fields: [{
        name: 'confirm',
        label: 'Type "' + word + '" to do it',
        placeholder: word,
        validate: function (value) {
          return value.trim() === word ? '' : 'Type the two words: ' + word;
        },
        normalise: function (value) { return value.trim(); },
      }],
    }).then(function (got) {
      if (!got) return;
      window.Console.postJson('/traffic/conntrack/forget',
                              { all: true, confirm: got.confirm })
          .then(function (j) {
            if (j.ok) { location.reload(); return; }
            window.Console.ask({
              title: 'It did not work',
              text: j.error || 'The box did not say why.',
              ok: 'Close', cancel: 'Dismiss',
            });
          });
    });
  }

  function initConnections() {
    var sheet = doc.querySelector('#ct-settings-sheet');
    doc.addEventListener('click', function (e) {
      var all = e.target.closest('[data-forget-all]');
      if (all) forgetAll(all);
    });
    if (!sheet) return;
    // The sheet has no submit button (a save is a data-post): Enter in
    // a field presses Save, and never submits the form to the page.
    sheet.addEventListener('submit', function (e) { e.preventDefault(); });
    sheet.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter' || e.target.tagName !== 'INPUT') return;
      e.preventDefault();
      var go = sheet.querySelector('button.c-btn-solid[data-post]');
      if (go) go.click();
    });
  }

  function init() {
    initDrops();
    initConnections();
    doc.documentElement.dataset.trafficReady = 'true';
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
