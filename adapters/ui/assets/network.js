// network.js: Network, Interfaces and Network, Change. The rows and
// every decision come from the server; this opens the port the URL
// names, shows the bar for a selection of ports, and sends the edits
// that are about several of them. A zone is a policy edit
// (/network/zone), an address or a service zone a system edit
// (/network/edit): both go into a candidate, never to the box.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }
  function $$(sel, el) {
    return Array.prototype.slice.call((el || doc).querySelectorAll(sel));
  }

  function showError(text) {
    var box = $('#if-error');
    if (!box) return;
    box.textContent = text;
    box.hidden = !text;
    if (text) box.scrollIntoView({ block: 'nearest' });
  }

  function post(body) {
    showError('');
    return window.Console.postJson('/network/zone', body).then(function (j) {
      if (j.ok) { location.href = j.next || location.href; return; }
      showError(j.error || 'It did not work.');
    });
  }

  function sentence(names) {
    return names.length <= 6 ? names.join(', ')
        : names.slice(0, 6).join(', ') + ' and ' + (names.length - 6) +
          ' more';
  }

  // The bar for a selection: what is ticked, and the zone to put it in.
  function initBulk(table) {
    var bar = $('#if-bulk');
    if (!bar) return;
    var rows = window.Select.rows(table);
    var picked = [];
    table.addEventListener('console:selection', function (e) {
      picked = e.detail.values;
      bar.hidden = picked.length === 0;
    });
    $('#bulk-clear').addEventListener('click', function () { rows.clear(); });
    $('#bulk-assign').addEventListener('click', function () {
      var zone = $('#bulk-zone input[name="zone"]').value;
      if (!zone) { showError('Choose the zone to filter them in.'); return; }
      post({ op: 'assign', zone: zone, ifaces: picked });
    });
    $('#bulk-unassign').addEventListener('click', function () {
      window.Console.ask({
        title: 'Take ' + picked.length + ' port' +
               (picked.length === 1 ? '' : 's') + ' out of the policy?',
        text: sentence(picked),
        effect: 'No zone lists them any more, so once your candidate is ' +
                'applied the firewall filters nothing on them. It is a ' +
                'policy change: nothing changes on the box until the ' +
                'candidate is reviewed, applied and confirmed.',
        kind: 'danger',
        ok: 'Take out, in the candidate',
      }).then(function (yes) {
        if (yes) post({ op: 'unassign', ifaces: picked });
      });
    });
    $('#bulk-new').addEventListener('click', function () {
      var names = [];
      try {
        names = JSON.parse($('#interfaces-page').dataset.zones)
            .map(function (z) { return z.value; });
      } catch (e) { names = []; }
      window.Console.ask({
        title: 'New zone for ' + picked.length + ' port' +
               (picked.length === 1 ? '' : 's'),
        text: sentence(picked),
        effect: 'The zone and an @xdp block that drops everything go ' +
                'into your policy candidate: a new zone filters from its ' +
                'first packet, and you add what it allows in Policy, ' +
                'Rules. Nothing changes on the box until the candidate ' +
                'is reviewed, applied and confirmed.',
        ok: 'Add to candidate',
        fields: [{
          name: 'zone', label: 'Name', placeholder: 'dmz',
          hint: 'Lowercase letters, digits and _, starting with a letter.',
          validate: function (v) {
            v = v.trim();
            if (!v) return 'The zone needs a name.';
            if (!/^[a-z_][a-z0-9_]{0,62}$/.test(v)) {
              return 'Only lowercase letters, digits and _, starting ' +
                     'with a letter.';
            }
            if (names.indexOf(v) >= 0) {
              return 'The policy already declares a zone ' + v + '.';
            }
            return '';
          },
          normalise: function (v) { return v.trim(); },
        }],
      }).then(function (got) {
        if (got) post({ op: 'new', zone: got.zone, ifaces: picked });
      });
    });
  }

  // The dock's forms: what applies to "static" shows only for it, and
  // Enter in a field presses the form's button.
  function initDetail() {
    doc.addEventListener('change', function (e) {
      var mode = e.target.closest('[data-address-mode]');
      if (!mode) return;
      mode.closest('form').querySelectorAll('[data-address-static]')
          .forEach(function (field) {
            field.hidden = mode.value !== 'static';
          });
    });
    doc.addEventListener('submit', function (e) {
      var form = e.target.closest('.c-detail form');
      if (!form) return;
      e.preventDefault();
      var go = $('button.c-btn-solid[data-post], button[data-post]', form);
      if (go) go.click();
    });
  }

  // A change that was live when the page was served and is not any
  // more (confirmed elsewhere, reverted, or its window ran out): the
  // page as it is offers a Confirm that no longer means anything.
  function initReview() {
    var live = $('#net-live');
    if (!live || live.dataset.live !== 'true') return;
    live.addEventListener('console:polled', function () {
      var now = $('#net-live-state', live);
      if (now && now.dataset.live !== 'true') location.reload();
    });
  }

  function init() {
    initDetail();
    initReview();
    var page = $('#interfaces-page');
    var table = $('#if-table');
    if (!page || !table) return;
    initBulk(table);
    // The port the URL names opens in the dock, on the page it is on.
    var want = page.dataset.iface;
    if (want) {
      var row = $('tr[data-row="' + CSS.escape(want) + '"]', table);
      if (row) {
        if (row.hidden) {
          var filter = $('#if-filter');
          filter.value = want;
          filter.dispatchEvent(new Event('input', { bubbles: true }));
        }
        setTimeout(function () { row.click(); }, 120);
      }
    }
    doc.documentElement.dataset.networkReady = 'true';
  }

  // After select.js, whichever of the two the browser ran first.
  function start() {
    if (window.Select && window.Console) { init(); return; }
    setTimeout(start, 20);
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
