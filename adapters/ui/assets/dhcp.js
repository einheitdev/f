// dhcp.js: Network, DHCP. The rows and every decision come from the
// server; this fills the two sheets from the row that opened them
// (a server's settings, a reservation) and gathers the option rows
// into the one field the server reads. Everything is posted to
// /network/edit by the console's own data-post: an edit of the
// system candidate, never a write to the box.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }
  function $$(sel, el) {
    return Array.prototype.slice.call((el || doc).querySelectorAll(sel));
  }

  function formOf(el) {
    try { return JSON.parse(el.dataset.form || '{}'); } catch (e) {
      return {};
    }
  }

  function clearError(sheet) {
    var box = $('[data-error]', sheet);
    if (box) box.hidden = true;
  }

  // ---- a server's options: rows of number and value ---------------------

  function addOption(code, value) {
    var row = $('#dhcp-option-row').content.firstElementChild
        .cloneNode(true);
    $('[data-option-code]', row).value = code || '';
    $('[data-option-value]', row).value = value || '';
    $('#dhcp-options').appendChild(row);
    return row;
  }

  // The rows as the server reads them: one `<number> <value>` a line.
  // A row with neither is no row; one with only half is sent as it
  // is, and the server says what is missing.
  function gatherOptions() {
    var lines = [];
    $$('#dhcp-options [data-option]').forEach(function (row) {
      var code = $('[data-option-code]', row).value.trim();
      var value = $('[data-option-value]', row).value.trim();
      if (code || value) lines.push((code || '?') + ' ' + value);
    });
    $('#dhcp-server-form input[name="options"]').value = lines.join('\n');
  }

  // ---- the server sheet ---------------------------------------------------

  function openServer(opener) {
    var sheet = $('#dhcp-server-sheet');
    if (!sheet) return;
    var v = formOf(opener);
    var form = $('#dhcp-server-form');
    var exists = Boolean(v.exists);
    var pick = $('[data-zone-pick]', form);
    $('#dhcp-zone-pick').hidden = exists;
    form.elements.zone.value = exists ? v.zone : (pick ? pick.value : '');
    ['ranges', 'lease', 'gateway', 'dns', 'ntp', 'domain', 'search']
        .forEach(function (name) {
          form.elements[name].value = v[name] || '';
        });
    form.elements.static_only.value = v.static_only ? 'true' : '';
    $('#dhcp-options').textContent = '';
    (v.options || '').split('\n').forEach(function (line) {
      line = line.trim();
      if (!line) return;
      var gap = line.indexOf(' ');
      addOption(gap < 0 ? line : line.slice(0, gap),
                gap < 0 ? '' : line.slice(gap + 1));
    });
    addOption('', '');
    $('#dhcp-server-title').textContent = exists
        ? 'DHCP server on ' + v.zone : 'New DHCP server';
    $('#dhcp-server-note').textContent = exists && v.subnet
        ? 'It serves ' + v.subnet + ' from ' + v.address + '.' : '';
    var off = $('#dhcp-server-off');
    off.hidden = !exists;
    off.dataset.confirm = 'Remove the DHCP server on ' + v.zone + '?';
    clearError(sheet);
    window.Console.openSheet(sheet, opener);
  }

  // ---- the reservation sheet ----------------------------------------------

  function openReservation(opener) {
    var sheet = $('#dhcp-reservation-sheet');
    if (!sheet) return;
    var v = formOf(opener);
    var form = $('#dhcp-reservation-form');
    ['mac', 'was', 'address', 'hostname'].forEach(function (name) {
      form.elements[name].value = v[name] || '';
    });
    $('#dhcp-reservation-title').textContent =
        v.was ? 'Reservation of ' + v.was
        : (v.mac ? 'Make ' + v.address + ' static' : 'New reservation');
    clearError(sheet);
    window.Console.openSheet(sheet, opener);
  }

  function init() {
    var page = $('#dhcp-page');
    if (!page) return;
    // Delegated: the lease list is fetched again every few seconds,
    // and its buttons with it.
    page.addEventListener('click', function (e) {
      var server = e.target.closest('[data-dhcp-server]');
      if (server) { openServer(server); return; }
      var res = e.target.closest('[data-dhcp-reservation], ' +
                                 '[data-dhcp-reserve]');
      if (res) { openReservation(res); return; }
      if (e.target.closest('#dhcp-option-add')) {
        $('[data-option-code]', addOption('', '')).focus();
      }
    });
    var form = $('#dhcp-server-form');
    if (form) {
      var pick = $('[data-zone-pick]', form);
      if (pick) {
        pick.addEventListener('change', function () {
          form.elements.zone.value = pick.value;
        });
      }
      // Before the console's own handler reads the form's values.
      $('#dhcp-server-save').addEventListener('click', gatherOptions,
                                              true);
    }
    // Enter in a field presses the sheet's Save. The sheets have no
    // submit button (a save is a data-post), so the browser would do
    // nothing with it, or submit the form to the page's own URL.
    doc.addEventListener('submit', function (e) {
      var sheetForm = e.target.closest('.c-sheet form');
      if (sheetForm && page.contains(sheetForm)) e.preventDefault();
    });
    page.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter' || e.target.tagName !== 'INPUT') return;
      var sheetForm = e.target.closest('.c-sheet form');
      if (!sheetForm) return;
      e.preventDefault();
      var go = $('button.c-btn-solid[data-post]', sheetForm);
      if (go) go.click();
    });
    // Make static, from Traffic, Leases: the sheet opens with the
    // lease's own values, once (the address bar forgets the asking).
    var q = new URLSearchParams(location.search);
    if (q.get('reserve') && $('#dhcp-reservation-sheet') &&
        page.dataset.mayChange === 'true') {
      var asked = doc.createElement('span');
      asked.dataset.form = JSON.stringify({
        mac: q.get('reserve'), was: '', address: q.get('address') || '',
        hostname: q.get('hostname') || ''
      });
      history.replaceState(null, '', location.pathname);
      openReservation(asked);
    }
    doc.documentElement.dataset.dhcpReady = 'true';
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
