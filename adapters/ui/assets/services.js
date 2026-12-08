// services.js: Network, DNS, NTP, Routes and Logging. The rows and
// every decision come from the server; this fills a sheet from the row
// that opened it, and asks for a log forwarding test. A save is posted
// to /network/edit by the console's own data-post: an edit of the
// system candidate, never a write to the box.
//
//   [data-sheet-fill="<id>"]  opens that sheet with the values of its
//                             data-form (JSON by field name; `exists`
//                             says it is a row being changed).
//   dialog[data-title-new], [data-title-edit]  its two titles; `{key}`
//                             in the second is that field's value.
//   [data-key-field]          the field that names the row: fixed
//                             while a row is changed.
//   [data-if-exists]          shown only while a row is changed.
//   [data-default]            what a field holds in a new row.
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

  function setField(el, value) {
    if (el.type === 'checkbox') { el.checked = Boolean(value); return; }
    var text = value === undefined || value === null ? '' : String(value);
    if (el.tagName === 'SELECT' && text !== '') {
      // A row's own value is offered even where the list is of what is
      // still free (the zone of the forwarder being changed).
      var has = $$('option', el).some(function (o) {
        return o.value === text;
      });
      if (!has) {
        var opt = doc.createElement('option');
        opt.value = text;
        opt.textContent = text;
        opt.dataset.own = 'true';
        el.insertBefore(opt, el.firstChild);
      }
    }
    el.value = text;
  }

  function open(opener) {
    var sheet = doc.getElementById(opener.dataset.sheetFill);
    if (!sheet) return;
    var v = formOf(opener);
    var exists = Boolean(v.exists);
    var form = $('form', sheet);
    // An option put in for the last row that was changed goes again.
    $$('option[data-own]', form).forEach(function (o) { o.remove(); });
    $$('[name]', form).forEach(function (el) {
      var value = v[el.name];
      if (value === undefined && !exists && el.dataset.default) {
        value = el.dataset.default;
      }
      if (value === undefined && el.tagName === 'SELECT' && !exists) {
        el.selectedIndex = 0;
        return;
      }
      setField(el, value);
    });
    $$('[data-key-field]', form).forEach(function (el) {
      if (el.tagName === 'SELECT') { el.disabled = exists; } else {
        el.readOnly = exists;
      }
    });
    $$('[data-if-exists]', sheet).forEach(function (el) {
      el.hidden = !exists;
    });
    var title = $('[data-title]', sheet);
    if (title) {
      title.textContent = exists
          ? (sheet.dataset.titleEdit || '').replace(
              /\{(\w+)\}/g, function (m, key) { return v[key] || ''; })
          : (sheet.dataset.titleNew || '');
    }
    var box = $('[data-error]', sheet);
    if (box) box.hidden = true;
    window.Console.openSheet(sheet, opener);
  }

  // One line into the box's log, and what to look for at the collector.
  function logTest(button) {
    var out = $('#log-test-result');
    button.disabled = true;
    window.Console.postJson('/network/logging/test', {}).then(function (j) {
      button.disabled = false;
      out.hidden = false;
      out.dataset.state = j.ok ? 'info' : 'bad';
      out.textContent = j.ok
          ? 'A line was written to this box\'s log at ' + j.at +
            ': "' + j.line + '". It is copied to ' + j.to +
            ': look for ' + j.token + ' there.'
          : (j.error || 'The box did not say why it wrote no line.');
      out.scrollIntoView({ block: 'nearest' });
    }).catch(function () {
      button.disabled = false;
      out.hidden = false;
      out.dataset.state = 'bad';
      out.textContent = 'The dashboard did not answer.';
    });
  }

  function init() {
    var page = $('[data-service-page]');
    if (!page) return;
    page.addEventListener('click', function (e) {
      var opener = e.target.closest('[data-sheet-fill]');
      if (opener) { open(opener); return; }
      var test = e.target.closest('[data-log-test]');
      if (test) logTest(test);
    });
    // A sheet has no submit button (a save is a data-post): Enter in a
    // field presses Save, and never submits the form to the page.
    doc.addEventListener('submit', function (e) {
      var sheetForm = e.target.closest('.c-sheet form');
      if (sheetForm && page.contains(sheetForm)) e.preventDefault();
    });
    page.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter' || e.target.tagName !== 'INPUT') return;
      var sheetForm = e.target.closest('.c-sheet form');
      if (!sheetForm) return;
      e.preventDefault();
      var go = $('button[data-save]', sheetForm);
      if (go) go.click();
    });
    doc.documentElement.dataset.servicesReady = 'true';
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
