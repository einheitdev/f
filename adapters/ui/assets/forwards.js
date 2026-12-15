// forwards.js: Policy, Forwards. The rows and every decision come from
// the server; this fills the sheet from the row that opened it and
// lets Enter press Save. A save is posted to /policy/forwards/edit by
// the console's own data-post: an edit of the policy candidate, never
// a write to the box.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }

  function formOf(el) {
    try { return JSON.parse(el.dataset.form || '{}'); } catch (e) {
      return {};
    }
  }

  function open(opener) {
    var sheet = $('#forward-sheet');
    if (!sheet) return;
    var v = formOf(opener);
    var form = $('#forward-form');
    var fresh = Boolean(v.new);
    form.elements.was_proto.value = fresh ? '' : v.was_proto;
    form.elements.was_port.value = fresh ? '' : v.was_port;
    if (!fresh) form.elements.zone.value = v.zone;
    // A forward stays on the zone it arrives on: moving one is
    // removing it there and adding it elsewhere, two edits to read.
    form.elements.zone.disabled = !fresh;
    form.elements.proto.value = fresh ? 'tcp' : v.proto;
    form.elements.port.value = fresh ? '' : v.port;
    form.elements.target.value = fresh ? '' : v.target;
    form.elements.target_port.value =
        fresh || v.target_port === v.port ? '' : v.target_port;
    form.elements.from.value = fresh ? '' : (v.from || '');
    form.elements.hairpin.checked = !fresh && Boolean(v.hairpin);
    form.elements.hairpin_public.value =
        fresh ? '' : (v.hairpin_public || '');
    $('#forward-title').textContent = fresh
        ? 'New port forward'
        : 'Forward of ' + v.proto + '/' + v.port + ' on ' + v.zone;
    var box = $('[data-error]', sheet);
    if (box) box.hidden = true;
    window.Console.openSheet(sheet, opener);
  }

  function init() {
    var page = $('#forwards-page');
    if (!page) return;
    page.addEventListener('click', function (e) {
      var opener = e.target.closest('[data-forward]');
      if (opener) open(opener);
    });
    var form = $('#forward-form');
    if (form) {
      // A disabled select is not among a form's values: the zone of a
      // forward being changed is still said.
      $('#forward-save').addEventListener('click', function () {
        form.elements.zone.disabled = false;
      }, true);
      form.addEventListener('submit', function (e) { e.preventDefault(); });
      form.addEventListener('keydown', function (e) {
        if (e.key !== 'Enter' || e.target.tagName !== 'INPUT') return;
        e.preventDefault();
        $('#forward-save').click();
      });
    }
    doc.documentElement.dataset.forwardsReady = 'true';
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
