// policy.js: the rule builder's form, and the small behaviours of the
// review and change pages. The rows and every decision come from the
// server; this fills a form from a row, asks the server what FWL the
// form writes, and sends edits to /policy/rules/edit.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }
  function $$(sel, el) {
    return Array.prototype.slice.call((el || doc).querySelectorAll(sel));
  }

  var form = $('#rule-form');
  var table = $('#rules-table');
  var selected = null;

  function field(name) { return form ? form.elements[name] : null; }

  function setMode(row) {
    selected = row;
    if (!form) { showReadOnly(row); return; }
    var editing = Boolean(row);
    var editable = editing && row.dataset.editable === 'true';
    var isDefault = editing && row.dataset.default === 'true';
    $('#rule-title').textContent = !editing
        ? 'Add a rule to ' + form.dataset.zone
        : (editable ? 'Rule ' : 'Statement ') + row.dataset.row + ' of ' +
          form.dataset.zone;
    $('#rule-fields').hidden = editing && !editable;
    $('#rule-foreign').hidden = !editing || editable;
    if (editing && !editable) {
      var code = $('#rule-foreign-code');
      code.textContent = row.dataset.text;
      delete code.dataset.fwlDone;
      window.Fwl.paint($('#rule-foreign'));
      $('#rule-foreign-link').href = '/policy/editor?line=' +
                                     row.dataset.line;
    }
    field('index').value = editing ? row.dataset.row : '';
    $$('[data-when]', form).forEach(function (el) {
      var w = el.dataset.when;
      el.hidden = !((w === 'add' && !editing) ||
                    (w === 'edit' && editing && editable) ||
                    (w === 'row' && editing && !isDefault) ||
                    (w === 'any-row' && editing));
    });
    var up = $('[data-op="up"]', form), down = $('[data-op="down"]', form);
    if (up) up.disabled = !editing || row.dataset.up !== 'true';
    if (down) down.disabled = !editing || row.dataset.down !== 'true';
    if (editing && editable) {
      fill(JSON.parse(row.dataset.rule), row.dataset.comment);
    } else if (!editing) {
      fill(prefill() || { action: 'allow', proto: 'tcp', src_kind: 'any' },
           (prefill() || {}).comment || '');
    }
    var err = $('[data-error]', form);
    if (err) err.hidden = true;
    sync();
    preview();
  }

  function showReadOnly(row) {
    var box = $('#rule-readonly');
    if (!box || !row) return;
    var code = $('#rule-readonly-code');
    code.textContent = row.dataset.text;
    delete code.dataset.fwlDone;
    window.Fwl.paint(box);
    $('#rule-readonly-note').textContent =
        (row.dataset.comment ? row.dataset.comment + ' ' : '') +
        '(line ' + row.dataset.line + ')';
  }

  var prefilled = false;
  function prefill() {
    if (prefilled || !form || form.dataset.hasPrefill !== 'true') return null;
    try {
      var p = JSON.parse(form.dataset.prefill);
      if (!p.action) return null;
      if (!p.proto) p.proto = 'any';
      p.src_kind = p.src ? 'address' : 'any';
      return p;
    } catch (e) { return null; }
  }

  function fill(rule, comment) {
    ['action', 'counter', 'proto', 'src_kind', 'dst', 'ports', 'limit']
      .forEach(function (k) {
        if (field(k)) field(k).value = rule[k] || (k === 'proto' ? 'any' : '');
      });
    if (!field('src_kind').value) field('src_kind').value = 'any';
    var kind = field('src_kind').value;
    field('src').value = kind === 'address' ? (rule.src || '') : '';
    if (field('src_table')) {
      field('src_table').value = kind === 'table' ? (rule.src || '') : '';
    }
    field('comment').value = comment || '';
  }

  // What the form says, in the names the server reads.
  function values() {
    var v = {};
    ['op', 'zone', 'index', 'position', 'action', 'counter', 'proto',
     'src_kind', 'dst', 'ports', 'limit', 'comment'].forEach(function (k) {
      if (field(k)) v[k] = field(k).value;
    });
    v.src = v.src_kind === 'table'
        ? (field('src_table') ? field('src_table').value : '')
        : field('src').value;
    return v;
  }

  // Show the inputs that mean something for what is chosen.
  function sync() {
    if (!form) return;
    var v = values();
    $('#f-counter').hidden = v.action !== 'count';
    $('#f-limit').hidden = v.action === 'count';
    $('#f-src').hidden = v.src_kind !== 'address';
    var st = $('#f-src-table');
    if (st) st.hidden = v.src_kind !== 'table';
    $('#f-ports').hidden = v.proto !== 'tcp' && v.proto !== 'udp';
    if (v.proto !== 'tcp' && v.proto !== 'udp') field('ports').value = '';
  }

  var previewTimer = null;
  function preview() {
    if (!form) return;
    clearTimeout(previewTimer);
    previewTimer = setTimeout(function () {
      var out = $('#rule-preview');
      var note = $('#rule-preview-note');
      window.Console.postJson('/policy/rules/preview', values())
        .then(function (j) {
          if (j.ok) {
            var c = values().comment.trim();
            out.textContent = (c ? '# ' + c + '\n' : '') + j.fwl;
            delete out.dataset.fwlDone;
            out.innerHTML = out.textContent.split('\n')
                .map(window.Fwl.html).join('\n');
            note.textContent = '';
            note.hidden = true;
          } else {
            out.textContent = '';
            note.textContent = j.error;
            note.hidden = false;
          }
        });
    }, 150);
  }

  function send(op) {
    var body = values();
    body.op = op;
    var err = $('[data-error]', form);
    err.hidden = true;
    window.Console.postJson('/policy/rules/edit', body).then(function (j) {
      if (j.ok) { location.href = j.next || location.href; return; }
      err.textContent = j.error;
      err.hidden = false;
    });
  }

  function initBuilder() {
    if (!table) return;
    doc.addEventListener('console:row', function (e) {
      if (e.target.closest('#rules-table')) setMode(e.target);
    });
    if (form) {
      form.addEventListener('input', function () { sync(); preview(); });
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        send(selected ? 'replace' : 'add');
      });
      $$('[data-op]', form).forEach(function (b) {
        b.addEventListener('click', function () {
          var op = b.dataset.op;
          if (op === 'new') { clearSelection(); setMode(null); return; }
          if (op === 'remove' &&
              !window.confirm('Remove this statement from the candidate?')) {
            return;
          }
          send(op);
        });
      });
      // Alt+Up and Alt+Down move the selected rule.
      doc.addEventListener('keydown', function (e) {
        if (!e.altKey || !selected) return;
        if (e.key === 'ArrowUp' && selected.dataset.up === 'true') {
          e.preventDefault(); send('up');
        } else if (e.key === 'ArrowDown' &&
                   selected.dataset.down === 'true') {
          e.preventDefault(); send('down');
        }
      });
    }
    setMode(null);
  }

  function clearSelection() {
    $$('tr[aria-selected="true"]', table).forEach(function (r) {
      r.removeAttribute('aria-selected');
    });
    delete table.dataset.selected;
  }

  // A change that is waiting counts down between the server's answers.
  function initCountdown() {
    var el = $('[data-deadline]');
    if (!el) return;
    setInterval(function () {
      var left = Math.max(
          0, Math.round(parseInt(el.dataset.deadline, 10) -
                        Date.now() / 1000 +
                        parseFloat(el.dataset.skew || '0')));
      el.textContent = Math.floor(left / 60) + ':' +
                       (left % 60 < 10 ? '0' : '') + (left % 60);
    }, 500);
  }

  // Fragments re-fetched by console.js carry FWL to paint again.
  function repaint() { window.Fwl.paint(); }

  function init() {
    initBuilder();
    initCountdown();
    setInterval(repaint, 1000);
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
