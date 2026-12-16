// policy.js: the rule builder's form, and the small behaviours of the
// review and change pages. The rows and every decision come from the
// server; this fills a form from a row, asks the server what FWL the
// form writes, and sends edits to /policy/rules/edit.
//
// The form is a sheet over the list (console.js, openSheet): "Add
// rule" opens it empty, a click on a rule or Enter on the selected one
// opens it on that rule. A rule is moved by its grip (pointer or
// keyboard), by Alt+Up and Alt+Down when it is selected, by the
// sheet's buttons, and where there is neither a mouse nor an Alt key
// by the two arrows on the rule itself.
//
// The sheet writes a rule as the form or as FWL, and the switch carries
// what is written across both ways: the form's rule into the editor,
// the editor's FWL read back into the form (/policy/rules/parse). A
// rule opens as the form when the form holds it as written, unless FWL
// was the last choice; a statement the form cannot hold opens as FWL,
// and its Form button says why.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }
  function $$(sel, el) {
    return Array.prototype.slice.call((el || doc).querySelectorAll(sel));
  }

  var form = $('#rule-form');
  var table = $('#rules-table');
  var sheet = $('#rule-sheet');
  var selected = null;
  // FWL typed or pasted instead of the form (`raw`), in a small FWL
  // editor (fwl-code.js) made the first time it is shown.
  var raw = false;
  var rawEd = null;
  // The FWL last in the editor and what the form said then: switching
  // from a form nobody changed back to FWL gives that text again, as it
  // was written, and not the form's rendering of it.
  var lastRaw = null;
  // Form or FWL, as the person last chose it with the switch: what a
  // rule the form can hold opens in.
  var MODE_KEY = 'f:rules:mode';
  // The editor holds an existing rule's FWL, not a draft of a new one.
  var rawHoldsRow = false;

  function field(name) { return form ? form.elements[name] : null; }

  function keptMode() {
    try { return localStorage.getItem(MODE_KEY); } catch (e) { return null; }
  }
  function keepMode(mode) {
    // In private mode it is not kept.
    try { localStorage.setItem(MODE_KEY, mode); } catch (e) { return; }
  }

  // What the form says, to tell whether it changed since.
  function formState() { return JSON.stringify(values()); }

  // Why the form cannot hold the FWL in the editor, as the server said
  // it of the statement the sheet opened on; '' once that text changed
  // or for a new rule, when only trying says.
  var formReason = '';

  function formWhy(row) { return row ? row.dataset.formWhy || '' : ''; }

  // The server's reason as a sentence of its own.
  function sentence(why) {
    var s = String(why || '').trim();
    if (!s) return '';
    s = s.charAt(0).toUpperCase() + s.slice(1);
    return /[.!?]$/.test(s) ? s : s + '.';
  }

  // The Form button as available, or as not with its reason.
  function showFormButton() {
    var b = $('#rule-mode [data-mode="form"]');
    if (!b) return;
    if (formReason) {
      b.setAttribute('aria-disabled', 'true');
      b.dataset.tip = sentence(formReason);
    } else {
      b.removeAttribute('aria-disabled');
      delete b.dataset.tip;
    }
  }

  // The line under the switch: why it did not switch, or nothing.
  function modeNote(text) {
    var note = $('#rule-mode-note');
    if (!note) return;
    note.textContent = text || '';
    note.hidden = !text;
    note.dataset.state = text ? 'bad' : '';
  }

  // The sheet as Form or FWL (`raw`) for `selected`; fills nothing.
  function showMode() {
    var row = selected;
    var editing = Boolean(row);
    var editable = editing && row.dataset.editable === 'true';
    var isDefault = editing && row.dataset.default === 'true';
    $('#rule-title').textContent = !editing
        ? (raw ? 'Add FWL to ' : 'Add a rule to ') + form.dataset.zone
        : (editable ? 'Rule ' : 'Statement ') + row.dataset.row + ' of ' +
          form.dataset.zone;
    $('#rule-fields').hidden = raw;
    $('#rule-raw-pane').hidden = !raw;
    $('#rule-preview-col').hidden = raw;
    $$('#rule-mode [data-mode]').forEach(function (b) {
      b.setAttribute('aria-pressed',
                     String((b.dataset.mode === 'fwl') === raw));
    });
    // A statement the form cannot hold has no form to switch to, and
    // the switch says why rather than doing nothing.
    showFormButton();
    $('#raw-position-field').hidden = editing;
    $('#rule-raw-open').hidden = !editing;
    if (editing) {
      $('#rule-raw-link').href = '/policy/editor?line=' + row.dataset.line;
    }
    $$('[data-when]', form).forEach(function (el) {
      var w = el.dataset.when;
      el.hidden = !((w === 'add' && !editing && !raw) ||
                    (w === 'edit' && editing && !raw) ||
                    (w === 'raw' && raw) ||
                    (w === 'raw-add' && raw && !editing) ||
                    (w === 'raw-edit' && raw && editing) ||
                    (w === 'row' && editing && !isDefault) ||
                    (w === 'any-row' && editing));
    });
  }

  // The sheet on `row` (null: a new rule), as FWL when `asRaw` is
  // true, as the form when it is false, and when it is not given as
  // the form if the form holds the rule as written and FWL was not the
  // last choice.
  function setMode(row, asRaw) {
    selected = row;
    if (!form) { showReadOnly(row); return; }
    var editing = Boolean(row);
    var editable = editing && row.dataset.editable === 'true';
    if (asRaw === undefined) {
      // A statement the form does not hold as written opens as FWL.
      raw = (editing && !editable) || keptMode() === 'fwl';
    } else {
      raw = Boolean(asRaw);
    }
    if (editing && !editable) raw = true;
    if (editing && editable) {
      fill(JSON.parse(row.dataset.rule), row.dataset.comment);
    } else if (!editing) {
      fill(prefill() || { action: 'allow', proto: 'tcp', src_kind: 'any' },
           (prefill() || {}).comment || '');
    }
    lastRaw = editing
        ? { text: row.dataset.source || row.dataset.text,
            form: editable ? formState() : null }
        : null;
    formReason = formWhy(row);
    // A new rule never starts from the FWL of the rule last open.
    if (!editing && rawEd && rawHoldsRow) rawEd.set('');
    rawHoldsRow = false;
    if (raw) {
      var ed = rawEditor();
      if (ed && editing) {
        ed.set(lastRaw.text);
        rawHoldsRow = true;
      }
      showRawDiagnostics([]);
    }
    field('index').value = editing ? row.dataset.row : '';
    showMode();
    modeNote('');
    var up = $('[data-op="up"]', form), down = $('[data-op="down"]', form);
    if (up) up.disabled = !editing || row.dataset.up !== 'true';
    if (down) down.disabled = !editing || row.dataset.down !== 'true';
    var err = $('[data-error]', form);
    if (err) err.hidden = true;
    sync();
    preview();
  }

  function showReadOnly(row) {
    var box = $('#rule-readonly');
    if (!box || !row) return;
    $('#rule-title').textContent =
        (row.dataset.editable === 'true' ? 'Rule ' : 'Statement ') +
        row.dataset.row;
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
      // A table just made for this rule: a drop of whatever is in it.
      if ((p.src_table || p.dst_table) && !p.action) p.action = 'drop';
      if (!p.action) return null;
      if (!p.proto) p.proto = 'any';
      p.src_kind = p.src ? 'address' : 'any';
      if (p.src_table) { p.src_kind = 'table'; p.src = p.src_table; }
      p.dst_kind = 'any';
      if (p.dst_table) { p.dst_kind = 'table'; p.dst = p.dst_table; }
      return p;
    } catch (e) { return null; }
  }

  function fill(rule, comment) {
    ['action', 'counter', 'upstream', 'proto', 'src_kind', 'dst_kind',
     'ports', 'limit', 'name_field', 'name_op', 'name']
      .forEach(function (k) {
        if (!field(k)) return;
        // A proxy not in the list keeps the list's first.
        if (k === 'upstream' && !rule[k]) return;
        var empty = k === 'proto' ? 'any'
            : k === 'name_field' ? 'none' : k === 'name_op' ? '==' : '';
        field(k).value = rule[k] || empty;
      });
    ['src', 'dst'].forEach(function (side) {
      var which = field(side + '_kind');
      // A row from before the form could name a table says only `dst`.
      if (!which.value) which.value = rule[side] ? 'address' : 'any';
      var kind = which.value;
      field(side).value = kind === 'address' ? (rule[side] || '') : '';
      if (field(side + '_table')) {
        field(side + '_table').value =
            kind === 'table' ? (rule[side] || '') : '';
      }
    });
    field('comment').value = comment || '';
  }

  // What the form says, in the names the server reads.
  function values() {
    var v = {};
    ['op', 'zone', 'index', 'position', 'action', 'counter', 'upstream',
     'proto', 'src_kind', 'dst_kind', 'ports', 'limit', 'comment',
     'name_field', 'name_op', 'name']
      .forEach(function (k) {
        if (field(k)) v[k] = field(k).value;
      });
    ['src', 'dst'].forEach(function (side) {
      v[side] = v[side + '_kind'] === 'table'
          ? (field(side + '_table') ? field(side + '_table').value : '')
          : field(side).value;
    });
    return v;
  }

  // Show the inputs that mean something for what is chosen.
  function sync() {
    if (!form) return;
    var v = values();
    var named = !!v.name_field && v.name_field !== 'none';
    $('#f-counter').hidden = v.action !== 'count';
    // `proxy to`: the connection handed to a declared proxy, TCP to the
    // ports named, decided once like a rule by name.
    var proxied = v.action === 'proxy';
    var up = $('#f-upstream');
    if (up) up.hidden = !proxied;
    if (proxied && field('proto').value !== 'tcp') {
      field('proto').value = 'tcp';
    }
    // A rate limit counts packets, and a name is read once: a rule by
    // name, and a proxy rule, has none.
    $('#f-limit').hidden = v.action === 'count' || named || proxied;
    if (named || proxied) field('limit').value = '';
    $('#f-src').hidden = v.src_kind !== 'address';
    var st = $('#f-src-table');
    if (st) st.hidden = v.src_kind !== 'table';
    $('#f-dst').hidden = v.dst_kind !== 'address';
    var dt = $('#f-dst-table');
    if (dt) dt.hidden = v.dst_kind !== 'table';
    // By name: decided once per connection by f-l7, and its ports
    // default to the field's (443 for TLS, 80 for HTTP). A Host is
    // HTTP's, on TCP; a server name is TLS's on TCP or QUIC's on UDP,
    // and with no protocol chosen the rule holds both.
    var byName = !!v.name_field && v.name_field !== 'none';
    var nameProto = v.name_field === 'http.host' ? ['tcp']
        : ['any', 'tcp', 'udp'];
    if (byName && nameProto.indexOf(v.proto) < 0) {
      field('proto').value = nameProto[0];
      v.proto = nameProto[0];
    }
    var nf = $('#f-name');
    if (nf) {
      nf.hidden = !byName;
      $('#f-name-op').hidden = !byName;
      var input = field('name');
      input.placeholder = v.name_op === 'in' ? 'blocked_names'
          : v.name_op === 'ends_with' ? '.example.com' : 'www.example.com';
      // A table is a name of the policy's; a name or a suffix is the
      // server's to say, checked when the rule is.
      if (v.name_op === 'in') {
        input.dataset.w = 'ident';
      } else {
        delete input.dataset.w;
      }
      field('ports').placeholder = byName
          ? (v.name_field === 'http.host' ? '80' : '443')
          : '443, or 80, 443';
    }
    var ported = byName || v.proto === 'tcp' || v.proto === 'udp';
    $('#f-ports').hidden = !ported;
    if (!ported) field('ports').value = '';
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

  // ---- FWL typed or pasted ------------------------------------------------

  function rawEditor() {
    if (rawEd || !window.FwlCode) return rawEd;
    var host = $('#rule-raw');
    if (!host) return null;
    rawEd = window.FwlCode.small(host, {
      label: 'FWL for zone ' + form.dataset.zone,
      onSubmit: function () { sendRaw(true); },
      onChange: function () {
        showRawDiagnostics(null);
        // Changed FWL may be one the form holds: trying says.
        if (formReason && rawEd && lastRaw &&
            rawEd.text() !== lastRaw.text) {
          formReason = '';
          showFormButton();
          modeNote('');
        }
      },
    });
    // For the end-to-end test: what is in it, and putting text in.
    window.rulesRaw = rawEd;
    return rawEd;
  }

  // The compiler's word on what was given: on its lines in the editor,
  // and as a list under it. `null` clears the marks only.
  function showRawDiagnostics(list) {
    var ul = $('#rule-raw-diags');
    if (!ul) return;
    if (list === null) {
      if (rawEd) rawEd.diagnostics([]);
      return;
    }
    ul.textContent = '';
    var here = [];
    list.forEach(function (d) {
      var li = doc.createElement('li');
      var text = doc.createElement('span');
      text.className = d.severity === 'warning' ? 'c-warn' : 'c-bad';
      text.dataset.where = d.where || '';
      if (d.where === 'paste') {
        here.push(d);
        text.textContent = 'line ' + d.line + (d.col ? ':' + d.col : '') +
                           '  ' + d.message;
      } else {
        text.textContent = 'elsewhere in the policy' +
            (d.line ? ', line ' + d.line : '') + ': ' + d.message;
      }
      li.appendChild(text);
      ul.appendChild(li);
    });
    if (rawEd) rawEd.diagnostics(here);
  }

  // The FWL the form says, with its comment above it: a promise of
  // `{ok, text}`, or `{ok: false, error}` while the form makes no rule.
  function formFwl() {
    return window.Console.postJson('/policy/rules/preview', values())
      .then(function (j) {
        if (!j.ok) return { ok: false, error: j.error };
        var c = values().comment.trim();
        return { ok: true, text: (c ? '# ' + c + '\n' : '') + j.fwl };
      });
  }

  // Switch the sheet between Form and FWL, carrying what is written
  // across: the form's rule into the editor, the editor's FWL into the
  // form. A promise of whether it switched; when it did not, the line
  // under the switch says why.
  function setRaw(on) {
    if (!form) return Promise.resolve(false);
    if (on === raw) return Promise.resolve(true);
    var ed = rawEditor();
    modeNote('');
    if (on) {
      // From the form: the FWL as it was written while the form is as
      // it was, else what the form says now.
      var same = lastRaw && lastRaw.form !== null &&
                 lastRaw.form === formState();
      var done = function (text, note) {
        raw = true;
        if (ed && text !== null) {
          ed.set(text);
          rawHoldsRow = Boolean(selected);
        }
        showRawDiagnostics([]);
        showMode();
        modeNote(note || '');
        if (ed) ed.focus();
        return true;
      };
      if (same) return Promise.resolve(done(lastRaw.text));
      return formFwl().then(function (f) {
        if (f.ok) return done(f.text);
        // A form that makes no rule yet leaves the FWL as it was.
        return done(lastRaw ? lastRaw.text : null,
                    'The form makes no rule yet (' + f.error +
                    '), so the FWL is as it was.');
      });
    }
    // From FWL: what the editor holds, read into the form, or why the
    // form cannot hold it.
    var text = ed ? ed.text() : '';
    if (formReason) {
      modeNote(sentence(formReason));
      return Promise.resolve(false);
    }
    if (!text.trim() && !selected) {
      raw = false;
      showMode();
      return Promise.resolve(true);
    }
    return window.Console.postJson('/policy/rules/parse', { text: text })
      .then(function (j) {
        if (!j.ok) {
          modeNote(sentence(j.error));
          return false;
        }
        fill(j.rule, j.comment);
        raw = false;
        formReason = '';
        lastRaw = { text: text, form: formState() };
        showMode();
        sync();
        preview();
        return true;
      });
  }

  // Check the FWL (dry), or put it into the candidate. `text` is what
  // to send instead of the editor's.
  function sendRaw(dry, text) {
    var ed = rawEditor();
    if (!ed && text === undefined) return;
    var err = $('[data-error]', form);
    err.hidden = true;
    var body = {
      op: selected ? 'paste_replace' : 'paste',
      zone: form.dataset.zone,
      text: text === undefined ? ed.text() : text,
      dry: Boolean(dry),
    };
    if (selected) {
      body.index = parseInt(selected.dataset.row, 10);
    } else {
      body.position = parseInt(field('raw_position').value, 10) || 0;
    }
    form.dataset.rawState = 'checking';
    window.Console.postJson('/policy/rules/edit', body).then(function (j) {
      showRawDiagnostics(j.diagnostics || []);
      form.dataset.rawState = j.ok ? 'ok' : 'bad';
      if (j.ok && !dry) { location.href = j.next || location.href; return; }
      if (j.ok) {
        var ul = $('#rule-raw-diags');
        if (!(j.diagnostics || []).length) {
          var li = doc.createElement('li');
          li.textContent = 'fwl check: ok';
          ul.appendChild(li);
        }
        return;
      }
      err.textContent = j.error;
      err.hidden = false;
    });
  }

  // Where a refusal is said: in the sheet while it is open, above the
  // list when the edit came from the list itself.
  function errorBox() {
    return sheet && sheet.open ? $('[data-error]', form) : $('#rules-error');
  }

  function send(op) {
    var body = values();
    body.op = op;
    var err = errorBox();
    err.hidden = true;
    // A typed field that refuses its value says so where it stands
    // (widgets.js), and the rule is not sent. Moving or removing a
    // rule sends none of the form's fields.
    if ((op === 'add' || op === 'replace') && window.ConsoleWidgets &&
        !window.ConsoleWidgets.check($('#rule-form'))) {
      return;
    }
    window.Console.postJson('/policy/rules/edit', body).then(function (j) {
      if (j.ok) { location.href = j.next || location.href; return; }
      err.textContent = j.error;
      err.hidden = false;
      err.scrollIntoView({ block: 'nearest' });
    });
  }

  // The sheet on one rule, or empty for a new one. Closing it gives
  // the focus back to `opener`: the button that opened it, or the row.
  function openSheet(row, opener, asRaw) {
    setMode(row, asRaw);
    if (!sheet || (!form && !row)) return;
    window.Console.openSheet(
        sheet, opener || (row && ($('[data-edit]', row) || row)));
    if (raw && rawEd) setTimeout(function () { rawEd.focus(); }, 0);
  }

  function markSelected(row) {
    clearSelection();
    row.setAttribute('aria-selected', 'true');
    table.dataset.selected = row.dataset.row;
  }

  // "new table..." in the rule's table list: declare one in the same
  // candidate, and come back to the rule with it chosen.
  function initNewTable() {
    if (!window.Tables) return;
    ['src', 'dst'].forEach(function (side) {
      var select = field(side + '_table');
      var which = field(side + '_kind');
      if (!select || !which) return;
      // With no table declared the only choice is to make one.
      var offer = function () {
        if (select.value !== '__new__' || which.value !== 'table') return;
        var names = $$('option', select).map(function (o) {
          return o.value;
        });
        var kinds = [];
        try { kinds = JSON.parse(select.dataset.kinds); } catch (e) {
          kinds = [];
        }
        kinds = kinds.filter(function (k) { return k.by_rules; });
        window.Tables.create(kinds, names).then(function (done) {
          if (!done) {
            select.value = select.options[0].value;
            if (select.value === '__new__') which.value = 'any';
            sync();
            preview();
            return;
          }
          var v = values();
          location.href = '/policy/rules?zone=' +
              encodeURIComponent(form.dataset.zone) +
              '&' + side + '_table=' + encodeURIComponent(done.name) +
              '&action=' + encodeURIComponent(v.action || 'drop') +
              '&proto=' + encodeURIComponent(v.proto || 'any') +
              '&ports=' + encodeURIComponent(v.ports || '') +
              '&comment=' + encodeURIComponent(v.comment || '');
        });
      };
      select.addEventListener('change', offer);
      which.addEventListener('change', offer);
    });
  }

  function initBuilder() {
    if (!table) return;
    // A rule that is passed over (j, k) is selected; one that is
    // asked for (a click, Enter) opens in the sheet.
    doc.addEventListener('console:row', function (e) {
      if (!e.target.closest('#rules-table')) return;
      if (e.detail && e.detail.open) {
        openSheet(e.target);
      } else {
        setMode(e.target);
      }
    });
    table.addEventListener('click', function (e) {
      // "Insert FWL here": an empty FWL sheet above this rule.
      var ins = e.target.closest('[data-insert]');
      if (ins && form) {
        var at = ins.closest('tr');
        clearSelection();
        openSheet(null, ins, true);
        if (rawEd && !rawEd.text().trim()) rawEd.set('');
        field('raw_position').value = at.dataset.row;
        return;
      }
      var edit = e.target.closest('[data-edit]');
      var move = e.target.closest('[data-move]');
      var row = (edit || move) ? (edit || move).closest('tr') : null;
      if (!row) return;
      markSelected(row);
      if (edit) { openSheet(row, edit); return; }
      // One place up or down, as a move to that place: the page comes
      // back with the rule marked and in view, and with what the
      // policy's tests make of the new order.
      var from = parseInt(row.dataset.row, 10);
      var err = errorBox();
      err.hidden = true;
      window.Console.postJson('/policy/rules/edit', {
        op: 'move', zone: form.dataset.zone, index: from,
        to: from + (move.dataset.move === 'up' ? -1 : 1),
      }).then(function (j) {
        if (j.ok) { location.href = j.next || location.href; return; }
        err.textContent = j.error;
        err.hidden = false;
        err.scrollIntoView({ block: 'nearest' });
      });
    });
    doc.addEventListener('click', function (e) {
      var add = e.target.closest('[data-rule-add]');
      if (!add || !form) return;
      clearSelection();
      openSheet(null, add);
    });
    if (form) {
      form.addEventListener('input', function () { sync(); preview(); });
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        if (raw) { sendRaw(false); return; }
        // A statement the form took from FWL that was not written as
        // the form writes it: its place is replaced by what the form
        // says now, as FWL, since `replace` changes only rules written
        // the form's way.
        if (selected && selected.dataset.editable !== 'true') {
          if (window.ConsoleWidgets &&
              !window.ConsoleWidgets.check($('#rule-form'))) {
            return;
          }
          formFwl().then(function (f) {
            if (f.ok) { sendRaw(false, f.text); return; }
            var err = $('[data-error]', form);
            err.textContent = f.error;
            err.hidden = false;
          });
          return;
        }
        send(selected ? 'replace' : 'add');
      });
      $$('#rule-mode [data-mode]').forEach(function (b) {
        b.addEventListener('click', function () {
          var mode = b.dataset.mode;
          setRaw(mode === 'fwl').then(function (switched) {
            // The choice is kept only when it was one: a refused
            // switch is not a preference.
            if (switched) keepMode(mode);
          });
        });
      });
      var check = $('#raw-check');
      if (check) {
        check.addEventListener('click', function () { sendRaw(true); });
      }
      $$('[data-op]', form).forEach(function (b) {
        b.addEventListener('click', function () {
          var op = b.dataset.op;
          if (op === 'new') {
            clearSelection();
            setMode(null, raw);
            if (raw && rawEd) rawEd.set('');
            return;
          }
          if (op === 'remove') {
            window.Console.ask({
              title: 'Remove rule ' + selected.dataset.row + '?',
              text: selected.dataset.text,
              effect: 'The statement is taken out of your candidate, with ' +
                      'the comment above it. Nothing changes on the box ' +
                      'until the candidate is reviewed and applied.',
              kind: 'danger',
              ok: 'Remove',
            }).then(function (yes) { if (yes) send(op); });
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

  // ---- reordering by drag and drop ----------------------------------------

  // A rule is carried by its grip: with the pointer (mouse, pen or
  // touch) or from the keyboard (Space picks up, arrows move, Space
  // drops, Esc cancels). Where it would land is a line between two
  // rows; dropping sends one edit, `move`, and the server moves the
  // statement with its comments and nothing else.
  function initDrag() {
    if (!table || !form) return;
    var live = $('#rules-live');
    var drag = null;

    function say(text) { if (live) live.textContent = text; }
    function rows() {
      return $$('tr[data-row]', table).filter(function (r) {
        return $('[data-grip]', r);
      });
    }
    // The position the rule would have if dropped into slot `s`
    // (before the row now numbered s; count + 1 is after the last).
    function positionOf(slot) {
      return slot > drag.from ? slot - 1 : slot;
    }
    function slotOf(position) {
      return position > drag.from ? position + 1 : position;
    }

    function showLine() {
      var list = rows();
      var slot = slotOf(drag.to);
      var box = table.getBoundingClientRect();
      var y = slot <= list.length
          ? list[slot - 1].getBoundingClientRect().top
          : list[list.length - 1].getBoundingClientRect().bottom;
      drag.line.style.top = (y - box.top + table.scrollTop) + 'px';
      drag.line.hidden = drag.to === drag.from;
      drag.line.dataset.to = drag.to;
    }

    function start(row, how) {
      table.style.position = 'relative';
      var line = doc.createElement('div');
      line.className = 'c-drop-line';
      table.appendChild(line);
      drag = {
        row: row, how: how, line: line, ghost: null, raf: 0, y: 0,
        from: parseInt(row.dataset.row, 10),
        to: parseInt(row.dataset.row, 10),
        count: rows().length,
        grip: $('[data-grip]', row),
      };
      row.dataset.dragging = 'true';
      drag.grip.setAttribute('aria-pressed', 'true');
      doc.body.dataset.dragging = how === 'pointer' ? 'true' : 'false';
      showLine();
      say('Picked up rule ' + drag.from + ' of ' + drag.count + '. ' +
          (how === 'keys' ? 'Arrows move it, Space drops it, Escape ' +
                            'cancels.' : ''));
    }

    function stop() {
      if (!drag) return;
      if (drag.raf) cancelAnimationFrame(drag.raf);
      drag.line.remove();
      if (drag.ghost) drag.ghost.remove();
      delete drag.row.dataset.dragging;
      drag.grip.setAttribute('aria-pressed', 'false');
      delete doc.body.dataset.dragging;
      drag = null;
    }

    function cancel() {
      if (!drag) return;
      var from = drag.from;
      stop();
      say('Cancelled. Rule ' + from + ' stays where it was.');
    }

    function drop() {
      if (!drag) return;
      var from = drag.from, to = drag.to, grip = drag.grip;
      stop();
      if (to === from) {
        say('Rule ' + from + ' dropped where it was. Nothing changed.');
        return;
      }
      say('Rule ' + from + ' dropped at position ' + to + '.');
      var err = errorBox();
      if (err) err.hidden = true;
      window.Console.postJson('/policy/rules/edit', {
        op: 'move', zone: form.dataset.zone, index: from, to: to,
      }).then(function (j) {
        if (j.ok) { location.href = j.next || location.href; return; }
        say('The rule was not moved: ' + j.error);
        if (err) { err.textContent = j.error; err.hidden = false; }
        grip.focus();
      });
    }

    function moveTo(position) {
      drag.to = Math.max(1, Math.min(drag.count, position));
      showLine();
    }

    // The slot under the pointer: before the first row whose middle
    // is below it.
    function follow() {
      var list = rows();
      var slot = list.length + 1;
      for (var i = 0; i < list.length; i++) {
        var r = list[i].getBoundingClientRect();
        if (drag.y < r.top + r.height / 2) { slot = i + 1; break; }
      }
      moveTo(positionOf(slot));
    }

    // Near the panel's edges the list scrolls under the pointer.
    function autoScroll() {
      if (!drag || drag.how !== 'pointer') return;
      var box = table.getBoundingClientRect();
      var edge = 36;
      var step = 0;
      if (drag.y < box.top + edge) {
        step = -Math.ceil((box.top + edge - drag.y) / 4);
      } else if (drag.y > box.bottom - edge) {
        step = Math.ceil((drag.y - (box.bottom - edge)) / 4);
      }
      if (step) {
        var before = table.scrollTop;
        table.scrollTop += Math.max(-16, Math.min(16, step));
        if (table.scrollTop !== before) follow();
      }
      drag.raf = requestAnimationFrame(autoScroll);
    }

    table.addEventListener('pointerdown', function (e) {
      var grip = e.target.closest('[data-grip]');
      if (!grip || e.button !== 0 || drag) return;
      e.preventDefault();
      grip.focus();
      grip.setPointerCapture(e.pointerId);
      start(grip.closest('tr'), 'pointer');
      drag.pointer = e.pointerId;
      drag.y = e.clientY;
      var ghost = doc.createElement('div');
      ghost.className = 'c-drag-ghost';
      ghost.textContent = drag.from + '  ' + drag.row.dataset.text;
      doc.body.appendChild(ghost);
      drag.ghost = ghost;
      ghost.style.left = (e.clientX + 14) + 'px';
      ghost.style.top = (e.clientY + 10) + 'px';
      drag.raf = requestAnimationFrame(autoScroll);
    });
    table.addEventListener('pointermove', function (e) {
      if (!drag || drag.how !== 'pointer' || e.pointerId !== drag.pointer) {
        return;
      }
      drag.y = e.clientY;
      drag.ghost.style.left = (e.clientX + 14) + 'px';
      drag.ghost.style.top = (e.clientY + 10) + 'px';
      follow();
    });
    table.addEventListener('pointerup', function (e) {
      if (drag && drag.how === 'pointer' && e.pointerId === drag.pointer) {
        drop();
      }
    });
    table.addEventListener('pointercancel', function (e) {
      if (drag && drag.how === 'pointer' && e.pointerId === drag.pointer) {
        cancel();
      }
    });
    // Esc cancels whichever way the rule is being carried; the keys
    // that move it are the grip's own while it is.
    doc.addEventListener('keydown', function (e) {
      var grip = e.target.closest ? e.target.closest('[data-grip]') : null;
      if (drag && e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        cancel();
        return;
      }
      if (!grip || e.altKey || e.ctrlKey || e.metaKey) return;
      if (e.key === ' ' || e.key === 'Enter') {
        e.preventDefault();
        e.stopPropagation();
        if (drag) { drop(); } else { start(grip.closest('tr'), 'keys'); }
        return;
      }
      if (!drag || drag.how !== 'keys') return;
      if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
        e.preventDefault();
        e.stopPropagation();
        moveTo(drag.to + (e.key === 'ArrowUp' ? -1 : 1));
        say('Position ' + drag.to + ' of ' + drag.count + '.');
        var list = rows();
        list[drag.to - 1].scrollIntoView({ block: 'nearest' });
      }
    }, true);
    // A grip that loses the focus while carrying by keyboard lets go.
    table.addEventListener('focusout', function (e) {
      if (drag && drag.how === 'keys' && e.target === drag.grip) cancel();
    });
    // For the end-to-end test: where the rule being carried would land.
    window.rulesDrag = function () {
      return drag ? { from: drag.from, to: drag.to } : null;
    };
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

  // The proxies' sheet (Rules, Proxies): filled from the row that
  // opened it; Save is the console's own data-post of the form.
  function initUpstreams() {
    var panel = $('#upstreams');
    var sheet = $('#upstream-sheet');
    var form = $('#upstream-form');
    if (!panel || !sheet || !form) return;
    panel.addEventListener('click', function (e) {
      var opener = e.target.closest('[data-upstream]');
      if (!opener) return;
      var v = {};
      try { v = JSON.parse(opener.dataset.form || '{}'); } catch (err) {}
      var fresh = Boolean(v.new);
      form.elements.was.value = fresh ? '' : v.name;
      form.elements.name.value = fresh ? '' : v.name;
      // A proxy keeps its name; a change is to where it is.
      form.elements.name.readOnly = !fresh;
      form.elements.address.value = fresh ? '' : v.address;
      form.elements.port.value = fresh ? '' : v.port;
      // How f connects: a PROXY v2 header, or from the client's own
      // address (transparent).
      form.elements.mode.value =
          !fresh && v.mode === 'transparent' ? 'transparent' : 'proxy_v2';
      $('#upstream-title').textContent =
          fresh ? 'Declare a proxy' : 'Proxy ' + v.name;
      var box = $('[data-error]', sheet);
      if (box) box.hidden = true;
      window.Console.openSheet(sheet, opener);
    });
    form.addEventListener('submit', function (e) { e.preventDefault(); });
    form.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter' || e.target.tagName !== 'INPUT') return;
      e.preventDefault();
      $('#upstream-save').click();
    });
  }

  function init() {
    initBuilder();
    initNewTable();
    initDrag();
    initUpstreams();
    // A link from elsewhere to one rule (Tables, "used by") selects
    // it and brings it into view; the rule that was just moved is in
    // view too, so that it can be moved again.
    if (table && table.dataset.select) {
      var wanted = $('tr[data-row="' +
                     parseInt(table.dataset.select, 10) + '"]', table);
      if (wanted) {
        markSelected(wanted);
        setMode(wanted);
        wanted.scrollIntoView({ block: 'center' });
      }
    }
    var moved = table ? $('tr[data-moved="true"]', table) : null;
    if (moved) moved.scrollIntoView({ block: 'center' });
    // What arrives as a filled-in form ("Allow this" from a drop, a
    // table just made for a rule) arrives with the form open.
    if (form && sheet && form.dataset.hasPrefill === 'true') {
      openSheet(null, $('#rule-add'), false);
    }
    // `z` opens the zone picker, `n` a new rule.
    doc.addEventListener('keydown', function (e) {
      var t = e.target;
      if ((e.key !== 'z' && e.key !== 'n') || e.ctrlKey || e.metaKey ||
          e.altKey || doc.querySelector('dialog[open]') ||
          (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' ||
                 t.tagName === 'SELECT' || t.isContentEditable))) {
        return;
      }
      var open = e.key === 'z' ? $('#zone-picker .c-picker-btn')
                               : $('#rule-add');
      if (open) { e.preventDefault(); open.click(); }
    });
    initCountdown();
    setInterval(repaint, 1000);
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
