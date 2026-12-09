// fwl-editor.js: the policy editor. CodeMirror 6 (the bundle the
// framework vendors at /assets/cm6/codemirror.js, as window.CM) with
// what makes it an FWL editor:
//
//   - highlighting by the same tokenizer as everywhere else (fwl.js);
//   - completion from /policy/vocab.json, which the build wrote from
//     fwl's own field list and grammar, plus the names this policy
//     declares;
//   - the compiler's diagnostics in place: the text is sent to
//     /policy/editor/check as it settles, and `fwl check`'s message is
//     shown on its line, with its "did you mean" as a fix;
//   - the policy's tests as further files, run by the server;
//   - an outline.
//
// Saving writes the caller's candidate and nothing else. Applying is
// "Review".
//
// How it looks and behaves is the user's own (Settings, My
// preferences), read from Console.prefs.editor: `theme` (the console's,
// or a palette of its own), `vim` (modal keys; `:w` saves), `font` in
// pixels, `wrap`, `tab` (columns a tab is and spaces an indent is), and
// `spell` (the browser's spellcheck in comments; never in code).
(function () {
  'use strict';
  var doc = document;
  var host = doc.getElementById('fwl-editor');
  if (!host || !window.CM || !window.Fwl || !window.FwlCode) return;
  var CM = window.CM;
  var Code = window.FwlCode;
  function $(sel) { return doc.querySelector(sel); }

  var mayChange = host.dataset.mayChange === 'true';
  var policyName = host.dataset.file || 'policy.fw';
  // A policy directory: a tab per file, main.fw first and then the
  // zones' (`dir`); else the one file.
  var dirFiles = [];
  try { dirFiles = JSON.parse(host.dataset.files || '[]'); } catch (e) {
    dirFiles = [];
  }
  var dir = dirFiles.length > 0;
  var files = dir
      ? dirFiles.map(function (f) {
          return { name: f.name, text: f.text, saved: f.text, test: false };
        })
      : [{ name: policyName, text: $('#fwl-source').value,
           saved: $('#fwl-source').value, test: false }];
  try {
    JSON.parse(host.dataset.tests || '[]').forEach(function (t) {
      files.push({ name: t.name, text: t.text, saved: t.text, test: true });
    });
  } catch (e) { /* no tests */ }
  var current = 0;
  if (dir && host.dataset.openFile) {
    files.forEach(function (f, i) {
      if (f.name === host.dataset.openFile) current = i;
    });
  }
  var vocab = null;
  var view = null;
  // The diagnostics of the last check, of every file.
  var lastDiagnostics = [];

  // The policy's own files (not the tests), as the editor has them now.
  function policyFiles() {
    if (view) files[current].text = view.state.doc.toString();
    var out = {};
    files.forEach(function (f) { if (!f.test) out[f.name] = f.text; });
    return out;
  }

  // ---- what the user chose ------------------------------------------------

  var chosen = (window.Console && window.Console.prefs &&
                window.Console.prefs.editor) || {};
  var prefs = {
    theme: chosen.theme || 'console',
    // Vim keys only when the bundle carries them.
    vim: !!chosen.vim && typeof CM.vim === 'function',
    font: Number(chosen.font) || 0,
    wrap: !!chosen.wrap,
    tab: Number(chosen.tab) || 2,
    spell: Code.spellInComments(),
  };
  // A palette of its own, whatever the console's theme is.
  if (prefs.theme !== 'console') host.dataset.palette = prefs.theme;
  if (prefs.font) {
    host.dataset.fontSize = String(prefs.font);
    host.style.setProperty('--c-editor-fs', prefs.font + 'px');
  }
  host.dataset.vim = prefs.vim ? 'on' : 'off';
  host.dataset.wrap = prefs.wrap ? 'on' : 'off';
  host.dataset.tab = String(prefs.tab);
  host.dataset.spell = prefs.spell ? 'on' : 'off';

  function behaviour() {
    var out = [CM.EditorState.tabSize.of(prefs.tab)];
    if (CM.indentUnit) {
      out.push(CM.indentUnit.of(new Array(prefs.tab + 1).join(' ')));
    }
    if (prefs.wrap) out.push(CM.EditorView.lineWrapping);
    return out;
  }

  // ---- highlighting (fwl-code.js), not in a test file ---------------------

  // A test file is not coloured, so its comments are not checked either.
  var highlighter = Code.highlighter(function () {
    return files[current].test;
  }, function () { return prefs.spell; });

  // ---- completion ---------------------------------------------------------

  function namesIn(text) {
    var out = { zones: [], tables: [], counters: [] };
    text.split('\n').forEach(function (line) {
      var m = line.match(/^\s*(zone|endpoints|table|count)\s+([a-z_]\w*)/);
      if (!m) return;
      var k = m[1] === 'table' ? 'tables'
            : m[1] === 'count' ? 'counters' : 'zones';
      if (out[k].indexOf(m[2]) < 0) out[k].push(m[2]);
    });
    return out;
  }

  function options(text) {
    var o = [];
    if (!vocab) return o;
    (vocab.fields || []).forEach(function (f) {
      o.push({ label: f.name, type: 'property', detail: f.type,
               info: f.doc, boost: 2 });
    });
    (vocab.keywords || []).forEach(function (k) {
      o.push({ label: k, type: 'keyword' });
    });
    (vocab.hooks || []).forEach(function (h) {
      o.push({ label: h, type: 'keyword', detail: 'block',
               apply: h + '()' });
    });
    (vocab.protocols || []).forEach(function (p) {
      o.push({ label: p, type: 'constant', detail: 'protocol' });
    });
    (vocab.states || []).forEach(function (s) {
      o.push({ label: s, type: 'constant', detail: 'conntrack state' });
    });
    (vocab.builtins || []).forEach(function (b) {
      o.push({ label: b.name, type: 'function', detail: b.signature,
               info: b.doc });
    });
    var names = namesIn(text);
    [['zones', 'zone'], ['tables', 'table'], ['counters', 'counter']]
      .forEach(function (k) {
        names[k[0]].forEach(function (n) {
          o.push({ label: n, type: 'variable', detail: k[1], boost: 1 });
        });
      });
    return o;
  }

  function complete(context) {
    if (files[current].test) return null;
    var word = context.matchBefore(/[@A-Za-z_][\w.]*/);
    if (!word && !context.explicit) return null;
    return {
      from: word ? word.from : context.pos,
      options: options(context.state.doc.toString()),
      validFor: /^[@\w.]*$/,
    };
  }

  // ---- diagnostics --------------------------------------------------------

  var checkTimer = null;
  var checkSeq = 0;

  function showDiagnostics(list, compiles) {
    var ul = $('#diagnostics');
    var state = $('#check-state');
    ul.textContent = '';
    if (files[current].test) {
      state.textContent = 'a test file';
      return;
    }
    state.textContent = compiles ? 'compiles'
        : list.length + ' problem' + (list.length === 1 ? '' : 's');
    state.dataset.compiles = compiles ? 'true' : 'false';
    var foot = $('#editor-problems');
    if (foot) {
      foot.textContent = state.textContent;
      foot.dataset.state = compiles ? 'good' : 'bad';
    }
    if (compiles) {
      var ok = doc.createElement('li');
      ok.textContent = 'fwl check: ok';
      ul.appendChild(ok);
    }
    lastDiagnostics = list;
    list.forEach(function (d) {
      var li = doc.createElement('li');
      li.dataset.go = d.line || 1;
      if (d.file) li.dataset.file = d.file;
      var text = doc.createElement('span');
      text.className = d.severity === 'warning' ? 'c-warn' : 'c-bad';
      text.textContent = (d.file ? d.file + ':' : '') +
                         (d.line ? d.line + ':' + d.col + ' ' : ' ') +
                         d.message;
      li.appendChild(text);
      ul.appendChild(li);
    });
    // On the text, the problems of the file that is open.
    Code.showDiagnostics(view, list.filter(function (d) {
      return !dir || !d.file || d.file === files[current].name;
    }));
  }

  function check() {
    if (files[current].test) { showDiagnostics([], true); return; }
    var seq = ++checkSeq;
    $('#check-state').textContent = 'checking';
    window.Console.postJson('/policy/editor/check',
                            dir ? { files: policyFiles() }
                                : { text: view.state.doc.toString() })
      .then(function (j) {
        if (seq !== checkSeq) return;
        showDiagnostics(j.diagnostics || [], Boolean(j.compiles));
      });
  }

  function scheduleCheck() {
    clearTimeout(checkTimer);
    checkTimer = setTimeout(check, 450);
  }

  // ---- outline ------------------------------------------------------------

  function outline() {
    var ul = $('#outline');
    ul.textContent = '';
    if (files[current].test) return;
    view.state.doc.toString().split('\n').forEach(function (line, i) {
      var m = line.match(
          /^(table|zone|endpoints|def)\s+([a-z_]\w*)|^(@\w+\([^)]*\))/);
      if (!m) return;
      var li = doc.createElement('li');
      li.dataset.go = i + 1;
      var name = doc.createElement('span');
      name.innerHTML = window.Fwl.html(m[3] || (m[1] + ' ' + m[2]));
      var no = doc.createElement('span');
      no.className = 'c-sub';
      no.textContent = String(i + 1);
      li.appendChild(name);
      li.appendChild(no);
      ul.appendChild(li);
    });
  }

  function goTo(line) {
    var n = Math.min(Math.max(parseInt(line, 10) || 1, 1),
                     view.state.doc.lines);
    var l = view.state.doc.line(n);
    view.dispatch({ selection: { anchor: l.from },
                    effects: CM.EditorView.scrollIntoView(l.from,
                                                          { y: 'center' }) });
    view.focus();
  }

  // ---- files, saving, tests -----------------------------------------------

  function dirty() {
    return files.some(function (f) { return f.text !== f.saved; });
  }

  // Whether there is text that is not in the candidate: said on the
  // Save button, in the footer and on the file's tab.
  function markState() {
    files[current].text = view.state.doc.toString();
    var is = dirty();
    var state = $('#editor-state');
    state.textContent = is ? 'modified' : 'saved';
    state.dataset.state = is ? 'warn' : '';
    var saveBtn = $('#ed-save');
    if (saveBtn) {
      saveBtn.dataset.dirty = is ? 'true' : 'false';
      saveBtn.classList.toggle('c-btn-solid', is);
    }
    var revert = $('#ed-revert');
    if (revert) revert.disabled = !is;
    tabs();
  }

  function showCursor() {
    var head = view.state.selection.main.head;
    var line = view.state.doc.lineAt(head);
    $('#editor-cursor').textContent =
        'Ln ' + line.number + ', Col ' + (head - line.from + 1);
  }

  // A command of CodeMirror's own, found by the key it is bound to:
  // the bundle exports the keymaps, not the commands.
  function command(map, key) {
    for (var i = 0; i < map.length; i++) {
      if (map[i].key === key) return map[i].run;
    }
    return null;
  }

  function runCommand(map, key) {
    var run = command(map, key);
    if (run) run(view);
    view.focus();
  }

  // Back to what was saved last, every file: asked first, since what
  // was typed is gone.
  function revert() {
    if (!dirty()) return;
    window.Console.ask({
      title: 'Revert to saved?',
      text: 'The editor has text that is not in your candidate yet.',
      effect: 'What was typed since the last save is discarded, in ' +
              'every file. Your candidate and the box are not touched.',
      kind: 'danger',
      ok: 'Revert',
    }).then(function (yes) {
      if (!yes) return;
      files.forEach(function (f) { f.text = f.saved; });
      view.setState(makeState(files[current].text));
      hookVim();
      markState();
      showCursor();
      outline();
      check();
    });
  }

  function tabs() {
    var box = $('#file-tabs');
    box.textContent = '';
    files.forEach(function (f, i) {
      var b = doc.createElement('button');
      b.type = 'button';
      b.className = 'c-tab';
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-selected', i === current ? 'true' : 'false');
      b.dataset.file = f.name;
      b.dataset.kind = f.test ? 'test' : 'policy';
      b.textContent = f.name + (f.text !== f.saved ? ' •' : '');
      b.addEventListener('click', function (e) {
        e.stopPropagation();
        open(i);
      });
      box.appendChild(b);
    });
  }

  function open(i) {
    files[current].text = view.state.doc.toString();
    current = i;
    view.setState(makeState(files[i].text));
    hookVim();
    tabs();
    outline();
    check();
  }

  function updateCandidate(c) {
    var note = $('#candidate-note');
    if (note && c) {
      note.textContent = c.dirty
          ? 'candidate: ' + c.edit_count + ' edit' +
            (c.edit_count === 1 ? '' : 's') + ', not applied'
          : policyName + ' as it is loaded';
    }
    var link = $('#review-link');
    if (c && c.dirty && !link) {
      var right = $('.c-toolbar-right');
      link = doc.createElement('a');
      link.className = 'c-btn c-btn-solid';
      link.id = 'review-link';
      link.href = '/changes/pending';
      link.innerHTML = '<svg class="c-ic c-ic-13" aria-hidden="true">' +
          '<use href="/assets/console/icons.svg#check"/></svg>Review';
      right.appendChild(link);
    }
  }

  function showTests(t) {
    var ul = $('#test-list');
    ul.textContent = '';
    var state = $('#test-state');
    if (!t) return;
    state.dataset.state = t.state;
    if (t.state === 'none') {
      state.textContent = 'no tests';
    } else if (t.state === 'skipped') {
      state.textContent = 'not run: it does not compile';
    } else if (t.state === 'error') {
      state.textContent = 'could not run';
    } else {
      state.textContent = t.passed + ' of ' + t.total + ' pass';
    }
    (t.cases || []).forEach(function (c) {
      var li = doc.createElement('li');
      var name = doc.createElement('span');
      name.className = c.pass ? '' : 'c-bad';
      name.textContent = c.file + (c.detail ? ': ' + c.detail
                                            : ' (' + c.name + ')');
      var res = doc.createElement('span');
      res.className = 'c-word c-sub';
      res.dataset.state = c.pass ? 'good' : 'bad';
      res.textContent = c.pass ? 'pass' : 'fail';
      li.appendChild(name);
      li.appendChild(res);
      ul.appendChild(li);
    });
    if (t.state === 'error') {
      var raw = doc.createElement('li');
      raw.className = 'c-bad';
      raw.textContent = t.raw;
      ul.appendChild(raw);
    }
  }

  function fail(text) {
    var err = $('[data-error]');
    err.textContent = text;
    err.hidden = false;
  }

  // Save every file that changed, one request each, then show what the
  // server made of the candidate: its check and its tests.
  function save() {
    if (!mayChange) return Promise.resolve(null);
    files[current].text = view.state.doc.toString();
    $('[data-error]').hidden = true;
    var changed = files.filter(function (f) { return f.text !== f.saved; });
    if (!changed.length) changed = [files[0]];
    var last = Promise.resolve(null);
    changed.forEach(function (f) {
      last = last.then(function () {
        var body = f.test ? { test_name: f.name, text: f.text }
                          : (dir ? { file: f.name, text: f.text }
                                 : { text: f.text });
        return window.Console.postJson('/policy/editor/save', body)
          .then(function (j) {
            if (!j.ok) throw new Error(j.error || 'not saved');
            f.saved = f.text;
            return j;
          });
      });
    });
    return last.then(function (j) {
      markState();
      updateCandidate(j.candidate);
      showTests(j.test);
      if (!files[current].test) {
        showDiagnostics(j.check.diagnostics || [], Boolean(j.check.ok));
      }
      return j;
    }).catch(function (e) { fail(e.message); return null; });
  }

  function runTests() {
    var before = mayChange && dirty() ? save() : Promise.resolve(true);
    before.then(function (ok) {
      if (!ok) return;
      $('#test-state').textContent = 'running';
      window.Console.postJson('/policy/editor/test', {}).then(function (j) {
        showTests(j.test);
      });
    });
  }

  function newTest() {
    // The name as the file will have it: `.pkt` is added, once.
    function fileName(v) { return v.trim().replace(/\.pkt$/, '') + '.pkt'; }
    window.Console.ask({
      title: 'New test case',
      text: 'A test is a packet and the verdict the policy must give it. ' +
            'It is saved with your candidate and run by fwl test.',
      ok: 'Create test',
      fields: [{
        name: 'name',
        label: 'File name',
        value: 'new-case',
        suffix: '.pkt',
        hint: 'Letters, digits, - and _. The .pkt is added for you.',
        normalise: fileName,
        validate: function (v) {
          var name = fileName(v);
          if (name === '.pkt') return 'The test needs a name.';
          if (!/^[A-Za-z0-9][A-Za-z0-9_-]*\.pkt$/.test(name)) {
            return 'Only letters, digits, - and _, starting with a ' +
                   'letter or a digit.';
          }
          if (name.length > 64) return 'At most 60 characters.';
          if (files.some(function (f) { return f.name === name; })) {
            return 'There is already a test called ' + name + '.';
          }
          return '';
        },
      }],
    }).then(function (got) { if (got) addTest(got.name); });
  }

  // A new zone's file in a policy directory: its block, to start with.
  // Its zone is declared in main.fw, which the check says if it is not.
  function newZoneFile() {
    window.Console.ask({
      title: 'New zone file',
      text: 'A file of its own for one zone\'s blocks. Declare the zone ' +
            'in main.fw too: the files are put together in the order ' +
            'main.fw declares their zones.',
      ok: 'Create file',
      fields: [{
        name: 'zone',
        label: 'Zone',
        value: '',
        hint: 'Lowercase letters, digits and _, as the zone is called.',
        validate: function (v) {
          var z = v.trim();
          if (!/^[a-z_][a-z0-9_]{0,63}$/.test(z)) {
            return 'Lowercase letters, digits and _, starting with a ' +
                   'letter or _.';
          }
          if (files.some(function (f) {
            return f.name === 'zones/' + z + '.fw';
          })) {
            return 'There is a file for zone ' + z + ' already.';
          }
          return '';
        },
      }],
    }).then(function (got) {
      if (!got) return;
      var z = got.zone.trim();
      files.push({ name: 'zones/' + z + '.fw', saved: '', test: false,
                   text: '@xdp(' + z + ')\ndefault drop\n' });
      open(files.length - 1);
      markState();
    });
  }

  function goToIn(file, line) {
    var i = -1;
    files.forEach(function (f, k) { if (f.name === file) i = k; });
    if (i >= 0 && i !== current) open(i);
    goTo(line);
  }

  function addTest(name) {
    // A policy with zones is tested per zone: the case names the zone
    // its packet arrives on, the first block's to start with.
    var zone = null;
    files.forEach(function (f) {
      if (!zone && !f.test) {
        zone = /^\s*@xdp\(([A-Za-z_][A-Za-z0-9_]*)\)/m.exec(f.text);
      }
    });
    files.push({
      name: name, saved: '', test: true,
      text: 'name: "what this packet must get"\n' +
            (zone ? 'ingress_zone: ' + zone[1] + '\n' : '') +
            'test_packet:\n' +
            '  builder: tcp(src_ip="192.0.2.10", dst_ip="192.0.2.1", ' +
            'src_port=40000, dst_port=22, syn=true)\n' +
            'expected:\n' +
            '  bpf_action: allow\n',
    });
    open(files.length - 1);
    markState();
  }

  // ---- the editor itself --------------------------------------------------

  var theme = Code.theme;

  function makeState(text) {
    return CM.EditorState.create({
      doc: text,
      // Vim's keys come before every other keymap, or they never get
      // the keys the others also take.
      extensions: (prefs.vim ? [CM.vim()] : []).concat(behaviour(), [
        CM.lineNumbers(),
        CM.highlightActiveLineGutter(),
        CM.highlightActiveLine(),
        CM.drawSelection(),
        CM.history(),
        CM.bracketMatching(),
        CM.closeBrackets(),
        CM.highlightSelectionMatches(),
        CM.autocompletion({ override: [complete] }),
        CM.lintGutter(),
        highlighter,
        theme,
        Code.codeAttributes,
        CM.EditorState.readOnly.of(!mayChange),
        CM.keymap.of([
          { key: 'Mod-s', preventDefault: true,
            run: function () { save(); return true; } },
        ].concat(CM.closeBracketsKeymap, CM.defaultKeymap, CM.searchKeymap,
                 CM.historyKeymap, CM.completionKeymap,
                 [CM.indentWithTab])),
        CM.EditorView.updateListener.of(function (u) {
          if (u.selectionSet || u.docChanged) showCursor();
          if (!u.docChanged) return;
          markState();
          outline();
          scheduleCheck();
        }),
      ]),
    });
  }

  // Vim: `:w` saves into the candidate, and the mode is said under the
  // text, where the cursor's place is.
  function showVimMode(mode) {
    var badge = $('#editor-mode');
    host.dataset.vimMode = mode;
    if (!badge) return;
    badge.hidden = false;
    badge.textContent = mode.toUpperCase();
    badge.dataset.state = mode === 'insert' ? 'good'
        : mode === 'normal' ? 'info' : 'warn';
  }

  // A new state (another file, a revert) starts in normal mode with a
  // Vim of its own to listen to.
  function hookVim() {
    if (!prefs.vim) return;
    showVimMode('normal');
    var cm = CM.getCM ? CM.getCM(view) : null;
    if (cm && cm.on) {
      cm.on('vim-mode-change', function (e) {
        showVimMode(e && e.mode ? e.mode : 'normal');
      });
    }
  }

  view = new CM.EditorView({ state: makeState(files[current].text),
                             parent: host });
  if (prefs.vim && CM.Vim) {
    CM.Vim.defineEx('write', 'w', function () { save(); });
  }
  hookVim();
  window.fwlEditor = {
    view: view,
    files: files,
    save: save,
    prefs: prefs,
    open: function (name) { goToIn(name, 1); },
    current: function () { return files[current].name; },
    diagnostics: function () { return lastDiagnostics; },
    // For the end-to-end test: put text in as typing would.
    setText: function (text) {
      view.dispatch({ changes: { from: 0, to: view.state.doc.length,
                                 insert: text } });
    },
  };

  tabs();
  outline();
  showCursor();
  $('#editor-state').textContent = mayChange ? 'saved' : 'read-only';
  [['#ed-save', save],
   ['#ed-undo', function () { runCommand(CM.historyKeymap, 'Mod-z'); }],
   ['#ed-redo', function () { runCommand(CM.historyKeymap, 'Mod-y'); }],
   ['#ed-find', function () { runCommand(CM.searchKeymap, 'Mod-f'); }],
   ['#ed-check', function () { check(); view.focus(); }],
   ['#ed-revert', revert]].forEach(function (b) {
    if ($(b[0])) $(b[0]).addEventListener('click', b[1]);
  });
  $('#run-tests').addEventListener('click', runTests);
  if ($('#new-test')) $('#new-test').addEventListener('click', newTest);
  if ($('#ed-new-zone')) $('#ed-new-zone').addEventListener('click',
                                                            newZoneFile);
  doc.addEventListener('click', function (e) {
    var li = e.target.closest('li[data-go]');
    if (!li) return;
    if (li.dataset.file) {
      goToIn(li.dataset.file, li.dataset.go);
    } else {
      goTo(li.dataset.go);
    }
  });
  // Leaving with text that is not in the candidate: asked in the
  // console's own dialog when a link of the page is followed. (The
  // browser's "leave this page?" is not used: no native dialogs.)
  doc.addEventListener('click', function (e) {
    var a = e.target.closest('a[href]');
    if (!a || !mayChange || !dirty() || e.defaultPrevented) return;
    if (a.target === '_blank' || a.getAttribute('href').charAt(0) === '#' ||
        e.ctrlKey || e.metaKey || e.shiftKey || e.button !== 0) {
      return;
    }
    e.preventDefault();
    window.Console.ask({
      title: 'Leave with unsaved text?',
      text: 'The editor has text that is not in your candidate yet.',
      effect: 'Leaving without saving loses what was typed since the ' +
              'last save. Saving writes it into your candidate; nothing ' +
              'changes on the box.',
      ok: 'Save and leave',
      extra: 'Leave without saving',
      cancel: 'Stay',
    }).then(function (got) {
      if (!got) return;
      if (got.extra) { location.href = a.href; return; }
      save().then(function (ok) { if (ok) location.href = a.href; });
    });
  }, true);
  fetch('/policy/vocab.json', { credentials: 'same-origin' })
    .then(function (r) { return r.json(); })
    .then(function (j) { vocab = j; host.dataset.vocab = 'true'; })
    .catch(function () { vocab = null; });
  check();
  if (host.dataset.line) goTo(host.dataset.line);
  host.dataset.ready = 'true';
})();
