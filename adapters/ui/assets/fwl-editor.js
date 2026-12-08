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
// "Review change".
//
// How it looks and behaves is the user's own (Settings, My
// preferences), read from Console.prefs.editor: `theme` (the console's,
// or a palette of its own), `vim` (modal keys; `:w` saves), `font` in
// pixels, `wrap`, and `tab` (columns a tab is and spaces an indent is).
(function () {
  'use strict';
  var doc = document;
  var host = doc.getElementById('fwl-editor');
  if (!host || !window.CM || !window.Fwl) return;
  var CM = window.CM;
  function $(sel) { return doc.querySelector(sel); }

  var mayChange = host.dataset.mayChange === 'true';
  var policyName = host.dataset.file || 'policy.fw';
  var files = [{ name: policyName, text: $('#fwl-source').value,
                 saved: $('#fwl-source').value, test: false }];
  try {
    JSON.parse(host.dataset.tests || '[]').forEach(function (t) {
      files.push({ name: t.name, text: t.text, saved: t.text, test: true });
    });
  } catch (e) { /* no tests */ }
  var current = 0;
  var vocab = null;
  var view = null;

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

  function behaviour() {
    var out = [CM.EditorState.tabSize.of(prefs.tab)];
    if (CM.indentUnit) {
      out.push(CM.indentUnit.of(new Array(prefs.tab + 1).join(' ')));
    }
    if (prefs.wrap) out.push(CM.EditorView.lineWrapping);
    return out;
  }

  // ---- highlighting -------------------------------------------------------

  var marks = {};
  function mark(cls) {
    if (!marks[cls]) marks[cls] = CM.Decoration.mark({ class: cls });
    return marks[cls];
  }

  function decorate(v) {
    if (files[current].test) return CM.Decoration.none;
    var ranges = [];
    v.visibleRanges.forEach(function (r) {
      var pos = r.from;
      while (pos <= r.to) {
        var line = v.state.doc.lineAt(pos);
        var at = line.from;
        window.Fwl.tokens(line.text).forEach(function (t) {
          if (t[0] && t[1].length) {
            ranges.push(mark(t[0]).range(at, at + t[1].length));
          }
          at += t[1].length;
        });
        pos = line.to + 1;
      }
    });
    return CM.Decoration.set(ranges, true);
  }

  var highlighter = CM.ViewPlugin.fromClass(function (v) {
    this.decorations = decorate(v);
    this.update = function (u) {
      if (u.docChanged || u.viewportChanged) {
        this.decorations = decorate(u.view);
      }
    };
  }, { decorations: function (p) { return p.decorations; } });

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

  function toCm(d, state) {
    var n = Math.min(Math.max(d.line || 1, 1), state.doc.lines);
    var line = state.doc.line(n);
    var from = Math.min(line.from + Math.max((d.col || 1) - 1, 0), line.to);
    var to = line.to;
    if (d.found && line.text.indexOf(d.found, from - line.from) ===
        from - line.from) {
      to = from + d.found.length;
    } else {
      var rest = line.text.slice(from - line.from);
      var m = rest.match(/^[\w.]+/);
      if (m) to = from + m[0].length;
    }
    if (to <= from) to = Math.min(from + 1, line.to);
    var out = { from: from, to: to, severity: d.severity || 'error',
                message: d.message, source: 'fwl check' };
    if (d.found && d.suggestions && d.suggestions.length) {
      out.actions = d.suggestions.map(function (s) {
        return {
          name: 'Use ' + s,
          apply: function (v, f, t) {
            v.dispatch({ changes: { from: f, to: t, insert: s } });
          },
        };
      });
    }
    return out;
  }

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
    list.forEach(function (d) {
      var li = doc.createElement('li');
      li.dataset.go = d.line || 1;
      var text = doc.createElement('span');
      text.className = d.severity === 'warning' ? 'c-warn' : 'c-bad';
      text.textContent = (d.line ? d.line + ':' + d.col + ' ' : '') +
                         d.message;
      li.appendChild(text);
      ul.appendChild(li);
    });
    view.dispatch(CM.setDiagnostics(view.state, list.filter(function (d) {
      return d.line > 0;
    }).map(function (d) { return toCm(d, view.state); })));
  }

  function check() {
    if (files[current].test) { showDiagnostics([], true); return; }
    var seq = ++checkSeq;
    $('#check-state').textContent = 'checking';
    window.Console.postJson('/policy/editor/check',
                            { text: view.state.doc.toString() })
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
      link.href = '/policy/review';
      link.innerHTML = '<svg class="c-ic c-ic-13" aria-hidden="true">' +
          '<use href="/assets/console/icons.svg#check"/></svg>Review change';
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
                          : { text: f.text };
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

  function addTest(name) {
    // A policy with zones is tested per zone: the case names the zone
    // its packet arrives on, the first block's to start with.
    var zone = /^\s*@xdp\(([A-Za-z_][A-Za-z0-9_]*)\)/m.exec(files[0].text);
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

  var theme = CM.EditorView.theme({
    '&': { color: 'var(--c-text)', backgroundColor: 'var(--c-bg)',
           height: '100%' },
    '.cm-content': { caretColor: 'var(--c-text)', padding: '8px 0' },
    '.cm-cursor': { borderLeftColor: 'var(--c-text)' },
    '.cm-gutters': { backgroundColor: 'var(--c-bg)', color: 'var(--c-dim)',
                     border: 'none' },
    '.cm-activeLine': { backgroundColor: 'var(--c-hover)' },
    '.cm-activeLineGutter': { backgroundColor: 'var(--c-hover)',
                              color: 'var(--c-text2)' },
    '&.cm-focused .cm-selectionBackground, .cm-selectionBackground': {
      backgroundColor: 'color-mix(in srgb, var(--c-blue) 30%, transparent)',
    },
    '.cm-selectionMatch': {
      backgroundColor: 'color-mix(in srgb, var(--c-amber) 25%, transparent)',
    },
    '.cm-tooltip': { backgroundColor: 'var(--c-panel)',
                     border: '1px solid var(--c-border-strong)',
                     borderRadius: '6px', color: 'var(--c-text)' },
    '.cm-tooltip-autocomplete ul li[aria-selected]': {
      backgroundColor: 'var(--c-panel2)', color: 'var(--c-text)',
    },
    '.cm-completionDetail': { color: 'var(--c-muted)',
                              fontStyle: 'normal', marginLeft: '10px' },
    '.cm-completionInfo': { backgroundColor: 'var(--c-panel)',
                            border: '1px solid var(--c-border-strong)',
                            padding: '6px 9px', maxWidth: '320px' },
    '.cm-panels': { backgroundColor: 'var(--c-panel)',
                    color: 'var(--c-text)',
                    borderTop: '1px solid var(--c-border)' },
    '.cm-textfield': { backgroundColor: 'var(--c-bg)',
                       color: 'var(--c-text)',
                       border: '1px solid var(--c-border-strong)' },
    '.cm-button': { backgroundImage: 'none',
                    backgroundColor: 'var(--c-panel2)',
                    color: 'var(--c-text)',
                    border: '1px solid var(--c-border-strong)' },
    '.cm-diagnostic': { fontFamily: 'var(--c-sans)', fontSize: '12px' },
    '.cm-diagnostic-error': { borderLeftColor: 'var(--c-red)' },
    '.cm-diagnosticAction': { backgroundColor: 'var(--c-solid-bg)',
                              color: 'var(--c-solid-fg)' },
  });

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

  view = new CM.EditorView({ state: makeState(files[0].text), parent: host });
  if (prefs.vim && CM.Vim) {
    CM.Vim.defineEx('write', 'w', function () { save(); });
  }
  hookVim();
  window.fwlEditor = {
    view: view,
    files: files,
    save: save,
    prefs: prefs,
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
  doc.addEventListener('click', function (e) {
    var li = e.target.closest('li[data-go]');
    if (li) goTo(li.dataset.go);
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
