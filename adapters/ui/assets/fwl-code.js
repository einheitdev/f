// fwl-code.js: what makes a CodeMirror 6 view an FWL view, shared by the
// Editor (fwl-editor.js) and the Rules page's FWL sheet (policy.js):
//
//   - highlighting by the same tokenizer as everywhere else (fwl.js);
//   - the compiler's diagnostics as CodeMirror's own, with its "did you
//     mean" as a fix;
//   - the console's colours;
//   - code is not prose: no spellcheck, autocorrect or capitals, and
//     grammar extensions kept out, with the browser's own spellcheck
//     in comments only when the user wants it.
//
// `FwlCode.small(host, opts)` makes a small editor of a few lines for a
// statement or two: what the Rules page types or pastes FWL into.
(function () {
  'use strict';
  var CM = window.CM;
  if (!CM || !window.Fwl) return;

  // On the editable element itself, which is where each of them looks:
  // the browser's spellcheck, a phone's autocorrect and capitals, and
  // the extensions that check grammar. LanguageTool and Grammarly do
  // not read `spellcheck`; they read their own attributes. An
  // extension works on the whole editable element, so it is kept out
  // of comments too. (codefields.js puts the same on the console's
  // other code fields.)
  var CODE_ATTRS = {
    spellcheck: 'false',
    autocorrect: 'off',
    autocapitalize: 'off',
    'data-gramm': 'false',
    'data-gramm_editor': 'false',
    'data-enable-grammarly': 'false',
    'data-lt-active': 'false',
  };
  var codeAttributes = CM.EditorView.contentAttributes.of(CODE_ATTRS);

  // Whether the user wants the browser's spellcheck in comments
  // (Settings, My preferences, Editor: Spelling). On unless turned off.
  function spellInComments() {
    var editor = window.Console && window.Console.prefs &&
                 window.Console.prefs.editor;
    return !editor || editor.spell !== false;
  }

  var marks = {};
  // A token's colour; a comment's mark, with `spell`, also asks the
  // browser to check its spelling there and only there: the content
  // element says spellcheck=false, and a browser asks the nearest
  // element that says either.
  function mark(cls, spell) {
    var key = cls + (spell ? ' spell' : '');
    if (!marks[key]) {
      marks[key] = CM.Decoration.mark(spell
          ? { class: cls, attributes: { spellcheck: 'true' } }
          : { class: cls });
    }
    return marks[key];
  }

  // `skip()` says when not to colour (a test file in the editor);
  // `spell()` whether comments are spellchecked.
  function decorate(v, skip, spell) {
    if (skip && skip()) return CM.Decoration.none;
    var checked = Boolean(spell && spell());
    var ranges = [];
    v.visibleRanges.forEach(function (r) {
      var pos = r.from;
      while (pos <= r.to) {
        var line = v.state.doc.lineAt(pos);
        var at = line.from;
        window.Fwl.tokens(line.text).forEach(function (t) {
          if (t[0] && t[1].length) {
            var m = mark(t[0], checked && t[0] === 'e-tok-comment');
            ranges.push(m.range(at, at + t[1].length));
          }
          at += t[1].length;
        });
        pos = line.to + 1;
      }
    });
    return CM.Decoration.set(ranges, true);
  }

  function highlighter(skip, spell) {
    return CM.ViewPlugin.fromClass(function (v) {
      this.decorations = decorate(v, skip, spell);
      this.update = function (u) {
        if (u.docChanged || u.viewportChanged) {
          this.decorations = decorate(u.view, skip, spell);
        }
      };
    }, { decorations: function (p) { return p.decorations; } });
  }

  // One diagnostic of `fwl check` ({line, col, severity, message, found,
  // suggestions}) as CodeMirror's: the word it is about underlined.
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

  // Put `list` on `view`: the diagnostics that name a line.
  function showDiagnostics(view, list) {
    view.dispatch(CM.setDiagnostics(view.state, (list || []).filter(
        function (d) { return d.line > 0; }).map(function (d) {
          return toCm(d, view.state);
        })));
  }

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

  // A small FWL editor in `host`: `opts.text`, `opts.onChange(text)`,
  // `opts.onSubmit()` for Ctrl+Enter, `opts.label` for its name. Its
  // comments are spellchecked as the editor's are.
  function small(host, opts) {
    opts = opts || {};
    var state = CM.EditorState.create({
      doc: opts.text || '',
      extensions: [
        CM.lineNumbers(),
        CM.highlightActiveLine(),
        CM.drawSelection(),
        CM.history(),
        CM.bracketMatching(),
        CM.closeBrackets(),
        CM.lintGutter(),
        CM.EditorState.tabSize.of(2),
        highlighter(null, spellInComments),
        theme,
        codeAttributes,
        CM.keymap.of([
          { key: 'Mod-Enter', preventDefault: true,
            run: function () {
              if (opts.onSubmit) opts.onSubmit();
              return true;
            } },
        ].concat(CM.closeBracketsKeymap, CM.defaultKeymap,
                 CM.historyKeymap, [CM.indentWithTab])),
        CM.EditorView.updateListener.of(function (u) {
          if (u.docChanged && opts.onChange) {
            opts.onChange(u.state.doc.toString());
          }
        }),
        CM.EditorView.contentAttributes.of({
          'aria-label': opts.label || 'FWL',
        }),
      ],
    });
    var view = new CM.EditorView({ state: state, parent: host });
    return {
      view: view,
      text: function () { return view.state.doc.toString(); },
      set: function (text) {
        view.dispatch({ changes: { from: 0, to: view.state.doc.length,
                                   insert: text || '' } });
      },
      diagnostics: function (list) { showDiagnostics(view, list); },
      focus: function () { view.focus(); },
    };
  }

  window.FwlCode = {
    highlighter: highlighter,
    codeAttributes: codeAttributes,
    spellInComments: spellInComments,
    toCm: toCm,
    showDiagnostics: showDiagnostics,
    theme: theme,
    small: small,
  };
})();
