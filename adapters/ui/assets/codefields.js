// codefields.js: a field the console types code into is not prose, so
// nothing that checks prose marks it up. Loaded on every page (ShellMeta
// in console.cc, after the page's own scripts).
//
// What is code:
//
//   [data-w]                 a typed field: an address, a prefix, a
//                            port, a name, a key, a certificate. Not
//                            data-w="comment", which is prose.
//   [spellcheck="false"]     a field the page already said is not prose:
//                            the searches and filters, a dialog's field.
//   CodeMirror's find field  the editor's find and replace panel.
//   the terminal's textarea  xterm's hidden helper, which keys go to.
//
// Each gets what each checker reads on the element itself:
// spellcheck=false for the browser, autocorrect and autocapitalize off
// for a phone's keyboard, autocomplete=off where the page set none, and
// data-gramm, data-gramm_editor, data-enable-grammarly (Grammarly) and
// data-lt-active (LanguageTool), which do not read spellcheck.
//
// The policy editor and the Rules page's FWL sheet set the same on
// their own content (fwl-code.js), where comments may keep the
// browser's spellcheck. Fields that arrive later (a dialog, the editor's
// panel, the terminal) are found by a MutationObserver.
(function () {
  'use strict';
  var doc = document;
  if (window.FCodeFields) return;

  var FIELDS = '[data-w]:not([data-w="comment"]), ' +
               'input[spellcheck="false"], textarea[spellcheck="false"], ' +
               '.cm-search input.cm-textfield, ' +
               'textarea.xterm-helper-textarea';

  var ATTRS = {
    spellcheck: 'false',
    autocorrect: 'off',
    autocapitalize: 'off',
    'data-gramm': 'false',
    'data-gramm_editor': 'false',
    'data-enable-grammarly': 'false',
    'data-lt-active': 'false',
  };

  function quiet(el) {
    if (el.dataset.codeField) return;
    el.dataset.codeField = 'true';
    Object.keys(ATTRS).forEach(function (k) { el.setAttribute(k, ATTRS[k]); });
    // A field that names what it fills (username, a password) keeps it.
    if (!el.hasAttribute('autocomplete') &&
        (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA')) {
      el.setAttribute('autocomplete', 'off');
    }
  }

  function quietIn(node) {
    if (!node || node.nodeType !== 1) return;
    if (node.matches(FIELDS)) quiet(node);
    Array.prototype.forEach.call(node.querySelectorAll(FIELDS), quiet);
  }

  quietIn(doc.body);
  new MutationObserver(function (records) {
    records.forEach(function (r) {
      Array.prototype.forEach.call(r.addedNodes, quietIn);
    });
  }).observe(doc.body, { childList: true, subtree: true });

  window.FCodeFields = { quiet: quiet, fields: FIELDS };
})();
