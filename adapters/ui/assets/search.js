// search.js: every search and filter field of the console can be
// cleared, the same way everywhere. Loaded on every page (ShellMeta in
// ui_adapter.cc, after the page's own scripts).
//
// What it applies to:
//
//   input[data-search]       a field of this product's pages that
//                            searches or filters. data-search may name
//                            the clear button ("Clear the filter");
//                            empty, it says "Clear search" or, for a
//                            field whose label says filter, "Clear the
//                            filter".
//   [data-search-submit]     with it, a field whose form was submitted
//                            with text in it submits its form again
//                            when it is cleared, so that the page shows
//                            everything again. An emptied search field
//                            is never sent in a GET form's query.
//   .c-picker-search         the search of einheit-ui's pickers
//                            (select.js), made when a picker opens.
//   CodeMirror's find field  the editor's find and replace panel.
//   input[data-cmd]          the console's "Go to a page".
//
// Each gets a small button at its right end, there only while the field
// has text (search.css, by :placeholder-shown). It empties the field,
// raises `input` and `change` as typing would (and `search` on a
// type=search field), so whatever listens to the field (the live
// filters, the URL's query, a list's own filter, a picker) shows
// everything again, and gives the focus back to the field. Escape in a
// field with text does the same; in an empty one Escape does what it
// did before (closes a picker, leaves the field). The editor's find
// keeps Escape for itself, and so does "Go to a page", which already
// empties itself on Escape.
//
// Fields that arrive later (a picker's popup, a fragment swapped in,
// the editor's panel) are found by a MutationObserver. No framework,
// no dependency.
(function () {
  'use strict';
  var doc = document;
  if (window.FSearch) return;

  var FIELDS = 'input[data-search], input.c-picker-search, ' +
               '.cm-search input[main-field], input[data-cmd]';

  // Where Escape belongs to someone else.
  function ownsEscape(input) {
    return !!input.closest('.cm-editor') || input.matches('[data-cmd]');
  }

  function labelOf(input) {
    var said = input.getAttribute('data-search') || '';
    if (said) return said;
    var about = (input.getAttribute('aria-label') || '') + ' ' +
                (input.getAttribute('placeholder') || '');
    return /filter/i.test(about) ? 'Clear the filter' : 'Clear search';
  }

  function fire(input, type) {
    input.dispatchEvent(new Event(type, { bubbles: true }));
  }

  // Empty the field as if its text had been deleted by hand.
  function clear(input) {
    if (!input.value) return false;
    input.value = '';
    fire(input, 'input');
    fire(input, 'change');
    if (input.type === 'search') fire(input, 'search');
    // A field whose text the page was asked for (the server wrote it
    // back as its value) asks again, for everything.
    var form = input.form;
    if (form && input.hasAttribute('data-search-submit') &&
        input.defaultValue.trim() !== '') {
      if (form.requestSubmit) { form.requestSubmit(); } else { form.submit(); }
    }
    return true;
  }

  function enhance(input) {
    if (input.dataset.searchReady || input.type === 'hidden') return;
    input.dataset.searchReady = 'true';
    // The button shows by :placeholder-shown, which needs a placeholder.
    if (!input.hasAttribute('placeholder')) input.placeholder = ' ';
    var focused = doc.activeElement === input;
    var from = focused ? input.selectionStart : null;
    var to = focused ? input.selectionEnd : null;
    var box = doc.createElement('span');
    box.className = 'f-search';
    // A width the page gave the field is the box's now: the field fills
    // the box, and the button sits inside it.
    if (input.style.width) {
      box.style.width = input.style.width;
      input.style.width = '';
    }
    if (input.style.maxWidth) {
      box.style.maxWidth = input.style.maxWidth;
      input.style.maxWidth = '';
    }
    input.parentNode.insertBefore(box, input);
    box.appendChild(input);
    var x = doc.createElement('button');
    x.type = 'button';
    x.className = 'f-search-x';
    x.setAttribute('aria-label', labelOf(input));
    x.setAttribute('data-tip', '');
    if (input.id) x.setAttribute('aria-controls', input.id);
    // A picker closes when the focus leaves its field by Tab: there the
    // button is for the pointer, and Escape is the keyboard's way.
    if (input.matches('.c-picker-search')) x.tabIndex = -1;
    var svg = doc.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', 'c-ic c-ic-12');
    svg.setAttribute('aria-hidden', 'true');
    var use = doc.createElementNS('http://www.w3.org/2000/svg', 'use');
    use.setAttribute('href', '/assets/console/icons.svg#close');
    svg.appendChild(use);
    x.appendChild(svg);
    // The field keeps the focus while the pointer presses the button:
    // a picker or a menu that closes on blur stays open.
    x.addEventListener('mousedown', function (e) { e.preventDefault(); });
    x.addEventListener('click', function (e) {
      e.preventDefault();
      e.stopPropagation();
      clear(input);
      input.focus();
    });
    box.appendChild(x);
    // Moving a field out of its place takes its focus with it.
    if (focused) {
      input.focus({ preventScroll: true });
      try { input.setSelectionRange(from, to); } catch (err) { /* none */ }
    }
  }

  function enhanceIn(node) {
    if (!node || node.nodeType !== 1) return;
    if (node.matches(FIELDS)) enhance(node);
    Array.prototype.forEach.call(node.querySelectorAll(FIELDS), enhance);
  }

  // Escape in a field with text empties it, before anything else hears
  // of it (the framework's filters leave the field on Escape, a picker
  // closes).
  doc.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape' || e.isComposing || e.defaultPrevented) return;
    var t = e.target;
    if (!t || !t.matches || !t.matches(FIELDS) || ownsEscape(t)) return;
    if (!clear(t)) return;
    e.preventDefault();
    e.stopPropagation();
  }, true);

  // An emptied search field says nothing in a GET form's query: the
  // address of everything is the page's address without `q=`.
  doc.addEventListener('formdata', function (e) {
    var form = e.target;
    if ((form.method || 'get').toLowerCase() !== 'get') return;
    Array.prototype.forEach.call(
        form.querySelectorAll('input[data-search][name]'), function (i) {
          if (i.form === form && !i.value.trim()) e.formData.delete(i.name);
        });
  });

  enhanceIn(doc.body);
  new MutationObserver(function (records) {
    records.forEach(function (r) {
      Array.prototype.forEach.call(r.addedNodes, enhanceIn);
    });
  }).observe(doc.body, { childList: true, subtree: true });

  window.FSearch = { clear: clear, enhance: enhance };
})();
