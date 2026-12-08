// tables.js: Policy, Tables. A table's declaration is policy and goes
// into the candidate (/policy/tables/declare); its entries are data on
// the running policy and fd writes them at once
// (/policy/tables/entries). Everything is asked in the console's own
// dialog, and every dialog says which of the two it is.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }
  function $$(sel, el) {
    return Array.prototype.slice.call((el || doc).querySelectorAll(sel));
  }
  function parse(text, fallback) {
    try { return JSON.parse(text); } catch (e) { return fallback; }
  }

  var IMMEDIATE = 'This is a table write on the running policy and ' +
      'takes effect at once, as einheit-f table does it. Nothing is ' +
      'recompiled, there is no confirm window and nothing to revert. ' +
      'It is recorded in the change log with your name.';
  var POLICY = 'This is a policy change: it goes into your candidate, ' +
      'and nothing changes on the box until the candidate is reviewed, ' +
      'applied and confirmed.';

  function show(box, text) {
    if (!box) return;
    box.textContent = text;
    box.hidden = false;
  }

  // ---- declarations -------------------------------------------------------

  // The dialog for a declaration. `decl` is the table being changed,
  // or null for a new one; `kinds` and `names` come from the page.
  function declare(decl, kinds, names) {
    var editing = Boolean(decl);
    decl = decl || {};
    var options = kinds.map(function (k) {
      return { value: k.name, label: k.name +
          (k.by_rules ? '' : '  (not read by rules)') };
    });
    return window.Console.ask({
      title: editing ? 'Change table ' + decl.name : 'New table',
      text: editing ? '' : 'A set of addresses, prefixes or ports that ' +
          'rules read with "in <table>".',
      effect: POLICY,
      ok: editing ? 'Save to candidate' : 'Add to candidate',
      wide: true,
      fields: [{
        name: 'name', label: 'Name', value: decl.name || '',
        placeholder: 'blocked',
        hint: editing ? 'A table keeps its name: rules read it by it.'
                      : 'Letters, digits and _, starting with a letter.',
        showIf: function () { return !editing; },
        validate: function (v) {
          v = v.trim();
          if (!v) return 'The table needs a name.';
          if (!/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(v)) {
            return 'Only letters, digits and _, starting with a letter.';
          }
          if (names.indexOf(v) >= 0) {
            return 'The policy already declares a table ' + v + '.';
          }
          return '';
        },
        normalise: function (v) { return v.trim(); },
      }, {
        name: 'kind', label: 'Kind',
        options: options, value: decl.kind || 'ipv4',
        hint: 'What an entry is: ipv4 and ipv6 hold single addresses, ' +
              'cidr4 and cidr6 prefixes, port ports.',
      }, {
        name: 'max', label: 'Max entries',
        value: decl.max || '1024',
        hint: 'The most entries the table may hold.',
        validate: function (v) {
          return /^[1-9][0-9]{0,8}$/.test(v.trim())
              ? '' : 'A number from 1.';
        },
        normalise: function (v) { return v.trim(); },
      }, {
        name: 'fed', label: 'Source',
        options: [
          { value: 'hand', label: 'by hand, from here and the CLI ' +
                                  '(kept in a file)' },
          { value: 'file', label: 'a file something else maintains' },
          { value: 'rules', label: 'rules write it (remember), for a ' +
                                   'time' },
        ],
        value: decl.ttl ? 'rules' : (decl.source && !decl.writable
            ? 'file' : 'hand'),
      }, {
        name: 'ttl', label: 'TTL',
        value: decl.ttl || '600',
        hint: 'Seconds a remembered entry lives.',
        showIf: function (v) { return v.fed === 'rules'; },
        validate: function (v) {
          return /^[1-9][0-9]{0,8}$/.test(v.trim())
              ? '' : 'A number of seconds from 1.';
        },
        normalise: function (v) { return v.trim(); },
      }, {
        name: 'source', label: 'File', value: decl.source || '',
        placeholder: '/etc/f/tables/<name>.txt',
        hint: 'An absolute path. Empty for /etc/f/tables/<name>.txt. ' +
              'One entry per line.',
        showIf: function (v) { return v.fed !== 'rules'; },
        validate: function (v) {
          v = v.trim();
          if (v && v.charAt(0) !== '/') return 'An absolute path.';
          if (/["\\\s]/.test(v)) {
            return 'No spaces, quotes or backslashes in the path.';
          }
          return '';
        },
        normalise: function (v) { return v.trim(); },
      }],
    }).then(function (got) {
      if (!got) return null;
      var name = editing ? decl.name : got.name;
      var body = {
        op: editing ? 'replace' : 'add', name: name, kind: got.kind,
        max: got.max, ttl: '', source: '', writable: '',
      };
      if (got.fed === 'rules') {
        body.ttl = got.ttl;
      } else {
        body.source = got.source || '/etc/f/tables/' + name + '.txt';
        body.writable = got.fed === 'hand' ? 'true' : '';
      }
      return window.Console.postJson('/policy/tables/declare', body)
        .then(function (j) {
          if (j.ok) return { name: name, next: j.next };
          return window.Console.ask({
            title: 'The table was not ' + (editing ? 'changed' : 'added'),
            text: j.error, ok: 'Close', cancel: 'Dismiss',
          }).then(function () { return null; });
        });
    });
  }

  // For the rule form's "new table..." shortcut.
  window.Tables = {
    create: function (kinds, names) { return declare(null, kinds, names); },
  };

  function initDeclarations(page) {
    var kinds = parse(page.dataset.kinds, []);
    var names = parse(page.dataset.names, []);
    var box = $('#table-decl');
    if ($('#table-new')) {
      $('#table-new').addEventListener('click', function () {
        declare(null, kinds, names).then(function (done) {
          if (done) location.href = done.next;
        });
      });
    }
    // "New table" where a learned table says it cannot be filled by hand.
    $$('[data-new-table]').forEach(function (b) {
      b.addEventListener('click', function () {
        declare(null, kinds, names).then(function (done) {
          if (done) location.href = done.next;
        });
      });
    });
    if ($('#table-edit')) {
      $('#table-edit').addEventListener('click', function () {
        declare(parse(box.dataset.decl, {}), kinds, []).then(function (done) {
          if (done) location.href = done.next;
        });
      });
    }
    if ($('#table-delete')) {
      $('#table-delete').addEventListener('click', function () {
        var name = box.dataset.name;
        window.Console.ask({
          title: 'Delete table ' + name + '?',
          effect: 'The declaration is taken out of your candidate. ' +
                  POLICY + ' It is refused while a rule still names ' +
                  'the table.',
          kind: 'danger',
          ok: 'Delete from candidate',
        }).then(function (yes) {
          if (!yes) return;
          window.Console.postJson('/policy/tables/declare', {
            op: 'remove', name: name,
          }).then(function (j) {
            if (j.ok) { location.href = j.next; return; }
            show($('[data-error]', box), j.error);
          });
        });
      });
    }
  }

  // ---- entries ------------------------------------------------------------

  var RESULT = 'einheit:tables:result';
  var AGAIN = 'einheit:tables:again';

  // One line of the page's own verdict on what is typed: the server's
  // words (ParseEntries), so the field and the write never disagree.
  function check(table, text) {
    return window.Console.postJson('/policy/tables/check', {
      table: table, text: text,
    });
  }

  // The single-entry field: type, Enter. It says what it will add, or
  // why what is typed is not an entry, as it is typed.
  function initAddOne(table) {
    var form = $('#entry-add');
    if (!form) return;
    var input = $('#entry-one'), note = $('#entry-one-note');
    var words = note.dataset.words;
    var rest = note.innerHTML;
    var timer = null, seq = 0;
    function say(text, state) {
      note.textContent = text;
      note.dataset.state = state || '';
      if (state === 'bad') {
        input.setAttribute('aria-invalid', 'true');
      } else {
        input.removeAttribute('aria-invalid');
      }
    }
    function judge() {
      var text = input.value.trim();
      var mine = ++seq;
      if (!text) {
        note.innerHTML = rest;
        note.dataset.state = '';
        input.removeAttribute('aria-invalid');
        return Promise.resolve(null);
      }
      return check(table, text).then(function (j) {
        if (mine !== seq) return null;
        if (!j.ok) { say(j.error || 'It could not be checked.', 'bad'); return null; }
        if (j.refused.length) {
          say('"' + j.refused[0].text + '" is ' + j.refused[0].why +
              '. This table holds ' + words + '.', 'bad');
          return null;
        }
        if (!j.accepted.length) return null;
        say('Enter adds ' + j.accepted.join(', ') + ' to ' + table +
            ' at once.', 'good');
        return j.accepted;
      });
    }
    input.addEventListener('input', function () {
      clearTimeout(timer);
      timer = setTimeout(judge, 180);
    });
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      clearTimeout(timer);
      if (!input.value.trim()) {
        say('Type ' + words + ' first.', 'bad');
        input.focus();
        return;
      }
      judge().then(function (accepted) {
        if (!accepted) { input.focus(); return; }
        write('add', table, accepted.join('\n'), false, true);
      });
    });
    var again = null;
    try {
      again = sessionStorage.getItem(AGAIN);
      sessionStorage.removeItem(AGAIN);
    } catch (e) { again = null; }
    if (again === table || form.dataset.focus === 'true') input.focus();
  }

  // A file of entries is read here, in the page, and shown in the
  // paste dialog before anything is sent.
  function initFile(openDialog) {
    var pick = $('#entries-file');
    if (!pick) return;
    pick.addEventListener('change', function () {
      var file = pick.files && pick.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function () {
        pick.value = '';
        openDialog('add', String(reader.result), file.name);
      };
      reader.readAsText(file);
    });
  }

  // What the last write did, said on the page it reloads into.
  function showResult() {
    var box = $('#entries-result');
    var saved = null;
    try {
      saved = parse(sessionStorage.getItem(RESULT), null);
      sessionStorage.removeItem(RESULT);
    } catch (e) { saved = null; }
    if (!box || !saved || saved.table !== $('#entries-bar').dataset.table) {
      return;
    }
    box.textContent = '';
    var head = doc.createElement('span');
    head.id = 'entries-result-text';
    head.textContent = saved.text;
    box.appendChild(head);
    (saved.refused || []).slice(0, 20).forEach(function (r) {
      var line = doc.createElement('span');
      line.className = 'c-bad';
      line.dataset.refused = r.text;
      line.textContent = 'line ' + r.line + ': ' + r.text + ' (' + r.why +
                         ')';
      box.appendChild(line);
    });
    box.hidden = false;
  }

  function words(op, j) {
    var n = j.accepted;
    var refused = (j.refused || []).length;
    var did = { add: 'added', remove: 'removed', replace: 'now holds',
                forget: 'forgotten' }[op];
    var text = op === 'reload'
        ? 'Re-read from its source.'
        : (op === 'replace' ? 'The table now holds ' + n + ' entr' +
                              (n === 1 ? 'y' : 'ies') + '.'
                            : n + ' entr' + (n === 1 ? 'y' : 'ies') + ' ' +
                              did + '.');
    if (refused) {
      text += ' ' + refused + ' line' + (refused === 1 ? '' : 's') +
              ' refused:';
    }
    return text;
  }

  function write(op, table, text, force, again) {
    var err = $('#entries-bar').parentNode.querySelector('[data-error]');
    if (err) err.hidden = true;
    return window.Console.postJson('/policy/tables/entries', {
      op: op, table: table, text: text || '', force: force ? 'true' : '',
    }).then(function (j) {
      if (j.ok && again) {
        // The next entry is typed where the last one was.
        try { sessionStorage.setItem(AGAIN, table); } catch (e) {
          /* the field is one click away */
        }
      }
      if (!j.ok) {
        var why = j.error || 'It did not work.';
        (j.refused || []).slice(0, 8).forEach(function (r) {
          why += '\n  line ' + r.line + ': ' + r.text + ' (' + r.why + ')';
        });
        if (err) {
          err.style.whiteSpace = 'pre-wrap';
          show(err, why);
        }
        return;
      }
      try {
        sessionStorage.setItem(RESULT, JSON.stringify({
          table: table, text: words(op, j), refused: j.refused || [],
        }));
      } catch (e) { /* the page still reloads into the new entries */ }
      location.reload();
    });
  }

  function initEntries() {
    var bar = $('#entries-bar');
    if (!bar) return;
    var table = bar.dataset.table, kind = bar.dataset.kind;
    var words = bar.dataset.words || ('an entry of kind ' + kind);

    // The paste box, for adding a list or replacing the table with
    // one. `text` is what it starts with (a file's content), `from`
    // the file's name.
    function paste(op, text, from) {
      var timer = null, seq = 0;
      var asked = window.Console.ask({
        title: (op === 'add' ? 'Add entries to ' : 'Replace all of ') +
               table,
        text: (from ? 'From ' + from + '. ' : '') + (op === 'add'
            ? 'One entry per line: ' + words + '. Lines that are not ' +
              'entries are left out and listed afterwards.'
            : 'The table will hold exactly these entries and no ' +
              'others, one per line: ' + words + '. If one line is ' +
              'not an entry, nothing is replaced.'),
        effect: IMMEDIATE,
        kind: 'immediate',
        wide: true,
        ok: op === 'add' ? 'Add now' : 'Replace now',
        fields: [{
          name: 'text', label: 'Entries', type: 'textarea', file: true,
          value: text || '',
          placeholder: bar.dataset.example
              ? bar.dataset.example + '\n# a comment' : '',
          hint: 'Paste a list, or fill it from a file. # starts a ' +
                'comment.',
          validate: function (v) {
            return op === 'add' && !v.trim() ? 'Nothing to add.' : '';
          },
        }].concat(op === 'replace' ? [{
          name: 'force', type: 'checkbox',
          label: 'Replace even if that removes most of the table',
          hint: 'fd refuses a replacement that looks like a mistake ' +
                '(far fewer entries than before) unless told so.',
        }] : []),
        // Counted as it is pasted, in the write's own words.
        onInput: function (values, dlg) {
          clearTimeout(timer);
          timer = setTimeout(function () {
            var mine = ++seq;
            var note = dlg.querySelector('.c-dialog-note');
            if (!values.text.trim() || !note) return;
            check(table, values.text).then(function (j) {
              if (mine !== seq || !j.ok || !doc.contains(note)) return;
              var n = j.accepted.length, r = j.refused.length;
              note.textContent = n + ' entr' + (n === 1 ? 'y' : 'ies') +
                  (r ? ', ' + r + ' line' + (r === 1 ? '' : 's') +
                       ' that ' + (r === 1 ? 'is' : 'are') +
                       ' not: line ' + j.refused[0].line + ' "' +
                       j.refused[0].text + '" is ' + j.refused[0].why
                     : ', every line is one');
              note.dataset.state = r ? 'bad' : '';
            });
          }, 200);
        },
      });
      // A file's lines are counted as soon as they are shown.
      var area = doc.querySelector('dialog[open] textarea');
      if (text && area) {
        area.dispatchEvent(new Event('input', { bubbles: true }));
      }
      asked.then(function (got) {
        if (got) write(op, table, got.text, got.force === 'true');
      });
    }
    initAddOne(table);
    initFile(paste);
    showResult();
    doc.addEventListener('click', function (e) {
      var b = e.target.closest('[data-entries]');
      if (!b) return;
      var op = b.dataset.entries;
      if (op === 'file') {
        $('#entries-file').click();
        return;
      }
      if (op === 'add' || op === 'replace') {
        paste(op, '', '');
        return;
      }
      if (op === 'reload') {
        window.Console.ask({
          title: 'Reload ' + table + ' from its source?',
          effect: 'fd reads the table\'s file again and makes the table ' +
                  'match it. ' + IMMEDIATE,
          kind: 'immediate',
          ok: 'Reload now',
        }).then(function (yes) { if (yes) write('reload', table); });
        return;
      }
      var entry = b.dataset.entry;
      window.Console.ask({
        title: (op === 'forget' ? 'Forget ' : 'Remove ') + entry + '?',
        effect: (op === 'forget'
            ? entry + ' is taken out of ' + table + ' before its time ' +
              'is up. The rule that remembered it writes it again if ' +
              'the same thing happens again. '
            : entry + ' is taken out of ' + table + ' and its file. ') +
            IMMEDIATE,
        kind: 'immediate',
        ok: op === 'forget' ? 'Forget now' : 'Remove now',
      }).then(function (yes) { if (yes) write(op, table, entry); });
    });
  }

  function init() {
    var page = $('#tables-page');
    if (!page) return;
    initDeclarations(page);
    initEntries();
    if (window.Fwl) window.Fwl.paint();
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
