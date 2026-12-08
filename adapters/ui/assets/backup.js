// backup.js: Settings, Backup. The chosen file is read here, in the
// page, and sent to the box twice at most: once to ask what it would
// mean on this box (nothing is written), and once, when the person
// says so, to put it into their candidates. Applying is not this
// page's: each candidate has its review.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }
  var text = '';
  // Where the backup being restored comes from: the chosen file, or
  // one the box keeps (its id). The check and the stage go to the
  // same place either way, and stage the same way.
  var stored = '';

  function make(tag, cls, words) {
    var e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (words !== undefined) e.textContent = words;
    return e;
  }

  function fact(list, key, value, state) {
    var row = make('div', 'c-kv');
    row.appendChild(make('dt', '', key));
    var dd = make('dd');
    if (state) {
      var word = make('span', 'c-word', value);
      word.dataset.state = state;
      dd.appendChild(word);
    } else {
      dd.textContent = value;
    }
    row.appendChild(dd);
    list.appendChild(row);
  }

  function refuse(why) {
    var box = $('#restore-error');
    box.textContent = why;
    box.hidden = false;
    $('#restore-plan').hidden = true;
  }

  function forget() {
    text = '';
    stored = '';
    var input = $('#restore-file');
    input.value = '';
    // The file control writes the name: tell it the file is gone.
    input.dispatchEvent(new Event('change', { bubbles: true }));
    $('#restore-plan').hidden = true;
    $('#restore-error').hidden = true;
  }

  // What the box says the backup would mean here.
  function show(plan) {
    var facts = $('#restore-facts');
    facts.textContent = '';
    fact(facts, 'from', plan.from || 'a box with no name');
    fact(facts, 'taken', plan.taken_at || 'not said');
    fact(facts, 'version', plan.version || 'not said');
    fact(facts, 'contains',
         'the system configuration' +
         (plan.has_policy ? ', the policy' : ', no policy') +
         (plan.has_daemon_config
             ? ', and the daemon\'s settings (shown, not restored)' : ''));
    var findings = $('#restore-findings');
    findings.textContent = '';
    (plan.interfaces || []).forEach(function (i) {
      var li = make('li');
      li.appendChild(make('span', '', i.interface + ': ' +
          (i.words || i.presence) +
          (i.detail ? ' (' + i.detail + ')' : '')));
      li.appendChild(make('span', 'c-sub', i.identity || ''));
      findings.appendChild(li);
    });
    (plan.diagnostics || []).forEach(function (d) {
      var li = make('li');
      var line = make('span', d.severity === 'error' ? 'c-bad' : '',
                      (d.code ? d.code + ': ' : '') + d.message +
                      (d.hint ? ' (' + d.hint + ')' : ''));
      li.appendChild(line);
      li.appendChild(make('span', 'c-sub', d.severity));
      findings.appendChild(li);
    });
    var verdict = $('#restore-verdict');
    var stage = $('#restore-stage');
    if (plan.clean) {
      verdict.dataset.state = '';
      verdict.textContent = 'It fits this box. Stage puts it into ' +
          'your candidates in place of what they hold; nothing is ' +
          'applied until you review and apply each.';
      stage.disabled = false;
    } else {
      verdict.dataset.state = 'bad';
      verdict.textContent = 'Not staged: ' +
          plan.why_not + '.';
      stage.disabled = true;
    }
    $('#restore-plan').hidden = false;
    $('#restore-plan').scrollIntoView({ block: 'nearest' });
  }

  function checkUrl() {
    return stored ? '/settings/backup/stored/' + stored + '/check'
                  : '/settings/backup/check';
  }

  function stageUrl() {
    return stored ? '/settings/backup/stored/' + stored + '/restore'
                  : '/settings/backup/restore';
  }

  function check() {
    $('#restore-error').hidden = true;
    window.Console.postJson(checkUrl(), stored ? {} : { document: text })
        .then(function (j) {
          if (!j.ok) { refuse(j.error || 'The box did not say why.'); return; }
          show(j.plan);
        }).catch(function () { refuse('The dashboard did not answer.'); });
  }

  function chosen(input) {
    var file = input.files && input.files[0];
    if (!file) return;
    $('#restore-staged').hidden = true;
    var most = Number($('#backup-page').dataset.mostBytes) || 0;
    if (most && file.size > most) {
      text = '';
      refuse(file.name + ' is ' + file.size + ' bytes, and a backup is ' +
             'at most ' + most + ': this is not one.');
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      stored = '';
      text = String(reader.result);
      check();
    };
    reader.onerror = function () { refuse('The file could not be read.'); };
    reader.readAsText(file);
  }

  function stage(button) {
    window.Console.ask({
      title: 'Stage this backup?',
      kind: 'danger',
      effect: 'Your network candidate becomes the backup\'s system ' +
          'configuration and your policy candidate its policy; edits ' +
          'you have staged in either are replaced. The box itself is ' +
          'not touched: each candidate is applied from its own review, ' +
          'with a confirm window.',
      ok: 'Stage',
    }).then(function (yes) {
      if (!yes) return;
      button.disabled = true;
      window.Console.postJson(stageUrl(),
                              stored ? {} : { document: text })
          .then(function (j) {
        if (!j.ok) {
          button.disabled = false;
          refuse(j.error || 'The box did not say why.');
          return;
        }
        // The page says what was staged once it is loaded again: the
        // candidates and their way on are the server's to state.
        try {
          sessionStorage.setItem('f-backup-staged',
                                 JSON.stringify(j.staged || {}));
        } catch (e) { /* the page still shows the candidates */ }
        location.href = j.next || '/settings/backup';
      }).catch(function () {
        button.disabled = false;
        refuse('The dashboard did not answer.');
      });
    });
  }

  // What the restore that led here put where.
  function staged() {
    var out = $('#restore-staged');
    if (!out) return;
    var raw = null;
    try {
      raw = sessionStorage.getItem('f-backup-staged');
      sessionStorage.removeItem('f-backup-staged');
    } catch (e) { return; }
    if (!raw) return;
    var s = {};
    try { s = JSON.parse(raw); } catch (e) { return; }
    var parts = [];
    if (s.system) {
      parts.push('its system configuration is your network candidate');
    }
    if (s.policy) parts.push('its policy is your policy candidate');
    var words = parts.length
        ? 'The backup was read: ' + parts.join(', and ') + '.'
        : 'The backup was read and changed neither candidate.';
    (s.notes || []).forEach(function (n) { words += ' Note: ' + n + '.'; });
    out.textContent = words + ' Nothing was applied.';
    out.hidden = false;
  }

  // A backup the box keeps, to be restored: checked like a file.
  function restoreStored(id) {
    if (!$('#restore-plan')) return;
    text = '';
    stored = id;
    var name = $('#restore-name');
    if (name) {
      name.textContent = 'Backup ' + id + ', kept on this box';
      name.dataset.empty = 'false';
    }
    $('#restore-staged').hidden = true;
    check();
  }

  // The schedule: the mode decides which fields count.
  function modeShown(mode) {
    doc.querySelectorAll('[data-when]').forEach(function (el) {
      var w = el.dataset.when;
      el.hidden = !(w === 'timed' ? (mode === 'daily' || mode === 'weekly')
                                  : w === mode);
    });
  }

  function saveSchedule(button) {
    var form = $('#backup-schedule');
    if (window.ConsoleWidgets && !window.ConsoleWidgets.check(form)) return;
    var err = $('[data-error]', form);
    err.hidden = true;
    var mode = $('#backup-mode').dataset.chosen;
    var body = {
      mode: mode,
      keep_last: $('#backup-keep-last').value.trim(),
      keep_days: $('#backup-keep-days').value.trim(),
    };
    if (mode === 'daily' || mode === 'weekly') body.at = $('#backup-at').value;
    if (mode === 'weekly') body.day = $('#backup-day').value;
    button.disabled = true;
    window.Console.postJson('/settings/backup/schedule', body)
        .then(function (j) {
          button.disabled = false;
          if (!j.ok) {
            err.textContent = j.error || 'The box did not say why.';
            err.hidden = false;
            return;
          }
          location.reload();
        }).catch(function () {
          button.disabled = false;
          err.textContent = 'The dashboard did not answer.';
          err.hidden = false;
        });
  }

  function init() {
    if (!$('#backup-page')) return;
    doc.addEventListener('click', function (e) {
      var b = e.target.closest ? e.target.closest('[data-restore]') : null;
      if (b) restoreStored(b.dataset.restore);
    });
    var mode = $('#backup-mode');
    if (mode) {
      modeShown(mode.dataset.chosen);
      doc.addEventListener('console:choice', function (e) {
        if (!e.detail || e.detail.name !== 'backup-mode') return;
        mode.dataset.chosen = e.detail.value;
        modeShown(e.detail.value);
      });
      $('#backup-schedule-save').addEventListener('click', function (e) {
        saveSchedule(e.currentTarget);
      });
    }
    var input = $('#restore-file');
    if (input) {
      input.addEventListener('change', function () { chosen(input); });
      $('#restore-forget').addEventListener('click', forget);
      $('#restore-stage').addEventListener('click', function (e) {
        stage(e.currentTarget);
      });
    }
    staged();
    doc.documentElement.dataset.backupReady = 'true';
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
