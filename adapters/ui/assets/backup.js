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
    $('#restore-file').value = '';
    $('#restore-name').textContent = '';
    $('#restore-plan').hidden = true;
    $('#restore-error').hidden = true;
  }

  // What the box says the backup would mean here.
  function show(plan) {
    var facts = $('#restore-facts');
    facts.textContent = '';
    fact(facts, 'taken from', plan.from || 'a box with no name');
    fact(facts, 'taken at', plan.taken_at || 'not said');
    fact(facts, 'written by f', plan.version || 'not said');
    fact(facts, 'it carries',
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
      verdict.textContent = 'It fits this box. Putting it into your ' +
          'candidates replaces what they hold; nothing is applied until ' +
          'you review and apply each.';
      stage.disabled = false;
    } else {
      verdict.dataset.state = 'bad';
      verdict.textContent = 'Not put into your candidates: ' +
          plan.why_not + '.';
      stage.disabled = true;
    }
    $('#restore-plan').hidden = false;
    $('#restore-plan').scrollIntoView({ block: 'nearest' });
  }

  function check() {
    $('#restore-error').hidden = true;
    window.Console.postJson('/settings/backup/check', { document: text })
        .then(function (j) {
          if (!j.ok) { refuse(j.error || 'The box did not say why.'); return; }
          show(j.plan);
        }).catch(function () { refuse('The dashboard did not answer.'); });
  }

  function chosen(input) {
    var file = input.files && input.files[0];
    if (!file) return;
    $('#restore-name').textContent = file.name;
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
      text = String(reader.result);
      check();
    };
    reader.onerror = function () { refuse('The file could not be read.'); };
    reader.readAsText(file);
  }

  function stage(button) {
    window.Console.ask({
      title: 'Put this backup into your candidates?',
      kind: 'danger',
      effect: 'Your network candidate becomes the backup\'s system ' +
          'configuration and your policy candidate its policy; edits ' +
          'you have staged in either are replaced. The box itself is ' +
          'not touched: each candidate is applied from its own review, ' +
          'with a confirm window.',
      ok: 'Put it into my candidates',
    }).then(function (yes) {
      if (!yes) return;
      button.disabled = true;
      window.Console.postJson('/settings/backup/restore',
                              { document: text }).then(function (j) {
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

  function init() {
    if (!$('#backup-page')) return;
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
