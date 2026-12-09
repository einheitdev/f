// settings.js: the pages of settings that save as they are changed:
// Settings (templates/fw/settings.html.inja, the box's change rules),
// My account (fw/account, the user's preferences) and Settings, Access
// (fw/access, the console's certificate). Each marks its content
// [data-settings-page].
//
// A control saves when it is changed. A preference (`data-pref`) is
// posted to /settings/prefs as {key: value} and applied to this page
// at once (Console.setPref); a change rule (`data-rule`) to
// /settings/rules as {key, value}. What the box answered is written
// beside the control: "saved", or why not, and then the control goes
// back to what is in force.
(function () {
  'use strict';
  var doc = document;
  var page = doc.querySelector('[data-settings-page]');
  if (!page) return;

  // An address of the old Settings page whose part has moved (My
  // preferences, My account, SSH, the certificate) goes on to where it
  // is now: the server never sees a fragment.
  if (page.dataset.moved && location.hash.length > 1) {
    var moved = {};
    try { moved = JSON.parse(page.dataset.moved); } catch (e) { moved = {}; }
    var anchor = decodeURIComponent(location.hash.slice(1));
    var to = moved[anchor];
    if (!to) {
      Object.keys(moved).forEach(function (k) {
        if (!to && k.slice(-1) === '*' &&
            anchor.indexOf(k.slice(0, -1)) === 0) {
          to = moved[k];
        }
      });
    }
    if (to) {
      location.replace(to);
      return;
    }
  }
  if (!window.Console) return;

  // The preference a control sets, as Console.setPref names it.
  var LIVE = { theme: 'theme', density: 'density',
               time_style: 'time_style', time_zone: 'time_zone',
               num_style: 'num_style', num_group: 'num_group',
               num_bytes: 'num_bytes' };

  function stateOf(control) {
    var row = control.closest('li');
    return row ? row.querySelector('[data-set-state]') : null;
  }

  function say(control, text, state) {
    var el = stateOf(control);
    if (!el) return;
    el.textContent = text;
    el.dataset.state = state || '';
    clearTimeout(el.fade);
    if (state === 'good') {
      el.fade = setTimeout(function () {
        el.textContent = '';
        el.dataset.state = '';
      }, 2500);
    }
  }

  // Put a control back to `value`: what is in force.
  function show(control, value) {
    if (control.matches('[data-choice]')) {
      control.dataset.chosen = value;
      Array.prototype.forEach.call(
          control.querySelectorAll('button[data-value]'), function (b) {
            b.setAttribute('aria-pressed',
                           b.dataset.value === value ? 'true' : 'false');
          });
      return;
    }
    control.value = value;
    control.dataset.was = value;
  }

  function save(control, key, value, was) {
    var rule = control.hasAttribute('data-rule');
    var body = {};
    if (rule) { body.key = key; body.value = value; } else {
      body[key] = value;
    }
    say(control, 'saving', '');
    return window.Console.postJson(
        rule ? '/settings/rules' : '/settings/prefs', body
    ).then(function (j) {
      if (!j.ok) {
        show(control, was);
        if (!rule && LIVE[key]) window.Console.setPref(LIVE[key], was);
        say(control, j.error || 'It was not saved.', 'bad');
        return;
      }
      if (rule) {
        show(control, j.value || value);
        // A rule that is not at its default says so, and one that is
        // back at it stops saying so.
        var row = control.closest('li');
        if (row) {
          row.dataset.changed =
              String((j.value || value) !== row.dataset.default);
        }
      } else {
        control.dataset.was = value;
      }
      say(control, 'saved', 'good');
    }).catch(function () {
      show(control, was);
      if (!rule && LIVE[key]) window.Console.setPref(LIVE[key], was);
      say(control, 'The console did not answer; nothing was saved.', 'bad');
    });
  }

  // A segmented choice: console.js has already pressed the button.
  page.addEventListener('console:choice', function (e) {
    var control = e.target.closest('[data-pref], [data-rule]');
    if (!control) return;
    var key = control.dataset.pref || control.dataset.rule;
    var was = control.dataset.was || '';
    var value = e.detail.value;
    if (value === was) return;
    // Seen at once, saved after: a theme is judged by looking at it.
    if (control.dataset.pref && LIVE[key]) {
      window.Console.setPref(LIVE[key], value);
    }
    save(control, key, value, was).then(function () {
      control.dataset.was = control.dataset.chosen;
    });
  });

  // A select or a number: when it is left or Enter is pressed.
  page.addEventListener('change', function (e) {
    var control = e.target.closest('select[data-pref], input[data-pref], ' +
                                   'input[data-rule]');
    if (!control) return;
    var key = control.dataset.pref || control.dataset.rule;
    var was = control.dataset.was;
    var value = control.value.trim();
    if (value === was) return;
    if (control.type === 'number' &&
        (!/^\d+$/.test(value) ||
         Number(value) < Number(control.min) ||
         Number(value) > Number(control.max))) {
      show(control, was);
      say(control, control.min + ' to ' + control.max + '.', 'bad');
      return;
    }
    // A choice that changes how the page looks is seen at once.
    if (control.dataset.pref && LIVE[key]) {
      window.Console.setPref(LIVE[key], value);
    }
    save(control, key, value, was);
  });

  // What each control holds now is what a refusal goes back to.
  Array.prototype.forEach.call(
      page.querySelectorAll('[data-pref], [data-rule]'), function (c) {
        c.dataset.was = c.matches('[data-choice]') ? c.dataset.chosen
                                                   : c.value;
      });
  // The console's certificate: the two PEM texts go to the box, which
  // checks them and answers with the new fingerprint or with why not.
  var certForm = document.getElementById('cert-form');
  if (certForm) {
    certForm.addEventListener('submit', function (e) {
      e.preventDefault();
      // Text that is not PEM is said under its field (widgets.js), and
      // nothing is sent.
      if (window.ConsoleWidgets && !window.ConsoleWidgets.check(certForm)) {
        return;
      }
      var said = document.getElementById('cert-said');
      var button = document.getElementById('cert-install');
      var key = document.getElementById('cert-key');
      said.dataset.state = 'muted';
      said.textContent = 'The box is checking it.';
      button.disabled = true;
      window.Console.postJson('/settings/certificate', {
        certificate: document.getElementById('cert-pem').value,
        key: key.value
      }).then(function (j) {
        button.disabled = false;
        if (!j.ok) {
          said.dataset.state = 'bad';
          said.textContent = j.error || 'It was not installed.';
          return;
        }
        // The key has done its work here.
        key.value = '';
        said.dataset.state = 'good';
        said.textContent = 'Installed, SHA-256 ' + j.fingerprint + '. ' +
            (j.restarting
                ? 'The console is starting again with it: reload this ' +
                  'page in a few seconds.'
                : 'It is used from the console\'s next start.');
      }).catch(function () {
        button.disabled = false;
        said.dataset.state = 'bad';
        said.textContent = 'The console did not answer; nothing was ' +
            'installed.';
      });
    });
  }

  // For the end-to-end test: the page is wired.
  page.dataset.ready = 'true';
})();
