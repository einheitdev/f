// monitoring.js: Settings, Monitoring. The scrape configuration's copy
// button, the metrics account (POSTed to the console, which hashes the
// password before f-confd sees it), and one scrape on request.
(function () {
  'use strict';
  var doc = document;

  function said(id, text, state) {
    var el = doc.getElementById(id);
    if (!el) return;
    el.textContent = text;
    if (state) { el.dataset.state = state; } else { delete el.dataset.state; }
  }

  function initCopy() {
    var button = doc.getElementById('metrics-copy');
    if (!button) return;
    button.addEventListener('click', function () {
      var text = doc.getElementById(button.dataset.copyTarget).textContent;
      var done = function () {
        button.dataset.state = 'good';
        setTimeout(function () { delete button.dataset.state; }, 1500);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, done);
      } else {
        done();
      }
    });
  }

  function initAccount() {
    var form = doc.getElementById('metrics-pw-form');
    if (!form) return;
    function send(body) {
      said('metrics-pw-said', 'Sending...');
      window.Console.postJson('/settings/monitoring/password', body)
          .then(function (j) {
            if (j.ok) {
              said('metrics-pw-said', j.user ? 'Set for ' + j.user
                                             : 'Removed', 'good');
              doc.getElementById('metrics-password').value = '';
              return;
            }
            said('metrics-pw-said', j.error || 'It did not work', 'bad');
          });
    }
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      send({ user: doc.getElementById('metrics-user').value.trim(),
             password: doc.getElementById('metrics-password').value });
    });
    doc.getElementById('metrics-pw-clear').addEventListener('click',
      function () {
        window.Console.ask({
          title: 'Remove the metrics account?',
          kind: 'immediate',
          effect: 'With Password on, every scrape is refused until an ' +
              'account is set again.',
          ok: 'Remove',
        }).then(function (yes) { if (yes) send({}); });
      });
  }

  function initSample() {
    var button = doc.getElementById('metrics-sample-take');
    if (!button) return;
    button.addEventListener('click', function () {
      button.disabled = true;
      said('metrics-sample-said', 'Scraping...');
      fetch('/settings/monitoring/sample', { credentials: 'same-origin' })
          .then(function (r) { return r.json(); })
          .then(function (j) {
            button.disabled = false;
            var pre = doc.getElementById('metrics-sample-text');
            if (j.ok) {
              pre.textContent = j.text;
              pre.hidden = false;
              said('metrics-sample-said', '');
            } else {
              said('metrics-sample-said', j.error || 'No answer', 'bad');
            }
          }).catch(function () {
            button.disabled = false;
            said('metrics-sample-said', 'The dashboard did not answer.',
                 'bad');
          });
    });
  }

  function init() {
    initCopy();
    initAccount();
    initSample();
    doc.documentElement.dataset.monitoringReady = 'true';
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
