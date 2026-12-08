// diagnostics.js: Network, Diagnostics. Posts the form, and asks for
// what the run has printed since the last answer until it is done.
// What is run is the server's to decide from the form's four words;
// what comes back is put on the page as text, never as markup.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }
  var run = null;

  function state(text) { $('#diag-state').textContent = text; }

  function refuse(why) {
    var box = $('#diag-error');
    box.textContent = why;
    box.hidden = false;
  }

  function finish() {
    run = null;
    $('#diag-run').disabled = false;
    $('#diag-stop').hidden = true;
  }

  function poll() {
    if (!run) return;
    var mine = run;
    fetch('/network/diagnostics/job?id=' + encodeURIComponent(mine.id) +
          '&from=' + mine.next, { credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (j) {
          if (run !== mine) return;
          if (!j.ok) { refuse(j.error || 'The run is gone.'); finish(); return; }
          var out = $('#diag-output');
          if (j.out) {
            out.appendChild(doc.createTextNode(j.out));
            out.scrollTop = out.scrollHeight;
          }
          mine.next = j.next;
          if (j.done) {
            state(j.state + (j.note ? ': ' + j.note : ''));
            out.dataset.state = j.state;
            finish();
            return;
          }
          state('running');
          setTimeout(poll, 400);
        }).catch(function () {
          if (run !== mine) return;
          refuse('The dashboard did not answer.');
          finish();
        });
  }

  function start(form) {
    $('#diag-error').hidden = true;
    var body = {};
    ['tool', 'target', 'count', 'wait'].forEach(function (name) {
      body[name] = form.elements[name].value;
    });
    $('#diag-run').disabled = true;
    window.Console.postJson('/network/diagnostics/run', body)
        .then(function (j) {
          if (!j.ok) {
            $('#diag-run').disabled = false;
            refuse(j.error || 'The box did not say why.');
            return;
          }
          var out = $('#diag-output');
          out.textContent = '';
          out.hidden = false;
          delete out.dataset.state;
          var words = $('#diag-words');
          words.textContent = '$ ' + j.words;
          words.hidden = false;
          $('#diag-stop').hidden = false;
          state('running');
          run = { id: j.id, next: 0 };
          poll();
        }).catch(function () {
          $('#diag-run').disabled = false;
          refuse('The dashboard did not answer.');
        });
  }

  function init() {
    var form = $('#diag-form');
    if (form) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        // A typed field that refuses its value says so where it stands
        // (widgets.js), and nothing is run.
        if (window.ConsoleWidgets && !window.ConsoleWidgets.check(form)) {
          return;
        }
        if (!run) start(form);
      });
      // The two numbers are a ping's and a traceroute's.
      form.elements.tool.addEventListener('change', function () {
        var lookup = form.elements.tool.value === 'lookup';
        Array.prototype.forEach.call(
            form.querySelectorAll('[data-diag-numbers]'),
            function (el) { el.hidden = lookup; });
      });
      $('#diag-stop').addEventListener('click', function () {
        if (!run) return;
        window.Console.postJson('/network/diagnostics/stop',
                                { id: run.id });
      });
    }
    doc.documentElement.dataset.diagnosticsReady = 'true';
  }

  function begin() {
    if (window.Console) { init(); return; }
    setTimeout(begin, 20);
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', begin);
  } else {
    begin();
  }
})();
