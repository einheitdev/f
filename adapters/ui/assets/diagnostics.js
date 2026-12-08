// diagnostics.js: Network, Diagnostics. Starts a run over the page's
// stream (toolstream.js) and shows each line the box sends as it
// comes. What is run is the server's to decide from the form's words;
// what comes back is put on the page as text, never as markup.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }
  // Lines kept on the page; the box keeps its own scrollback.
  var MOST_LINES = 3000;
  var run = null;
  var stream = null;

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

  function line(text, kind) {
    var out = $('#diag-output');
    var el = doc.createElement('span');
    el.className = 'c-line' + (kind ? ' c-line-' + kind : '');
    el.textContent = text + '\n';
    out.appendChild(el);
    while (out.childNodes.length > MOST_LINES) out.removeChild(out.firstChild);
    out.scrollTop = out.scrollHeight;
  }

  function onMessage(m) {
    if (!run || m.id !== run.id) return;
    if (m.type === 'line') {
      line(m.t, m.s === 'err' ? 'err' : '');
    } else if (m.type === 'note') {
      if (m.t.indexOf('$ ') !== 0) line(m.t, 'note');
    } else if (m.type === 'gap') {
      line('[lines ' + m.from + ' to ' + (m.to - 1) +
           ' are no longer kept]', 'note');
    } else if (m.type === 'state') {
      var out = $('#diag-output');
      out.dataset.seq = String(m.seq);
      if (m.done) {
        state(m.state + (m.note ? ': ' + m.note : ''));
        out.dataset.state = m.state;
        finish();
      } else {
        state('running');
      }
    }
  }

  function start(form) {
    $('#diag-error').hidden = true;
    var body = {};
    ['tool', 'target', 'count', 'wait'].forEach(function (name) {
      body[name] = form.elements[name].value;
    });
    $('#diag-run').disabled = true;
    stream.start(body).then(function (j) {
      var out = $('#diag-output');
      out.textContent = '';
      out.hidden = false;
      delete out.dataset.state;
      var words = $('#diag-words');
      words.textContent = '$ ' + j.words;
      words.hidden = false;
      $('#diag-stop').hidden = false;
      state('running');
      run = {id: j.id};
      out.dataset.run = j.id;
      stream.follow(j.id);
    }, function (why) {
      $('#diag-run').disabled = false;
      refuse(why || 'The box did not say why.');
    });
  }

  function init() {
    var form = $('#diag-form');
    if (form) {
      stream = window.ToolStream.open({
        onMessage: onMessage,
        onLink: function (up) {
          doc.documentElement.dataset.diagnosticsLink = up ? 'up' : 'down';
        }
      });
      window.DiagStream = stream;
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
        if (run) stream.stop(run.id);
      });
    }
    doc.documentElement.dataset.diagnosticsReady = 'true';
  }

  function begin() {
    if (window.Console && window.ToolStream) { init(); return; }
    setTimeout(begin, 20);
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', begin);
  } else {
    begin();
  }
})();
