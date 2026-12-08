// toolstream.js: the page's end of a run's stream (tool_runs.h).
//
// One WebSocket to /network/diagnostics/stream. It is opened with the
// session's cookie and acts for nobody until the page has sent the
// session's CSRF token over it (`hello`). Then the page may start a
// run, attach to one from a line number, and stop it. When the socket
// drops it is opened again, with a growing pause, and the run being
// followed is attached again from the line after the last one seen, so
// nothing is shown twice and nothing is missed that the box still
// holds (a `gap` says what it no longer holds).
//
//   var s = ToolStream.open({onMessage: fn(msg), onLink: fn(up)});
//   s.start(form).then(fn({id, words}), fn(error));
//   s.follow(id);           attach from the start, or where it left
//   s.stop(id);
//
// Messages are the box's: {type: line|note|event|gap|state, id, seq}.
(function () {
  'use strict';

  function csrf() {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.content : '';
  }

  function open(opts) {
    var ws = null;
    var up = false;
    var closed = false;
    var wait = 500;
    var followed = null;
    var seen = {};
    var pending = [];

    function send(m) {
      if (ws && up) ws.send(JSON.stringify(m));
    }

    function attach() {
      if (!followed) return;
      send({op: 'attach', id: followed, from: (seen[followed] || 0) + 1});
    }

    function connect() {
      var url = (location.protocol === 'https:' ? 'wss://' : 'ws://') +
                location.host + '/network/diagnostics/stream';
      ws = new WebSocket(url);
      ws.onopen = function () {
        up = true;
        wait = 500;
        send({op: 'hello', csrf: csrf()});
        if (opts.onLink) opts.onLink(true);
        attach();
      };
      ws.onmessage = function (ev) {
        var m;
        try { m = JSON.parse(ev.data); } catch (e) { return; }
        if (m.type === 'started' || (m.type === 'error' && !m.id)) {
          var p = pending.shift();
          if (p) {
            if (m.type === 'started') p.ok(m); else p.no(m.error);
          }
          return;
        }
        if (m.id && typeof m.seq === 'number' && m.type !== 'state' &&
            m.type !== 'gap') {
          if (m.seq <= (seen[m.id] || 0)) return;
          seen[m.id] = m.seq;
        }
        if (opts.onMessage) opts.onMessage(m);
      };
      ws.onclose = function () {
        up = false;
        if (opts.onLink) opts.onLink(false);
        while (pending.length) pending.shift().no('the connection to the box dropped');
        if (closed) return;
        setTimeout(connect, wait);
        wait = Math.min(wait * 2, 5000);
      };
    }

    connect();
    return {
      start: function (form) {
        return new Promise(function (ok, no) {
          if (!up) { no('the box is not connected yet: try again'); return; }
          pending.push({ok: ok, no: no});
          send({op: 'start', form: form});
        });
      },
      follow: function (id) {
        followed = id;
        attach();
      },
      stop: function (id) { send({op: 'stop', id: id}); },
      seen: function (id) { return seen[id] || 0; },
      // For a test: drop the socket as a network would. A close always
      // says its code: without one, Crow answers with 1005, which may
      // not be sent, and the browser calls the frame broken.
      drop: function () { if (ws) ws.close(4000, 'dropped'); },
      close: function () { closed = true; if (ws) ws.close(1000); },
      up: function () { return up; }
    };
  }

  window.ToolStream = {open: open};
})();
