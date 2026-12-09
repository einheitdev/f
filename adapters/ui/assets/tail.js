// tail.js: a list that reads like a terminal. The oldest line is at
// the top, the newest at the bottom, and the list opens scrolled to the
// bottom. While the reader is at the bottom (or a few pixels from it) a
// new line keeps it there; scrolled up, the view stays on what is being
// read, even when the oldest lines are dropped from the top, and a
// control at the bottom says how many lines arrived since and goes back
// to the newest (so does End). Back at the bottom, it follows again.
//
//   var t = Tail.attach(scroller, {
//     rows: 'tr[data-log-row]',  what a line is, in document order
//     key: fn(row),              optional: a row's identity when the
//                                rows are drawn again (a polled
//                                region); without it, the element is
//     jump: button,              the "jump to latest" control
//     noun: ['event', 'events'], what the control counts (lines)
//     keys: element,             where End goes to the newest
//     page: true,                End on the page itself too
//     content: [elements]        whose growth keeps a follower down
//   });
//   t.changed(n)    after lines were added (n of them; counted by key
//                   or element when n is left out) or dropped
//   t.latest()      to the newest, and follow
//   t.following()
//
// The scroller says data-following="true|false"; the jump control
// data-unread="<n>". No framework, no dependency.
(function () {
  'use strict';
  // How far from the bottom still counts as at the bottom.
  var NEAR = 8;
  // How many of the rows in view are remembered to hold the view on.
  var MOST_ANCHORS = 40;

  function editable(el) {
    return !!(el && el.closest &&
              el.closest('input, textarea, select, [contenteditable]'));
  }

  function attach(scroller, opts) {
    opts = opts || {};
    var rowSel = opts.rows || ':scope > *';
    var keyOf = opts.key || null;
    var jump = opts.jump || null;
    var noun = opts.noun || ['line', 'lines'];
    var follow = true;
    var unread = 0;
    var anchors = [];
    var seen = keyOf ? new Set() : new WeakSet();

    function rows() { return scroller.querySelectorAll(rowSel); }

    function gap() {
      return scroller.scrollHeight - scroller.scrollTop -
             scroller.clientHeight;
    }

    function remember(list) {
      for (var i = 0; i < list.length; i += 1) {
        seen.add(keyOf ? keyOf(list[i]) : list[i]);
      }
    }

    function draw() {
      scroller.dataset.following = follow ? 'true' : 'false';
      if (!jump) return;
      var words = jump.querySelector('[data-tail-words]') || jump;
      words.textContent = unread > 0
          ? unread + ' new ' + (unread === 1 ? noun[0] : noun[1]) +
            ', jump to latest'
          : 'Jump to latest';
      jump.dataset.unread = String(unread);
      if (follow && jump.contains(doc().activeElement)) scroller.focus();
      jump.hidden = follow;
    }

    function doc() { return scroller.ownerDocument; }

    // The rows in view, from the first one the top edge cuts, with
    // where each is: the view is held on the first that is still there.
    function capture() {
      anchors = [];
      var list = rows();
      if (!list.length) return;
      var top = scroller.getBoundingClientRect().top;
      var lo = 0;
      var hi = list.length - 1;
      while (lo < hi) {
        var mid = (lo + hi) >> 1;
        if (list[mid].getBoundingClientRect().bottom <= top) {
          lo = mid + 1;
        } else {
          hi = mid;
        }
      }
      var end = top + scroller.clientHeight;
      for (var i = lo; i < list.length && anchors.length < MOST_ANCHORS;
           i += 1) {
        var r = list[i].getBoundingClientRect();
        if (r.top > end) break;
        anchors.push({row: list[i], key: keyOf ? keyOf(list[i]) : null,
                      at: r.top - top});
      }
    }

    function hold() {
      var top = scroller.getBoundingClientRect().top;
      var byKey = null;
      if (keyOf) {
        byKey = {};
        var list = rows();
        for (var j = 0; j < list.length; j += 1) {
          byKey[keyOf(list[j])] = list[j];
        }
      }
      for (var i = 0; i < anchors.length; i += 1) {
        var a = anchors[i];
        var row = keyOf ? byKey[a.key]
                        : (scroller.contains(a.row) ? a.row : null);
        if (!row) continue;
        scroller.scrollTop += row.getBoundingClientRect().top - top - a.at;
        return;
      }
    }

    function bottom() { scroller.scrollTop = scroller.scrollHeight; }

    function latest() {
      follow = true;
      unread = 0;
      bottom();
      draw();
    }

    function changed(n) {
      var list = null;
      if (n === undefined) {
        list = rows();
        n = 0;
        for (var i = 0; i < list.length; i += 1) {
          if (!seen.has(keyOf ? keyOf(list[i]) : list[i])) n += 1;
        }
      }
      if (keyOf) seen = new Set();
      remember(list || rows());
      if (follow) {
        bottom();
      } else {
        hold();
        unread += n;
        capture();
      }
      draw();
    }

    scroller.style.overflowAnchor = 'none';
    scroller.addEventListener('scroll', function () {
      follow = gap() <= NEAR;
      if (follow) {
        unread = 0;
        anchors = [];
      } else {
        capture();
      }
      draw();
    });
    if (jump) {
      jump.addEventListener('click', function () {
        latest();
        scroller.focus();
      });
    }
    function onKey(e) {
      if (e.key !== 'End' || e.altKey || e.ctrlKey || e.metaKey ||
          e.shiftKey || editable(e.target)) {
        return;
      }
      e.preventDefault();
      latest();
    }
    (opts.keys || scroller).addEventListener('keydown', onKey);
    if (opts.page) {
      doc().addEventListener('keydown', function (e) {
        var t = e.target;
        if (t === doc().body || t === doc().documentElement) onKey(e);
      });
    }
    // A follower stays down when what it reads grows or its window
    // changes without a line arriving (fonts, a resize, a phone turned).
    if (window.ResizeObserver) {
      var ro = new ResizeObserver(function () { if (follow) bottom(); });
      ro.observe(scroller);
      (opts.content || []).forEach(function (el) { if (el) ro.observe(el); });
    }
    remember(rows());
    latest();
    return {
      changed: changed,
      latest: latest,
      following: function () { return follow; }
    };
  }

  window.Tail = {attach: attach};
})();
