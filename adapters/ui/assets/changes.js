// changes.js: the Changes area (templates/fw/changes_area.html.inja).
//
//   a group of the list      shows its diff without a page load; the
//                            address is the group's (/changes/<scene>/
//                            <id>), so Back and a link work
//   [data-chg-viewed]        ticks the group viewed (POST /changes/
//                            viewed) and every tick of it on the page
//   .chg-modes button        in words, one column, side by side; the
//                            choice is kept per kind of file
//   [data-chg-apply-open]    the apply's fields: a sheet on a wide
//                            screen, the footer under the list on a
//                            phone
//   [data-yaml]              YAML with its keys quiet
//   [data-chg-filter]        the history's filter
//
// The page asks /changes/state every few seconds and loads again when
// the change that waits is no longer the one it shows.
(function () {
  'use strict';

  var doc = document;
  var root = doc.getElementById('chg');
  if (!root) return;
  var NARROW = 900;

  function $$(sel, el) {
    return Array.prototype.slice.call((el || doc).querySelectorAll(sel));
  }
  function narrow() { return window.innerWidth <= NARROW; }
  function csrf() {
    var m = doc.querySelector('meta[name="csrf-token"]');
    return m ? m.content : '';
  }
  function post(url, body) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json',
                 'X-CSRF-Token': csrf(), 'Accept': 'application/json' },
      body: JSON.stringify(body || {}),
    }).then(function (r) {
      return r.json().catch(function () {
        return { ok: false, error: 'The dashboard did not answer.' };
      });
    });
  }
  function showError(text) {
    var box = root.querySelector('[data-error]');
    if (!box) return;
    box.textContent = text;
    box.hidden = !text;
  }

  // ---- YAML, quietly ------------------------------------------------------

  function paintYaml(el) {
    if (el.dataset.yamlDone) return;
    var text = el.textContent;
    el.dataset.yamlDone = '1';
    el.textContent = '';
    function span(cls, t) {
      var s = doc.createElement('span');
      s.className = cls;
      s.textContent = t;
      el.appendChild(s);
    }
    if (/^\s*#/.test(text)) { span('e-tok-comment', text); return; }
    var m = /^(\s*-?\s*)([\w.\-"']+)(:)(.*)$/.exec(text);
    if (!m) { el.textContent = text; return; }
    el.appendChild(doc.createTextNode(m[1]));
    span('e-tok-field', m[2]);
    span('e-tok-op', m[3]);
    var rest = m[4];
    var c = rest.indexOf(' #');
    if (c >= 0) {
      el.appendChild(doc.createTextNode(rest.slice(0, c)));
      span('e-tok-comment', rest.slice(c));
    } else {
      el.appendChild(doc.createTextNode(rest));
    }
  }
  $$('[data-yaml]').forEach(paintYaml);

  // ---- the view of a diff ---------------------------------------------------

  function modeKey(lang) { return 'f:changes:mode:' + (lang || 'any'); }
  function setMode(host, mode) {
    host.dataset.mode = mode;
    $$('.chg-modes button', host).forEach(function (b) {
      b.setAttribute('aria-pressed', String(b.dataset.mode === mode));
    });
  }
  // A choice made before, for this kind of file; on a phone side by side
  // has no room and is one column.
  $$('.chg-detail[data-lang]').forEach(function (host) {
    var kept = null;
    try { kept = localStorage.getItem(modeKey(host.dataset.lang)); } catch (e) {
      kept = null;
    }
    var mode = kept || host.dataset.mode;
    if (narrow() && mode === 'split') mode = 'inline';
    setMode(host, mode);
  });
  if (narrow()) {
    $$('[data-mode-host][data-mode="split"]').forEach(function (h) {
      h.dataset.mode = 'inline';
    });
  }
  doc.addEventListener('click', function (e) {
    var b = e.target.closest('.chg-modes button');
    if (!b) return;
    var host = b.closest('.chg-detail');
    if (!host) return;
    var mode = b.dataset.mode;
    setMode(host, mode);
    // A commit's groups switch together.
    if (host.hasAttribute('data-mode-all')) {
      $$('[data-mode-host]', host).forEach(function (h) {
        h.dataset.mode = mode;
      });
    } else {
      try { localStorage.setItem(modeKey(host.dataset.lang), mode); } catch (x) {
        /* private mode: not kept */
      }
    }
  });

  // ---- picking a group ------------------------------------------------------

  function pick(id, push) {
    var found = false;
    $$('[data-detail]').forEach(function (el) {
      var on = el.dataset.detail === id;
      el.hidden = !on && !el.classList.contains('chg-commit');
      found = found || on;
    });
    if (!found) return false;
    $$('.chg-li[data-pick]').forEach(function (a) {
      a.setAttribute('aria-current', String(a.dataset.pick === id));
    });
    root.dataset.pick = id;
    root.dataset.pane = 'detail';
    if (push) {
      history.pushState({ pick: id }, '',
          '/changes/' + root.dataset.scene + '/' + encodeURIComponent(id));
    }
    var d = doc.querySelector('[data-detail="' + CSS.escape(id) + '"]');
    if (d && narrow()) window.scrollTo(0, 0);
    if (d && window.Fwl) window.Fwl.paint(d);
    if (d) noteInView(d);
    return true;
  }
  // What a check says about a line of the group, in view in its panel.
  function noteInView(d) {
    var body = d.querySelector('.chg-dbody');
    var note = body && Array.prototype.find.call(
        body.querySelectorAll('.chg-anno'),
        function (a) { return a.offsetParent !== null; });
    if (!note) return;
    var top = note.getBoundingClientRect().top -
        body.getBoundingClientRect().top + body.scrollTop;
    if (top > body.clientHeight - 60) {
      body.scrollTop = Math.max(0, top - body.clientHeight / 2);
    }
  }
  var shownFirst = doc.querySelector('.chg-detail:not([hidden])');
  if (shownFirst) noteInView(shownFirst);
  doc.addEventListener('click', function (e) {
    var a = e.target.closest('a.chg-li[data-pick]');
    if (a && !e.target.closest('input') && !e.metaKey && !e.ctrlKey) {
      if (pick(a.dataset.pick, true)) e.preventDefault();
      return;
    }
    var back = e.target.closest('[data-chg-back]');
    if (back && narrow() && root.dataset.scene !== 'history') {
      e.preventDefault();
      root.dataset.pane = 'list';
      history.pushState({ pick: '' }, '', '/changes/' + root.dataset.scene);
    }
  });
  window.addEventListener('popstate', function (e) {
    var id = e.state && e.state.pick;
    if (id) {
      pick(id, false);
    } else {
      root.dataset.pane = 'list';
    }
  });

  // ---- viewed ----------------------------------------------------------------

  function progress(p) {
    if (!p) return;
    $$('[data-chg-viewed-n]').forEach(function (el) {
      el.textContent = p.viewed + '/' + p.total;
    });
    $$('[data-chg-viewed-bar]').forEach(function (el) {
      el.style.width = (p.total ? 100 * p.viewed / p.total : 0) + '%';
    });
    $$('[data-chg-viewed-state]').forEach(function (el) {
      el.dataset.state = p.all ? 'good' : 'warn';
    });
  }
  doc.addEventListener('change', function (e) {
    var box = e.target.closest('[data-chg-viewed]');
    if (box) {
      var id = box.dataset.chgViewed;
      var on = box.checked;
      var all = $$('[data-chg-viewed="' + CSS.escape(id) + '"]');
      all.forEach(function (b) { b.checked = on; b.disabled = true; });
      post('/changes/viewed', { group: id, digest: box.dataset.digest,
                                on: on ? 'true' : 'false' })
        .then(function (j) {
          all.forEach(function (b) { b.disabled = false; });
          if (!j.ok) {
            all.forEach(function (b) { b.checked = !on; });
            showError(j.error || 'The tick was not kept.');
            return;
          }
          showError('');
          $$('.chg-li[data-pick="' + CSS.escape(id) + '"]').forEach(
              function (a) { a.dataset.viewed = String(on); });
          progress(j.progress);
        });
      return;
    }
    var over = e.target.closest('[data-chg-override]');
    if (over) {
      $$('[data-chg-reason]').forEach(function (el) {
        el.hidden = !over.checked;
      });
    }
  });

  // ---- apply: a sheet, or the footer on a phone ---------------------------

  var sheet = doc.getElementById('chg-apply-sheet');
  var fields = doc.getElementById('chg-apply-fields');
  var foot = doc.getElementById('chg-foot');
  var home = fields ? fields.parentNode : null;
  function closeApply() {
    if (sheet && sheet.open) sheet.close();
    if (foot) foot.dataset.open = 'false';
  }
  doc.addEventListener('click', function (e) {
    if (e.target.closest('[data-chg-cancel]')) {
      e.preventDefault();
      closeApply();
      return;
    }
    var open = e.target.closest('[data-chg-apply-open]');
    if (!open || !fields) return;
    e.preventDefault();
    if (narrow() && foot) {
      foot.querySelector('[data-chg-foot-fields]').appendChild(fields);
      foot.dataset.open = 'true';
      var first = fields.querySelector('input[name="comment"]');
      if (first) first.focus();
      return;
    }
    if (home && fields.parentNode !== home) home.appendChild(fields);
    if (sheet && !sheet.open) {
      sheet.showModal();
      var c = fields.querySelector('input[name="comment"]');
      if (c) c.focus();
    }
  });
  if (sheet) {
    sheet.addEventListener('mousedown', function (e) {
      if (e.target === sheet) sheet.close();
    });
  }
  // A page that opens with ?apply=1 opens the apply.
  if (/[?&]apply=1/.test(location.search)) {
    var opener = doc.querySelector('[data-chg-apply-open]:not([disabled])');
    if (opener) setTimeout(function () { opener.click(); }, 0);
  }

  // ---- the history's filter ------------------------------------------------

  var filter = doc.querySelector('[data-chg-filter]');
  if (filter) {
    filter.addEventListener('input', function () {
      var words = filter.value.toLowerCase().split(/\s+/).filter(Boolean);
      $$('.chg-hli').forEach(function (a) {
        var hay = (a.dataset.filterText || '').toLowerCase();
        a.hidden = !words.every(function (w) {
          return hay.indexOf(w) >= 0;
        });
      });
    });
  }

  // ---- the change that waits -------------------------------------------------

  var shown = +(root.dataset.liveN || 0);
  function busy() {
    return (sheet && sheet.open) || (foot && foot.dataset.open === 'true') ||
        doc.querySelector('dialog[open]');
  }
  setInterval(function () {
    if (doc.hidden || busy()) return;
    fetch('/changes/state', { credentials: 'same-origin',
                              headers: { 'Accept': 'application/json' } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) {
        if (!j || !j.ok) return;
        if ((j.live || 0) !== shown) location.reload();
      })
      .catch(function () { /* the next one asks again */ });
  }, 3000);
})();
