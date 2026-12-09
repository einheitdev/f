// terminal.js: einheit-f in the browser, on every page of the console.
//
// The top bar's terminal button (or Ctrl `) opens a drawer docked at
// the bottom of the page; the page stays usable above it. The drawer
// can be dragged taller or shorter by its top edge, minimised to its
// title bar, maximised, closed, popped out to a page of its own
// (/terminal), and its session restarted. On a phone it is a sheet
// over the whole screen with a bar of the keys a phone keyboard lacks.
//
// The session is the box's (terminal_sessions.h), not the page's: it
// stays when the page goes, and the next page's drawer attaches to it
// again and is given its scrollback first. Its id, the drawer's
// height and whether it was open are kept per user in this browser.
//
// A page may suggest a command for the terminal ([data-terminal-hint])
// and a row may offer one ([data-terminal-cmd]): either is pasted into
// the prompt, never run; Enter is the user's.
//
// The terminal is xterm.js 5.5.0 (MIT), loaded the first time the
// drawer opens. Nothing the box sends is put on the page as markup.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }
  var button = doc.getElementById('c-term-button');
  var pageHost = doc.getElementById('terminal-page');
  if (pageHost && pageHost.dataset.mayRun !== 'true') pageHost = null;
  if (!button && !pageHost) return;
  var user = button ? button.dataset.terminalUser : pageHost.dataset.user;
  var role = button ? button.dataset.terminalRole : pageHost.dataset.role;
  var KEY = 'f:terminal:' + user;
  var KEYS = [['Tab', '\t'], ['Esc', '\x1b'], ['Ctrl C', '\x03'],
              ['Ctrl D', '\x04'], ['Ctrl R', '\x12'], ['←', '\x1b[D'],
              ['↑', '\x1b[A'], ['↓', '\x1b[B'],
              ['→', '\x1b[C']];

  // Its height and whether it is open are the user's, kept by the
  // console with the rest of their preferences so they follow them to
  // another browser. They arrive with the page (the layout's
  // einheit-prefs); this browser's own copy is used only until they
  // have, and its size and session stay here.
  var MIN_H = 140;
  var MAX_H = 2000;
  var server = (function () {
    var m = doc.querySelector('meta[name="einheit-prefs"]');
    if (!m) return null;
    try {
      var p = JSON.parse(m.content) || {};
      return p.terminal && p.save_url ? p : null;
    } catch (e) { return null; }
  })();
  var kept = server ? { open: !!server.terminal.open,
                        height: server.terminal.height } : null;
  function load() {
    var local;
    try {
      local = JSON.parse(localStorage.getItem(KEY) || '{}') || {};
    } catch (e) { local = {}; }
    // Nothing kept for this user yet: what this browser remembers is
    // carried over once, at the first save.
    if (kept && !server.fresh) {
      local.open = kept.open;
      local.height = kept.height;
    }
    return local;
  }
  var state = load();
  var pending = null;
  // Send what differs from what the console keeps. `leaving`: the
  // page is going away, so the request must outlive it.
  function keep(leaving) {
    pending = null;
    var body = {};
    var h = Math.round(state.height || 320);
    h = Math.max(MIN_H, Math.min(h, MAX_H));
    if (h !== kept.height) body.terminal_height = String(h);
    if (!!state.open !== kept.open) {
      body.terminal_open = state.open ? 'on' : 'off';
    }
    if (!Object.keys(body).length) return;
    var token = doc.querySelector('meta[name="csrf-token"]');
    fetch(server.save_url, {
      method: 'POST',
      keepalive: !!leaving,
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json',
                 'Accept': 'application/json',
                 'X-CSRF-Token': token ? token.content : '' },
      body: JSON.stringify(body),
    }).then(function (r) { return r.json(); }).then(function (j) {
      if (j && j.ok && j.prefs) {
        kept.height = j.prefs.terminal_height;
        kept.open = !!j.prefs.terminal_open;
      }
    }).catch(function () { /* kept here; tried again at the next change */ });
  }
  function save() {
    try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) {}
    if (!kept) return;
    if (pending) clearTimeout(pending);
    // Opening or closing is sent at once, since a link is often the
    // next click; arrow keys on the edge repeat, so a height is sent
    // when they stop.
    if (!!state.open !== kept.open) { keep(false); return; }
    pending = setTimeout(function () { keep(false); }, 400);
  }

  function el(tag, cls, text) {
    var e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  // `cls` is the size: 13 px for the header's buttons by default; the
  // header's own glyph is a panel head's, 14 px.
  function icon(name, cls) {
    var s = doc.createElementNS('http://www.w3.org/2000/svg', 'svg');
    s.setAttribute('class', cls || 'c-ic c-ic-13');
    s.setAttribute('aria-hidden', 'true');
    var u = doc.createElementNS('http://www.w3.org/2000/svg', 'use');
    u.setAttribute('href', '/assets/console/icons.svg#' + name);
    s.appendChild(u);
    return s;
  }
  function tool(name, label, act) {
    var b = el('button', 'c-btn c-btn-icon');
    b.type = 'button';
    b.setAttribute('aria-label', label);
    b.title = label;
    b.dataset.termAct = act;
    b.appendChild(icon(name));
    return b;
  }

  // ---- xterm.js, the first time it is needed ---------------------------

  var loading = null;
  function loadXterm() {
    if (window.Terminal && window.FitAddon) return Promise.resolve();
    if (loading) return loading;
    function script(src) {
      return new Promise(function (ok, no) {
        var s = el('script');
        s.src = src;
        s.onload = ok;
        s.onerror = no;
        doc.head.appendChild(s);
      });
    }
    var css = el('link');
    css.rel = 'stylesheet';
    css.href = '/assets/xterm/xterm.css';
    doc.head.appendChild(css);
    loading = script('/assets/xterm/xterm.js').then(function () {
      return script('/assets/xterm/xterm-addon-fit.js');
    });
    return loading;
  }

  function cssVar(name, fallback) {
    var v = getComputedStyle(doc.documentElement).getPropertyValue(name).trim();
    return v || fallback;
  }
  // The page's palette as the terminal's sixteen colours. einheit-f
  // writes plain indices here (adapters/cli/include/adapters/fw/
  // cli_theme.h): its greys are 7 (labels, the host), 8 (dim) and 0
  // (rules), its signals 1, 2 and 3, and f's red on the prompt 9.
  function theme() {
    var bg = cssVar('--c-bg', '#101010');
    var fg = cssVar('--c-text', '#e0e0e0');
    return {
      background: bg, foreground: fg, cursor: fg,
      cursorAccent: bg, selectionBackground: cssVar('--c-sel', '#3a4a66'),
      black: cssVar('--c-border-strong', '#3a3f46'),
      red: cssVar('--c-red-text', '#e05555'),
      green: cssVar('--c-green', '#4caf50'),
      yellow: cssVar('--c-amber', '#e0a030'),
      blue: cssVar('--c-blue', '#5aa0ff'),
      magenta: cssVar('--c-violet', '#b080ff'),
      cyan: cssVar('--c-cyan', '#40c0c0'),
      white: cssVar('--c-text2', '#c3c5c7'),
      brightBlack: cssVar('--c-muted', '#888'),
      brightRed: cssVar('--c-red', '#ff5a4e'),
      brightGreen: cssVar('--c-green', '#4caf50'),
      brightYellow: cssVar('--c-amber', '#e0a030'),
      brightBlue: cssVar('--c-blue', '#5aa0ff'),
      brightMagenta: cssVar('--c-violet', '#b080ff'),
      brightCyan: cssVar('--c-cyan', '#40c0c0'), brightWhite: fg
    };
  }
  function fontSize() {
    return doc.documentElement.dataset.density === 'compact' ? 12 : 13;
  }

  // ---- the session -------------------------------------------------------

  var term = null;
  var fit = null;
  var ws = null;
  var up = false;
  var seen = 0;
  var ended = false;
  var wait = 500;
  // The scrollback an attach replays is what was already answered: a
  // full-screen program in it (`log explore`, `history explore`) asked
  // the terminal things (its cursor's shape), and xterm.js answering
  // again would type the answer at whatever prompt is there now. So
  // what the terminal says while it reads the replay is not sent.
  var backlog = false;
  var muted = false;
  var host = null;
  var ui = {};

  function csrf() {
    var m = $('meta[name="csrf-token"]');
    return m ? m.content : '';
  }
  function send(m) { if (ws && up) ws.send(JSON.stringify(m)); }
  function say(text) {
    if (ui.state) ui.state.textContent = text;
    doc.documentElement.dataset.terminalState = text;
  }

  function connect() {
    if (ws) return;
    var url = (location.protocol === 'https:' ? 'wss://' : 'ws://') +
              location.host + '/terminal/stream';
    ws = new WebSocket(url);
    ws.binaryType = 'arraybuffer';
    ws.onopen = function () {
      up = true;
      wait = 500;
      send({op: 'hello', csrf: csrf()});
      if (state.session && !ended) {
        send({op: 'attach', id: state.session, from: seen});
      } else {
        open();
      }
    };
    ws.onmessage = function (ev) {
      if (typeof ev.data !== 'string') {
        var view = new DataView(ev.data);
        var at = view.getUint32(0) * 4294967296 + view.getUint32(4);
        var bytes = new Uint8Array(ev.data, 8);
        var end = at + bytes.length;
        if (end <= seen) return;
        if (at < seen) bytes = bytes.subarray(seen - at);
        seen = end;
        if (backlog) {
          backlog = false;
          muted = true;
          term.write(bytes, function () { muted = false; });
        } else {
          term.write(bytes);
        }
        return;
      }
      var m;
      try { m = JSON.parse(ev.data); } catch (e) { return; }
      if (m.type === 'opened') {
        state.session = m.id;
        save();
        ended = false;
        say('');
        doc.documentElement.dataset.terminalSession = m.id;
      } else if (m.type === 'attached') {
        // The next frame is the replay, sent before anything new.
        backlog = true;
        say('');
        doc.documentElement.dataset.terminalSession = m.id;
      } else if (m.type === 'ended') {
        ended = true;
        delete state.session;
        save();
        say('ended: ' + m.why);
        if (term) term.write('\r\n\x1b[2m[' + m.why + ': Restart for a new one]\x1b[0m\r\n');
      } else if (m.type === 'error') {
        // A session this browser remembers that the box no longer has.
        if (m.id && /no such terminal/.test(m.error)) {
          delete state.session;
          save();
          seen = 0;
          open();
          return;
        }
        say(m.error);
        if (term) term.write('\r\n\x1b[2m[' + m.error + ']\x1b[0m\r\n');
      }
    };
    ws.onclose = function () {
      ws = null;
      up = false;
      if (!host) return;
      setTimeout(function () { if (host) connect(); }, wait);
      wait = Math.min(wait * 2, 5000);
    };
  }

  function open() {
    seen = 0;
    ended = false;
    if (term) term.reset();
    send({op: 'open', cols: term ? term.cols : 80, rows: term ? term.rows : 24});
  }

  function restart() {
    if (state.session && !ended) send({op: 'close'});
    delete state.session;
    save();
    open();
  }

  function paste(text) {
    if (!up || ended) return false;
    send({op: 'input', d: text});
    if (term) term.focus();
    return true;
  }

  function mount(where) {
    host = where;
    return loadXterm().then(function () {
      if (!term) {
        term = new window.Terminal({
          fontFamily: cssVar('--c-mono', 'monospace'),
          fontSize: fontSize(), cursorBlink: true, scrollback: 5000,
          // Bold is weight, not a brighter colour: a bold header's
          // rules (colour 0) would otherwise be drawn in colour 8.
          drawBoldTextInBrightColors: false,
          theme: theme(), allowProposedApi: false
        });
        fit = new window.FitAddon.FitAddon();
        term.loadAddon(fit);
        term.onData(function (d) {
          if (!muted) send({op: 'input', d: d});
        });
        term.onResize(function (s) {
          send({op: 'resize', cols: s.cols, rows: s.rows});
        });
        term.attachCustomKeyEventHandler(function (e) {
          if (e.type !== 'keydown') return true;
          if (e.ctrlKey && e.code === 'Backquote') {
            toggle();
            return false;
          }
          if (e.ctrlKey && e.shiftKey && e.code === 'KeyC') {
            var sel = term.getSelection();
            if (sel && navigator.clipboard) navigator.clipboard.writeText(sel);
            window.FTerminalCopied = sel;
            return false;
          }
          if (e.ctrlKey && e.shiftKey && e.code === 'KeyV') {
            if (navigator.clipboard && navigator.clipboard.readText) {
              navigator.clipboard.readText().then(paste, function () {});
            }
            return false;
          }
          return true;
        });
        new MutationObserver(function () {
          term.options.theme = theme();
          term.options.fontSize = fontSize();
          refit();
        }).observe(doc.documentElement,
                   {attributes: true, attributeFilter: ['data-theme',
                                                        'data-density']});
      }
      var box = $('.t-term', where) || where;
      if (term.element) {
        box.appendChild(term.element);
      } else {
        term.open(box);
      }
      refit();
      new ResizeObserver(refit).observe(box);
      connect();
      term.focus();
      doc.documentElement.dataset.terminalReady = 'true';
    });
  }

  function refit() {
    if (!fit || !term || !host) return;
    try { fit.fit(); } catch (e) { /* hidden */ }
  }

  // ---- the drawer ----------------------------------------------------------

  var drawer = null;

  function hint() {
    var h = $('[data-terminal-hint]');
    if (!ui.hint) return;
    ui.hint.hidden = !h;
    if (!h) return;
    ui.hintCmd.textContent = h.dataset.terminalHint;
  }

  function build() {
    drawer = el('section', 't-drawer');
    drawer.setAttribute('role', 'region');
    drawer.setAttribute('aria-label', 'Terminal');
    drawer.id = 'term-drawer';
    var grip = el('div', 't-drawer-grip');
    grip.setAttribute('role', 'separator');
    grip.setAttribute('aria-orientation', 'horizontal');
    grip.setAttribute('aria-label', 'Drag to make the terminal taller or shorter');
    grip.tabIndex = 0;
    drawer.appendChild(grip);
    var head = el('header', 't-drawer-head');
    head.appendChild(icon('terminal', 'c-ic'));
    head.appendChild(el('span', 't-drawer-title', 'Terminal'));
    head.appendChild(el('span', 'c-note', user + ' (' + role + ')'));
    ui.hint = el('span', 't-hint');
    ui.hint.appendChild(el('span', 'c-muted', 'Suggested:'));
    ui.hintCmd = el('button', 'c-chip t-hint-cmd');
    ui.hintCmd.type = 'button';
    ui.hintCmd.title = 'Put it at the prompt; Enter is yours';
    ui.hint.appendChild(ui.hintCmd);
    ui.hint.hidden = true;
    head.appendChild(ui.hint);
    ui.state = el('span', 'c-note t-drawer-state');
    ui.state.setAttribute('role', 'status');
    head.appendChild(ui.state);
    var acts = el('span', 't-drawer-acts');
    acts.appendChild(tool('redo', 'Restart the session', 'restart'));
    acts.appendChild(tool('open', 'Open in a page of its own', 'popout'));
    acts.appendChild(tool('minus', 'Minimise', 'min'));
    acts.appendChild(tool('arrow-up', 'Maximise', 'max'));
    acts.appendChild(tool('close', 'Close the terminal', 'close'));
    head.appendChild(acts);
    drawer.appendChild(head);
    drawer.appendChild(el('div', 't-term'));
    var keys = el('div', 't-keys');
    keys.setAttribute('aria-label', 'Keys');
    KEYS.forEach(function (k) {
      var b = el('button', 'c-btn t-key', k[0]);
      b.type = 'button';
      b.dataset.seq = k[1];
      keys.appendChild(b);
    });
    drawer.appendChild(keys);
    doc.body.appendChild(drawer);
    ui.hintCmd.addEventListener('click', function () {
      paste(ui.hintCmd.textContent);
    });
    keys.addEventListener('pointerdown', function (e) {
      var b = e.target.closest('[data-seq]');
      if (!b) return;
      e.preventDefault();
      send({op: 'input', d: b.dataset.seq});
    });
    acts.addEventListener('click', function (e) {
      var b = e.target.closest('[data-term-act]');
      if (!b) return;
      var act = b.dataset.termAct;
      if (act === 'close') {
        if (state.session && !ended) send({op: 'close'});
        delete state.session;
        hide();
      } else if (act === 'min') {
        setSize(state.size === 'min' ? 'normal' : 'min');
      } else if (act === 'max') {
        setSize(state.size === 'max' ? 'normal' : 'max');
      } else if (act === 'popout') {
        window.open('/terminal', '_blank', 'noopener');
        hide();
      } else if (act === 'restart') {
        restart();
      }
    });
    // Dragged by its top edge; the height is remembered.
    grip.addEventListener('pointerdown', function (e) {
      e.preventDefault();
      grip.setPointerCapture(e.pointerId);
      setSize('normal');
      function move(ev) {
        var h = Math.round(window.innerHeight - ev.clientY);
        h = Math.max(MIN_H, Math.min(h, window.innerHeight - 60, MAX_H));
        drawer.style.height = h + 'px';
        state.height = h;
      }
      function end() {
        grip.removeEventListener('pointermove', move);
        grip.removeEventListener('pointerup', end);
        save();
        refit();
      }
      grip.addEventListener('pointermove', move);
      grip.addEventListener('pointerup', end);
    });
    grip.addEventListener('keydown', function (e) {
      if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
      e.preventDefault();
      var h = (state.height || 320) + (e.key === 'ArrowUp' ? 40 : -40);
      state.height = Math.max(MIN_H,
                              Math.min(h, window.innerHeight - 60, MAX_H));
      drawer.style.height = state.height + 'px';
      save();
      refit();
    });
  }

  function setSize(size) {
    state.size = size;
    save();
    drawer.dataset.size = size;
    var max = $('[data-term-act="max"]', drawer);
    max.replaceChildren(icon(size === 'max' ? 'arrow-down' : 'arrow-up'));
    max.setAttribute('aria-label', size === 'max' ? 'Back to its height' : 'Maximise');
    max.title = max.getAttribute('aria-label');
    drawer.style.height = size === 'normal' ? (state.height || 320) + 'px' : '';
    // Maximised, the page under it is set aside; otherwise the drawer
    // takes its height from the page, which stays usable above it.
    doc.body.dataset.terminal = size;
    setTimeout(refit, 50);
  }

  function show() {
    if (!drawer) build();
    drawer.hidden = false;
    state.open = true;
    if (!state.size || state.size === 'min') state.size = 'normal';
    save();
    setSize(state.size);
    if (button) button.setAttribute('aria-pressed', 'true');
    doc.documentElement.dataset.terminalOpen = 'true';
    hint();
    return mount(drawer);
  }

  function hide() {
    state.open = false;
    save();
    if (drawer) drawer.hidden = true;
    delete doc.body.dataset.terminal;
    if (button) button.setAttribute('aria-pressed', 'false');
    doc.documentElement.dataset.terminalOpen = 'false';
    host = null;
    if (ws) ws.close(1000);
  }

  // A change made just before leaving the page is not lost.
  window.addEventListener('pagehide', function () {
    if (pending) { clearTimeout(pending); keep(true); }
  });

  function toggle() {
    if (pageHost) return;
    if (drawer && !drawer.hidden) hide(); else show();
  }

  if (pageHost) {
    // The pop-out: the same session, the whole page.
    var box = el('div', 't-term t-term-full');
    pageHost.appendChild(box);
    mount(pageHost);
  } else {
    button.addEventListener('click', toggle);
    doc.addEventListener('keydown', function (e) {
      if (e.ctrlKey && e.code === 'Backquote') {
        e.preventDefault();
        toggle();
      }
    });
    if (state.open) show();
  }

  // A row's "run in terminal": put the command at the prompt.
  doc.addEventListener('click', function (e) {
    var b = e.target.closest('[data-terminal-cmd]');
    if (!b) return;
    e.preventDefault();
    var cmd = b.dataset.terminalCmd;
    var go = pageHost ? Promise.resolve() : show();
    go.then(function () {
      var tries = 0;
      (function put() {
        if (paste(cmd) || ++tries > 50) return;
        setTimeout(put, 100);
      })();
    });
  });

  // For the browser checks.
  window.FTerminal = {
    open: function () { return show(); },
    close: function () { hide(); },
    toggle: toggle,
    paste: paste,
    drop: function () { if (ws) ws.close(4000, 'dropped'); },
    state: function () { return JSON.parse(JSON.stringify(state)); },
    text: function () {
      if (!term) return '';
      var b = term.buffer.active;
      var out = [];
      for (var i = 0; i < b.length; i++) {
        out.push(b.getLine(i).translateToString(true));
      }
      return out.join('\n');
    }
  };
})();
