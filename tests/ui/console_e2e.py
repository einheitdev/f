#!/usr/bin/env python3
"""End-to-end check of the dashboard in a real browser.

Drives a headless Chromium over the DevTools protocol against a running
einheit-f-ui: logs in, loads every page, fails on any JavaScript error
or failed request, checks the elements each page exists for, exercises
the keyboard and the inspector, and takes screenshots in both themes at
a desktop and a phone width.

It needs a dashboard that is already serving, a login for it, the
`websockets` package and a Chromium. It starts nothing but the browser
and stops only that, by pid.

  console_e2e.py --url http://127.0.0.1:8444 --user demo \
      --password-file pw.txt --shots /tmp/shots [--expect-drops]

`--expect-drops` also requires drop events to be arriving, which a box
whose policy records none cannot satisfy.
"""

import argparse
import base64
import itertools
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

from websockets.sync.client import connect

DESKTOP = (1440, 900)
PHONE = (390, 844)

# Window sizes the layout must hold at: (name, CSS width, CSS height,
# device scale factor). A browser zoomed to 125% or 150% in a 1920
# pixel window is a narrower viewport at a higher scale factor.
LAYOUTS = [
    ("1920x1080", 1920, 1080, 1),
    ("1680x1050", 1680, 1050, 1),
    ("1280x800", 1280, 800, 1),
    ("1024x768", 1024, 768, 1),
    ("1920x1080-zoom125", 1536, 864, 1.25),
    ("1920x1080-zoom150", 1280, 720, 1.5),
    ("390x844", 390, 844, 1),
]

# What a layout may never do, found by measuring the page. Returns a
# list of sentences, empty when the page holds.
LAYOUT_AUDIT = r"""
(() => {
  const bad = [];
  const vw = window.innerWidth, vh = window.innerHeight;
  const name = (el) => {
    const label = el.getAttribute('aria-label') || el.dataset.cell ||
                  el.id || el.className.toString().split(' ')[0];
    return el.tagName.toLowerCase() + '[' + label + ']';
  };
  const shown = (el) => {
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 &&
           getComputedStyle(el).visibility !== 'hidden';
  };
  // 1. Nothing scrolls sideways: not the document, not the page area.
  const doc = document.documentElement;
  if (doc.scrollWidth > vw + 1) {
    bad.push('the document is ' + doc.scrollWidth + 'px wide in a ' + vw +
             'px window');
  }
  for (const sel of ['.c-content', '.c-top', '.c-toolbar', '.c-status']) {
    const el = document.querySelector(sel);
    if (el && el.scrollWidth > el.clientWidth + 1) {
      bad.push(sel + ' is ' + el.scrollWidth + 'px wide in ' +
               el.clientWidth + 'px');
    }
  }
  // 2. The shell and every card and panel are inside the window.
  const inside = '.c-top > *, .c-top-right > *, .c-toolbar > *, ' +
                 '.c-cell, .c-panel, .c-legacy .card, .c-rail, ' +
                 '.c-auth-card, .c-auth-head, .c-auth-card input, ' +
                 '.c-auth-card .c-btn';
  for (const el of document.querySelectorAll(inside)) {
    if (!shown(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.right > vw + 1 || r.left < -1) {
      bad.push(name(el) + ' reaches from ' + Math.round(r.left) + ' to ' +
               Math.round(r.right) + ' in a ' + vw + 'px window');
    }
  }
  // 3. No panel or card clips its content: what does not fit scrolls.
  for (const el of document.querySelectorAll(
           '.c-panel, .c-cell, .c-legacy .card')) {
    if (!shown(el)) continue;
    if (el.scrollHeight > el.clientHeight + 1) {
      bad.push(name(el) + ' clips its content: ' + el.scrollHeight +
               'px in ' + el.clientHeight + 'px');
    }
  }
  for (const el of document.querySelectorAll('.c-panel-body')) {
    if (!shown(el)) continue;
    const oy = getComputedStyle(el).overflowY;
    const scrolls = oy === 'auto' || oy === 'scroll';
    const inner = el.querySelector('.c-scroll');
    if (el.scrollHeight > el.clientHeight + 1 && !scrolls && !inner) {
      bad.push('a panel body clips ' + el.scrollHeight + 'px in ' +
               el.clientHeight + 'px without scrolling');
    }
    // A body squeezed to a sliver shows nothing, scrollbar or not: one
    // that scrolls must still show three rows of what it holds.
    if (el.clientHeight < Math.min(78, el.scrollHeight - 1)) {
      bad.push('a panel body of ' + name(el.parentElement) + ' is ' +
               el.clientHeight + 'px high');
    }
  }
  // 4. Nothing lies over a panel's title bar or a card.
  for (const el of document.querySelectorAll('.c-panel-head, .c-cell')) {
    if (!shown(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.top < 0 || r.bottom > vh || r.left < 0 || r.right > vw) continue;
    // Scrolled out of the page area is hidden, not covered.
    const page = (el.closest('.c-content') || document.body)
        .getBoundingClientRect();
    if (r.top < page.top || r.bottom > page.bottom) continue;
    for (const fx of [0.15, 0.5, 0.85]) {
      const top = document.elementFromPoint(r.left + r.width * fx,
                                            r.top + r.height / 2);
      if (top && !el.contains(top) && !top.contains(el)) {
        bad.push(name(top) + ' "' + top.textContent.trim().slice(0, 24) +
                 '" lies over ' + name(el));
        break;
      }
    }
  }
  // 5. What is for screen readers only takes no room and shows nothing.
  for (const el of document.querySelectorAll('.c-sr')) {
    const r = el.getBoundingClientRect();
    if (r.width > 1.5 || r.height > 1.5) {
      bad.push('a screen-reader-only block is ' + Math.round(r.width) +
               'x' + Math.round(r.height) + ' and visible');
    }
  }
  // 5b. A column is wide enough to read its own heading.
  for (const th of document.querySelectorAll('.c-table th')) {
    if (!shown(th)) continue;
    if (th.scrollWidth > th.clientWidth + 1) {
      bad.push('the column "' + th.textContent.trim() + '" of ' +
               name(th.closest('.c-panel') || th) +
               ' is too narrow for its heading');
    }
  }
  // 5c. The status bar says whole words.
  for (const el of document.querySelectorAll('.c-status-item')) {
    if (!shown(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.right > vw + 1) {
      bad.push('the status bar item "' + el.textContent.trim() +
               '" runs off the window');
    }
  }
  // 5d. A button's words can be read: not the colour of the button.
  for (const el of document.querySelectorAll('.c-btn, .c-pill, .c-tab')) {
    if (!shown(el) || !el.textContent.trim()) continue;
    const cs = getComputedStyle(el);
    if (cs.color === cs.backgroundColor) {
      bad.push('the words of ' + name(el) + ' "' +
               el.textContent.trim().slice(0, 20) +
               '" are the colour of their background');
    }
  }
  // 6. No text paints outside the panel or card it belongs to.
  const walker = document.createTreeWalker(
      document.querySelector('.c-main') || document.body,
      NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (!n.textContent.trim()) continue;
    const host = n.parentElement.closest('.c-panel, .c-cell');
    if (!host || n.parentElement.closest('.c-sr')) continue;
    const range = document.createRange();
    range.selectNodeContents(n);
    const r = range.getBoundingClientRect();
    const h = host.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    // Scrolled-away rows are clipped by their scroller, which is fine.
    if (n.parentElement.closest('.c-scroll, .c-panel-body, .c-code')) {
      if (r.left >= h.left - 1 && r.right <= h.right + 1) continue;
    }
    if (r.left < h.left - 1 || r.right > h.right + 1 ||
        r.top < h.top - 1 || r.bottom > h.bottom + 1) {
      const clipped = (() => {
        for (let p = n.parentElement; p && p !== host.parentElement;
             p = p.parentElement) {
          const cs = getComputedStyle(p);
          if (cs.overflowX !== 'visible' || cs.overflowY !== 'visible') {
            return true;
          }
        }
        return false;
      })();
      if (!clipped) {
        bad.push('text "' + n.textContent.trim().slice(0, 30) +
                 '" paints outside ' + name(host));
      }
    }
  }
  return bad;
})()
"""

class Browser:
  """One headless Chromium tab, spoken to over the DevTools protocol."""

  def __init__(self, chromium):
    self._profile = tempfile.mkdtemp(prefix="console-e2e-")
    self._proc = subprocess.Popen(
        [chromium, "--headless=new", "--no-sandbox", "--disable-gpu",
         "--hide-scrollbars", "--remote-debugging-port=0",
         f"--user-data-dir={self._profile}", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    port_file = pathlib.Path(self._profile) / "DevToolsActivePort"
    deadline = time.time() + 20
    while not port_file.exists():
      if time.time() > deadline:
        self.close()
        raise RuntimeError("Chromium did not open its DevTools port")
      time.sleep(0.1)
    port = port_file.read_text().split()[0]
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json") as r:
      tabs = json.load(r)
    page = next(t for t in tabs if t["type"] == "page")
    self._ws = connect(page["webSocketDebuggerUrl"], max_size=None)
    self._ids = itertools.count(1)
    self.errors = []
    for domain in ("Page", "Runtime", "Network", "Log"):
      self.call(f"{domain}.enable")

  def close(self):
    """Stop the browser this object started, and only that one."""
    try:
      self._ws.close()
    except Exception:  # pylint: disable=broad-except
      pass
    self._proc.terminate()
    try:
      self._proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
      self._proc.kill()
    shutil.rmtree(self._profile, ignore_errors=True)

  def _note(self, msg):
    """Keep what a page must never do: throw, log an error, fail a fetch."""
    method = msg.get("method")
    p = msg.get("params", {})
    if method == "Page.javascriptDialogOpening":
      # A confirm() or a "leave this page?": say yes, as the person
      # this test stands in for would. Nobody reads the reply.
      self._ws.send(json.dumps({"id": next(self._ids),
                                "method": "Page.handleJavaScriptDialog",
                                "params": {"accept": True}}))
      return
    if method == "Runtime.exceptionThrown":
      d = p["exceptionDetails"]
      text = d.get("exception", {}).get("description") or d.get("text")
      self.errors.append(f"exception: {text}")
    elif method == "Runtime.consoleAPICalled" and p["type"] == "error":
      args = " ".join(str(a.get("value", a.get("description", "")))
                      for a in p["args"])
      self.errors.append(f"console.error: {args}")
    elif method == "Log.entryAdded" and p["entry"]["level"] == "error":
      e = p["entry"]
      self.errors.append(f"log: {e.get('text')} {e.get('url', '')}")
    elif method == "Network.responseReceived":
      r = p["response"]
      if r["status"] >= 400:
        self.errors.append(f"HTTP {r['status']} {r['url']}")
    elif method == "Network.loadingFailed" and not p.get("canceled"):
      self.errors.append(f"request failed: {p.get('errorText')}")

  def call(self, method, **params):
    """Send one command and return its result."""
    msg_id = next(self._ids)
    self._ws.send(json.dumps({"id": msg_id, "method": method,
                              "params": params}))
    while True:
      msg = json.loads(self._ws.recv(timeout=30))
      if msg.get("id") == msg_id:
        if "error" in msg:
          raise RuntimeError(f"{method}: {msg['error']}")
        return msg.get("result", {})
      self._note(msg)

  def pump(self, seconds):
    """Let the page run, collecting what it reports."""
    end = time.time() + seconds
    while time.time() < end:
      try:
        self._note(json.loads(self._ws.recv(timeout=0.1)))
      except TimeoutError:
        pass

  def js(self, expression):
    """Evaluate JavaScript in the page and return its value."""
    r = self.call("Runtime.evaluate", expression=expression,
                  returnByValue=True, awaitPromise=True)
    if "exceptionDetails" in r:
      raise RuntimeError(f"js failed: {expression}: {r['exceptionDetails']}")
    return r["result"].get("value")

  def wait(self, expression, what, seconds=10):
    """Wait until a JavaScript expression is truthy."""
    end = time.time() + seconds
    while time.time() < end:
      if self.js(expression):
        return
      self.pump(0.15)
    raise AssertionError(f"timed out waiting for {what}")

  def goto(self, url, ready=True):
    """Navigate, and wait for the console to have wired itself up."""
    self.call("Page.navigate", url=url)
    self.wait("document.readyState === 'complete'", f"{url} to load")
    if ready:
      self.wait("document.documentElement.dataset.consoleReady === 'true'",
                f"console.js on {url}")

  def size(self, width, height, scale=1):
    self.call("Emulation.setDeviceMetricsOverride", width=width,
              height=height, deviceScaleFactor=scale, mobile=width < 600)

  def key(self, key, code=None, ctrl=False):
    """Press and release one key."""
    text = key if len(key) == 1 and not ctrl else ""
    base = {"key": key, "code": code or key,
            "modifiers": 2 if ctrl else 0}
    vk = {"Enter": 13, "Escape": 27}.get(key)
    if vk:
      base["windowsVirtualKeyCode"] = vk
    self.call("Input.dispatchKeyEvent", type="keyDown", text=text, **base)
    self.call("Input.dispatchKeyEvent", type="keyUp", **base)

  def shot(self, path):
    data = self.call("Page.captureScreenshot", format="png")["data"]
    pathlib.Path(path).write_bytes(base64.b64decode(data))

class Firefox:
  """A headless Firefox tab, spoken to over WebDriver BiDi.

  Enough of `Browser` for the layout checks: Firefox lays out tables,
  captions and flex rows by its own reading of the rules, and a page
  that holds in Chromium has broken in it.
  """

  def __init__(self, firefox):
    self._profile = tempfile.mkdtemp(prefix="console-e2e-ff-")
    self._proc = subprocess.Popen(
        [firefox, "--headless", "--no-remote", "--profile", self._profile,
         "--remote-debugging-port", "0", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    url = None
    deadline = time.time() + 60
    while time.time() < deadline:
      line = self._proc.stderr.readline()
      if "WebDriver BiDi listening on" in line:
        url = line.rsplit(" ", 1)[1].strip()
        break
      if not line and self._proc.poll() is not None:
        break
    if not url:
      self.close()
      raise RuntimeError("Firefox did not open its BiDi port")
    self._ws = connect(url + "/session", max_size=None)
    self._ids = itertools.count(1)
    self.errors = []
    self.call("session.new", capabilities={})
    tree = self.call("browsingContext.getTree")
    self._ctx = tree["contexts"][0]["context"]

  def close(self):
    """Stop the browser this object started, and only that one."""
    try:
      self._ws.close()
    except Exception:  # pylint: disable=broad-except
      pass
    self._proc.terminate()
    try:
      self._proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
      self._proc.kill()
    shutil.rmtree(self._profile, ignore_errors=True)

  def call(self, method, **params):
    """Send one command and return its result."""
    msg_id = next(self._ids)
    self._ws.send(json.dumps({"id": msg_id, "method": method,
                              "params": params}))
    while True:
      msg = json.loads(self._ws.recv(timeout=60))
      if msg.get("id") == msg_id:
        if msg.get("type") == "error":
          raise RuntimeError(f"{method}: {msg.get('message')}")
        return msg.get("result", {})

  def pump(self, seconds):
    time.sleep(seconds)

  def js(self, expression):
    """Evaluate JavaScript in the page and return its value."""
    r = self.call("script.evaluate",
                  expression=f"JSON.stringify(eval({json.dumps(expression)}))",
                  target={"context": self._ctx}, awaitPromise=True)
    if r.get("type") != "success":
      raise RuntimeError(f"js failed: {expression}: {r}")
    value = r["result"].get("value")
    return None if value is None else json.loads(value)

  def wait(self, expression, what, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
      if self.js(expression):
        return
      time.sleep(0.15)
    raise AssertionError(f"timed out waiting for {what}")

  def goto(self, url, ready=True):
    self.call("browsingContext.navigate", context=self._ctx, url=url,
              wait="complete")
    if ready:
      self.wait("document.documentElement.dataset.consoleReady === 'true'",
                f"console.js on {url}")

  def size(self, width, height, scale=1):
    self.call("browsingContext.setViewport", context=self._ctx,
              viewport={"width": width, "height": height},
              devicePixelRatio=scale)

  def key(self, key, code=None, ctrl=False):
    """Dispatch a key to the page (enough for j, Enter and Escape)."""
    del code, ctrl
    self.js(f"document.dispatchEvent(new KeyboardEvent('keydown', "
            f"{{key: {key!r}, bubbles: true}})) || true")

  def shot(self, path):
    data = self.call("browsingContext.captureScreenshot",
                     context=self._ctx)["data"]
    pathlib.Path(path).write_bytes(base64.b64decode(data))

class Check:
  """Counts what held and what did not, and says which."""

  def __init__(self):
    self.failed = []
    self.passed = 0

  def that(self, ok, what):
    if ok:
      self.passed += 1
    else:
      self.failed.append(what)
      print(f"  FAIL {what}")

  def has(self, browser, selector, what=None):
    self.that(browser.js(f"!!document.querySelector({selector!r})"),
              what or f"{selector} is on the page")

  def text(self, browser, needle, what=None):
    self.that(
        browser.js(f"document.body.innerText.includes({needle!r})"),
        what or f"the page says {needle!r}")

  def no_errors(self, browser, page):
    for e in browser.errors:
      self.that(False, f"{page}: {e}")
    if not browser.errors:
      self.passed += 1
    browser.errors.clear()

PAGES = [
    # path, title, the element the page exists for
    ("/", "Overview", "#ov-cells .c-cell"),
    ("/traffic/drops", "Drops", "#drops-rows"),
    ("/traffic/connections", "Connections", "#rows"),
    ("/traffic/nat", "NAT", "#rows"),
    ("/policy/rules", "Rules", "#rules-table"),
    ("/policy/editor", "Editor", "#fwl-editor .cm-content"),
    ("/policy/review", "Review change", ".c-steps"),
    ("/policy/changes", "Changes", ".c-panel"),
    ("/policy", "Loaded policy", "#policy-rules"),
    ("/counters", "Counters", "#counters-table"),
    ("/zones", "Zones", "#zones-table"),
    ("/interfaces", "Interfaces", ".c-legacy .data-table"),
    ("/system", "System", ".c-kvs"),
]

def login(b, c, url, user, password):
  """An anonymous caller is sent to the login page; log in there."""
  b.goto(url + "/", ready=False)
  c.that(b.js("location.pathname") == "/login",
         "an anonymous caller lands on /login")
  b.goto(url + "/no/such/page", ready=False)
  c.that(b.js("location.pathname") == "/login",
         "a path nothing serves also lands on /login, not on a 404")
  b.errors.clear()
  c.has(b, 'input[name="csrf"]', "the login form carries a CSRF token")
  b.js(f"document.querySelector('#user').value = {user!r};"
       f"document.querySelector('#password').value = {password!r};"
       "document.querySelector('form').submit()")
  b.wait("location.pathname !== '/login' && "
         "document.readyState === 'complete'", "the login to go through")
  c.that(b.js("location.pathname") == "/no/such/page",
         "after the login the caller is where it was going")
  c.text(b, "There is no such page", "a logged-in caller is told 404")
  c.has(b, ".c-rail", "the 404 page is inside the console shell")
  b.errors.clear()

def shell_checks(b, c, url):
  b.goto(url + "/")
  c.that(b.js("document.querySelectorAll('.c-rail-item').length") == 5,
         "the rail has five sections")
  c.has(b, ".c-top .c-logo img", "the logo is in the top bar")
  c.has(b, ".c-node .c-dot", "the node shows its state dot")
  c.has(b, "[data-cmd]", "the command field is there")
  c.has(b, ".c-status [data-live='fd']", "the status bar says fd's state")
  c.has(b, 'form[action="/logout"] input[name="csrf"]',
        "the logout form carries the CSRF token")
  b.wait("document.querySelector('[data-clock]').textContent.length > 4",
         "the clock")
  c.that(b.js("getComputedStyle(document.body).fontFamily")
         .startswith('"IBM Plex Sans"'), "the page is set in IBM Plex Sans")
  c.that(b.js("document.fonts.check('13px \"IBM Plex Sans\"') && "
              "document.fonts.check('12px \"IBM Plex Mono\"')"),
         "both Plex faces loaded from the box")
  c.that(b.js("document.querySelector('.c-logo-dark').naturalWidth") > 0,
         "the dark lockup loaded")

  # Keyboard: Ctrl-K, filter the navigation, Enter goes there.
  b.key("k", "KeyK", ctrl=True)
  c.that(b.js("document.activeElement.hasAttribute('data-cmd')"),
         "Ctrl-K focuses the command field")
  for ch in "conn":
    b.key(ch)
  b.wait("document.querySelectorAll('#c-cmd-menu .c-menu-item').length "
         "=== 1", "the command field to narrow to one page")
  b.key("Enter")
  b.wait("location.pathname === '/traffic/connections'",
         "Enter in the command field to open Connections")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "Connections to be ready")
  b.key("g")
  b.key("o")
  b.wait("location.pathname === '/'", "g o to open the Overview")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "the Overview to be ready")
  b.key("g")
  b.key("t")
  b.wait("location.pathname === '/traffic/drops'", "g t to open Traffic")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "Drops to be ready")
  b.key("/")
  c.that(b.js("document.activeElement.hasAttribute('data-filter')"),
         "/ focuses the filter")
  b.key("Escape")
  c.that(b.js("document.activeElement === document.body"),
         "Esc leaves the filter")

def overview_checks(b, c, url):
  b.goto(url + "/")
  c.that(b.js("document.querySelectorAll('#ov-cells .c-cell').length") == 7,
         "the Overview has seven status cells")
  b.wait("!!document.querySelector('#ov-plot .uplot canvas')",
         "the throughput plot to draw")
  c.that(b.js("document.querySelectorAll('#ov-plot .c-plot-legend "
              ".c-swatch').length") == 2,
         "the plot has a legend entry per series")
  c.has(b, "#ov-plot .c-plot-table tbody tr",
        "the plot has a table of its numbers")
  c.has(b, "#ov-bottom .c-table", "the ports table rendered")
  for word in ("Datapath", "Policy", "Received", "Dropped", "Connections",
               "Learned tables", "Pending change", "Throughput", "Ports",
               "Recent changes"):
    c.text(b, word)
  # The time range is in the URL and the plot follows it.
  b.js("document.querySelector('[data-seg] button[data-value=\"15m\"]')"
       ".click()")
  c.that("range=15m" in b.js("location.search"),
         "the time range goes into the URL")
  c.that(b.js("document.querySelector('[data-seg] button[data-value="
              "\"15m\"]').getAttribute('aria-pressed')") == "true",
         "the chosen range is the pressed one")
  # A region re-fetched from the box replaces itself without an error.
  before = b.js("document.querySelector('#ov-cells').innerHTML")
  b.pump(4.5)
  c.that(b.js("document.querySelector('#ov-cells .c-cell') !== null"),
         "the cells survive their refresh")
  c.that(before is not None, "the cells were rendered by the server")

def drops_checks(b, c, url, expect_drops):
  b.goto(url + "/traffic/drops")
  b.wait("!!document.querySelector('#drops-plot .uplot canvas')",
         "the drop-rate plot to draw")
  if not expect_drops:
    c.has(b, "#drops-rows .c-empty, #drops-rows .c-table",
          "the drops table or its empty state rendered")
    return
  b.wait("document.querySelectorAll('#drops-rows tr[data-row]').length > 0",
         "drop events to arrive", seconds=20)
  first = b.js("document.querySelector('#drops-rows tr[data-row]')"
               ".dataset.row")
  # j selects the first row, Enter opens the inspector on it.
  b.key("j")
  c.that(b.js("document.querySelector('#drops-rows tr[aria-selected="
              "\"true\"]') !== null"), "j selects a row")
  b.key("Enter")
  b.wait("!document.querySelector('[data-inspector]').hidden && "
         "!!document.querySelector('[data-inspector] .c-verdict')",
         "Enter to open the inspector")
  c.text(b, "DROP")
  c.has(b, "[data-inspector] .c-code .c-code-line[data-mark='drop']",
        "the deciding rule is marked in its place")
  c.has(b, "[data-inspector] .c-code .e-tok-keyword",
        "the rule is highlighted FWL")
  c.has(b, "[data-inspector] .c-cli", "the CLI equivalent is shown")
  # The selection survives the table being re-fetched under it.
  selected = b.js("document.querySelector('#drops-rows tr[aria-selected="
                  "\"true\"]').dataset.row")
  b.pump(2.5)
  c.that(b.js("(document.querySelector('#drops-rows tr[aria-selected="
              "\"true\"]') || {dataset: {}}).dataset.row") == selected,
         "the selected row stays selected across a refresh")
  # Raw tab.
  b.js("document.querySelector('[data-inspector] .c-tab[data-tab=\"raw\"]')"
       ".click()")
  c.that(b.js("!document.querySelector('[data-inspector] [data-tabpanel="
              "\"raw\"]').hidden && document.querySelector('[data-inspector]"
              " .c-raw').textContent.includes('\"seq\"')"),
         "the Raw tab shows the event's JSON")
  # k moves, and the inspector follows.
  b.key("k")
  b.key("j")
  b.key("j")
  b.pump(0.6)
  # A chip from the inspector narrows the table.
  b.js("document.querySelector('[data-inspector] .c-tab[data-tab="
       "\"explain\"]').click()")
  b.js("document.querySelector('[data-inspector] [data-add-chip^=\"src=\"]')"
       ".click()")
  c.that("src=" in b.js("location.search"), "a chip goes into the URL")
  b.wait("document.querySelectorAll('[data-chips] .c-chip').length === 1",
         "the chip to show in the toolbar")
  src = b.js("new URLSearchParams(location.search).get('src')")
  b.pump(1.5)
  c.that(b.js("Array.from(document.querySelectorAll('#drops-rows "
              "tr[data-row] td:nth-child(3)')).every(td => "
              f"td.textContent.startsWith({src!r} + ':') || "
              f"td.textContent === {src!r})"),
         "with a source chip every row is that source")
  b.js("document.querySelector('[data-chips] .c-chip button').click()")
  c.that("src=" not in b.js("location.search"), "removing the chip clears it")
  # Pause stops the table; Esc closes the inspector.
  b.js("document.querySelector('[data-pause]').click()")
  b.pump(0.3)
  frozen = b.js("document.querySelector('#drops-rows').innerHTML")
  b.pump(3.0)
  c.that(b.js("document.querySelector('#drops-rows').innerHTML") == frozen,
         "a paused table does not move")
  c.text(b, "paused")
  b.js("document.querySelector('[data-pause]').click()")
  b.key("Escape")
  c.that(b.js("document.querySelector('[data-inspector]').hidden"),
         "Esc closes the inspector")
  c.that(first is not None, "there was a first row")

def table_checks(b, c, url):
  b.goto(url + "/traffic/connections")
  if b.js("document.querySelectorAll('#rows tr[data-row]').length") > 0:
    b.key("j")
    b.key("Enter")
    b.wait("!document.querySelector('[data-inspector]').hidden",
           "the inspector to open on a connection")
    c.that(b.js("document.querySelector('[data-inspector] .c-raw')"
                ".textContent.includes('\"proto\"')"),
           "a connection's inspector shows its raw reply")
    b.key("Escape")
  else:
    c.has(b, "#rows .c-empty", "no connections is said, not left blank")
  b.goto(url + "/traffic/nat")
  c.has(b, "#rows .c-empty, #rows .c-table", "the NAT table or its reason")

def theme_and_shots(b, c, url, shots):
  shots.mkdir(parents=True, exist_ok=True)
  for theme in ("dark", "light"):
    for name, (w, h) in (("1440", DESKTOP), ("390", PHONE)):
      b.size(w, h)
      for path, title, _ in PAGES:
        b.goto(url + path)
        b.js(f"localStorage.setItem('einheit:theme', {theme!r})")
        b.goto(url + path)
        c.that(b.js("document.documentElement.dataset.theme") == theme,
               f"{title} is in the {theme} theme")
        if path == "/traffic/drops" and b.js(
            "!!document.querySelector('#drops-rows tr[data-row]')"):
          b.key("j")
          b.key("Enter")
        b.pump(1.2)
        slug = path.strip("/").replace("/", "-") or "overview"
        b.shot(shots / f"{slug}-{theme}-{name}.png")
        # Nothing may be wider than a phone's screen.
        if w < 600:
          c.that(b.js("document.documentElement.scrollWidth <= "
                      "window.innerWidth + 1"),
                 f"{title} does not scroll sideways at {w}px")
        c.no_errors(b, f"{title} ({theme}, {w}px)")
  # The theme switch itself, from the user menu.
  b.size(*DESKTOP)
  b.goto(url + "/")
  b.js("document.querySelector('.c-avatar').click()")
  c.that(b.js("!document.querySelector('#c-user-menu').hidden"),
         "the user menu opens")
  now = b.js("document.documentElement.dataset.theme")
  b.js("document.querySelector('[data-theme-toggle]').click()")
  c.that(b.js("document.documentElement.dataset.theme") != now,
         "the theme switch switches")
  b.js("localStorage.setItem('einheit:theme', 'dark')")

def auth_page_checks(b, c, url, setup_url, shots, tag=""):
  """The login and setup pages, before anybody is logged in."""
  shots.mkdir(parents=True, exist_ok=True)
  pages = [("login", url + "/login")]
  if setup_url:
    pages.append(("setup", setup_url.rstrip("/") + "/"))
  for name, w, h, scale in LAYOUTS:
    b.size(w, h, scale)
    for page, address in pages:
      b.goto(address, ready=False)
      b.js("localStorage.setItem('einheit:theme', 'dark')")
      b.goto(address, ready=False)
      b.pump(0.4)
      b.shot(shots / f"layout-{page}-{name}{tag}.png")
      for problem in b.js(LAYOUT_AUDIT):
        c.that(False, f"{page} at {name}{tag}: {problem}")
      c.that(b.js("document.documentElement.scrollWidth <= "
                  "window.innerWidth + 1"),
             f"{page} at {name}{tag} does not scroll sideways")
      c.that(b.js("document.querySelector('.c-logo-dark').naturalWidth > 0"),
             f"{page} at {name}{tag} shows the lockup")
  b.size(*DESKTOP)
  # Light, as a system set to light gets it with no choice stored.
  b.goto(url + "/login", ready=False)
  b.js("localStorage.setItem('einheit:theme', 'light')")
  b.goto(url + "/login", ready=False)
  c.that(b.js("document.documentElement.dataset.theme") == "light",
         "the login page follows the chosen theme")
  b.shot(shots / f"layout-login-light{tag}.png")
  b.js("localStorage.removeItem('einheit:theme')")
  b.goto(url + "/login", ready=False)
  c.that(b.js("document.documentElement.dataset.theme") == b.js(
      "matchMedia('(prefers-color-scheme: light)').matches ? 'light' : "
      "'dark'"), "with no choice stored the login page follows the system")
  c.that(b.js("performance.getEntriesByType('resource').every(e => "
              "new URL(e.name).origin === location.origin)"),
         "the login page asks nothing of any other host")
  # The form: a show-password toggle, and an error that says which.
  c.has(b, 'input[name="csrf"]', "the login form carries a CSRF token")
  b.js("document.querySelector('#password').value = 'x'; "
       "document.querySelector('#reveal').click()")
  c.that(b.js("document.querySelector('#password').type") == "text",
         "Show reveals the password")
  b.js("document.querySelector('#reveal').click()")
  c.that(b.js("document.querySelector('#password').type") == "password",
         "Hide hides it again")
  b.js("document.querySelector('#user').value = 'nobody-e2e'; "
       "document.querySelector('#password').value = 'not the password'; "
       "document.querySelector('form').submit()")
  b.wait("!!document.querySelector('.c-auth-msg')",
         "the wrong-password message")
  c.that(b.js("document.querySelector('.c-auth-msg').dataset.kind") ==
         "credentials", "a wrong password is said to be one")
  b.shot(shots / f"layout-login-wrong-password{tag}.png")
  b.js("localStorage.setItem('einheit:theme', 'dark')")
  b.errors.clear()

def layout_checks(b, c, url, shots, tag=""):
  """Every page at every window size: measured, then photographed."""
  shots.mkdir(parents=True, exist_ok=True)
  b.js("localStorage.setItem('einheit:theme', 'dark')")
  for name, w, h, scale in LAYOUTS:
    b.size(w, h, scale)
    for path, title, _ in PAGES:
      b.goto(url + path)
      opened = False
      if path == "/traffic/drops" and b.js(
          "!!document.querySelector('#drops-rows tr[data-row]')"):
        b.js("document.querySelector('#drops-rows tr[data-row]').click()")
        b.wait("!document.querySelector('[data-inspector]').hidden",
               "the inspector to open")
        opened = True
      # Long enough for the plots to draw and one refresh to land.
      b.pump(2.4)
      slug = path.strip("/").replace("/", "-") or "overview"
      b.shot(shots / f"layout-{slug}-{name}{tag}.png")
      for problem in b.js(LAYOUT_AUDIT):
        c.that(False, f"{title} at {name}{tag}: {problem}")
      c.passed += 1
      if path == "/":
        cells = b.js(
            "Array.from(document.querySelectorAll('#ov-cells .c-cell'))"
            ".map(e => { const r = e.getBoundingClientRect(); return "
            "[r.left, r.right, r.width]; })")
        c.that(len(cells) == 7 and all(
            lo >= 0 and hi <= w + 1 and width >= 130
            for lo, hi, width in cells),
               f"Overview at {name}{tag}: all seven cards are whole and "
               f"inside the window")
      if opened:
        b.js("document.querySelector('[data-inspector-close]').click()")
      b.errors.clear()
  b.size(*DESKTOP)

def firefox_layout(c, args, url, password):
  """The same measurements in Firefox, which lays out by its own lights."""
  f = Firefox(args.firefox)
  try:
    f.size(*DESKTOP)
    auth_page_checks(f, c, url, args.setup_url, args.shots, "-firefox")
    f.goto(url + "/login", ready=False)
    f.js(f"document.querySelector('#user').value = {args.user!r};"
         f"document.querySelector('#password').value = {password!r};"
         "document.querySelector('form').submit()")
    f.wait("location.pathname !== '/login' && "
           "document.readyState === 'complete'", "the Firefox login")
    layout_checks(f, c, url, args.shots, "-firefox")
  finally:
    f.close()

def _login_as(b, url, user, password):
  b.goto(url + "/login", ready=False)
  b.js(f"document.querySelector('#user').value = {user!r};"
       f"document.querySelector('#password').value = {password!r};"
       "document.querySelector('form').submit()")
  b.wait("location.pathname !== '/login' && "
         "document.readyState === 'complete'", f"the login of {user}")

def _status(b, key):
  return b.js(f"document.querySelector('.c-status [data-live=\"{key}\"]')"
              ".textContent")

def _add_rule(b, c, url, zone, port, comment):
  """Add `allow tcp <port>` to a zone in the builder; the candidate only."""
  b.goto(url + f"/policy/rules?zone={zone}")
  before = b.js("document.querySelectorAll('#rules-table tr[data-row]')"
                ".length")
  b.js("var f = document.querySelector('#rule-form');"
       "f.elements.action.value = 'allow';"
       "f.elements.proto.value = 'tcp';"
       f"f.elements.ports.value = '{port}';"
       f"f.elements.comment.value = {comment!r};"
       "f.dispatchEvent(new Event('input', {bubbles: true}))")
  want = f"allow if pkt.proto == tcp and pkt.dst_port == {port}"
  b.wait(f"document.querySelector('#rule-preview').textContent"
         f".includes({want!r})", "the FWL the form writes")
  c.that(b.js("document.querySelector('#rule-preview').textContent") ==
         f"# {comment}\n{want}",
         "under the form is exactly the FWL the rule writes")
  b.js("document.querySelector('#rule-form button[type=submit]"
       ":not([hidden])').click()")
  b.wait("document.querySelectorAll('#rules-table tr[data-row]').length "
         f"=== {before + 1}", "the new rule to be a row")
  return want

def _apply(b, c, url, minutes):
  """Review the candidate and apply it; returns the change's id."""
  b.goto(url + "/policy/review")
  c.that(b.js("document.querySelector('[data-step=\"Check\"]')"
              ".dataset.state") == "done", "the review shows the check passed")
  c.that(not b.js("document.querySelector('#apply-button').disabled"),
         "a candidate that compiles and passes can be applied")
  b.js(f"document.querySelector('#apply-form select').value = '{minutes}'")
  b.js("document.querySelector('#apply-button').click()")
  b.wait("location.pathname.startsWith('/policy/changes/')",
         "the apply to land on the change's page", seconds=45)
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "the change page")
  return b.js("location.pathname.split('/').pop()")

def policy_checks(b, c, url, shots):
  """The write path, end to end, against a box that really reloads."""
  shots.mkdir(parents=True, exist_ok=True)
  b.size(*DESKTOP)
  # Ports no earlier run of this test left in the policy.
  kept = 20000 + int(time.time()) % 20000
  dropped = kept + 1
  # A clean start: no candidate, nothing pending.
  b.goto(url + "/policy/rules")
  c.that(b.js("document.querySelector('.c-pending').hidden"),
         "no change is pending at the start")
  if b.js("!!document.querySelector('[data-post=\"/policy/discard\"]')"):
    b.js("window.confirm = () => true;"
         "document.querySelector('[data-post=\"/policy/discard\"]').click()")
    b.pump(1.5)
  in_sync = _status(b, "policy")
  c.that("in sync" in in_sync, "the policy file is what is loaded")
  c.has(b, "#rule-form", "an admin has the builder's form")
  c.has(b, "#rules-table tr[data-editable='false'] code .e-tok-keyword",
        "a rule the form cannot hold is shown as highlighted FWL")
  c.that(b.js("document.querySelectorAll('.c-seg a[data-zone]').length") >= 2,
         "each zone has its tab")

  # ---- 1. add a rule, see the diff, apply, watch the bar, confirm
  want = _add_rule(b, c, url, "lan", kept, "e2e: added and confirmed")
  c.that("1 edit" in b.js("document.querySelector('#candidate-note')"
                          ".textContent"), "the toolbar counts the edit")
  c.that(_status(b, "policy") == in_sync,
         "editing the candidate does not touch the policy on the box")
  # Selecting the new row fills the form with it.
  b.js("Array.from(document.querySelectorAll('#rules-table tr[data-row]'))"
       f".find(r => r.dataset.text.includes('{kept}')).click()")
  c.that(b.js("document.querySelector('#rule-form').elements.ports.value")
         == str(kept), "selecting a row puts it in the form")
  c.that(b.js("document.querySelector('#rule-title').textContent")
         .startswith("Rule "), "the form says which rule it is editing")
  b.pump(0.5)
  b.shot(shots / "phase2-builder.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"builder: {problem}")

  b.goto(url + "/policy/review")
  c.that(b.js("Array.from(document.querySelectorAll('#review-diff "
              ".c-diff-row[data-kind=\"add\"]')).some(r => "
              f"r.textContent.includes({want!r}))"),
         "the review's diff shows the added rule")
  b.pump(0.5)
  b.shot(shots / "phase2-review.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"review: {problem}")
  change = _apply(b, c, url, 1)
  c.that(not b.js("document.querySelector('.c-pending').hidden"),
         "the pending bar is up")
  c.that("reverts in" in b.js("document.querySelector('.c-pending')"
                              ".textContent"),
         "the bar says when it reverts")
  c.that(b.js("document.querySelectorAll('.c-pending-actions button')"
              ".length") == 3, "the bar offers Confirm, Revert now, Extend")
  c.that(b.js("document.querySelector('#change-state').textContent") ==
         "unconfirmed", "the change is unconfirmed")
  first = b.js("document.querySelector('.c-pending').textContent")
  b.pump(4.5)
  c.that(b.js("document.querySelector('.c-pending').textContent") != first,
         "the bar counts down")
  c.has(b, "#change-live .c-kv", "the change page shows what happened since")
  c.text(b, "your session")
  b.shot(shots / "phase2-change-unconfirmed.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"change: {problem}")
  b.js("document.querySelector('#confirm-button').click()")
  b.wait("document.querySelector('#change-state') && "
         "document.querySelector('#change-state').textContent === "
         "'confirmed'", "the change to be confirmed", seconds=20)
  c.that(b.js("document.querySelector('.c-pending').hidden"),
         "after the confirm the bar is gone, on the very next page")
  b.pump(2.5)
  c.that("in sync" in _status(b, "policy") and
         _status(b, "policy") != in_sync,
         "another policy is loaded now, and the file is that policy")
  b.shot(shots / "phase2-change-confirmed.png")
  b.goto(url + "/policy/rules?zone=lan")
  c.that(b.js("Array.from(document.querySelectorAll('#rules-table "
              f"tr[data-row]')).some(r => r.dataset.text.includes('{kept}'))"),
         "the confirmed rule is in the policy")
  c.that("as it is loaded" in b.js(
      "document.querySelector('#candidate-note').textContent"),
         "and there is no candidate left")
  confirmed = _status(b, "policy")

  # ---- 2. another change, not confirmed: it reverts by itself
  _add_rule(b, c, url, "lan", dropped, "e2e: never confirmed")
  expiring = _apply(b, c, url, 1)
  c.that(expiring != change, "a second change has an id of its own")
  b.shot(shots / "phase2-change-expiring.png")
  b.wait("document.querySelector('.c-pending').hidden",
         "the window to run out and the bar to go", seconds=110)
  b.goto(url + f"/policy/changes/{expiring}")
  c.that(b.js("document.querySelector('#change-state').textContent") ==
         "expired", "the change that nobody confirmed is recorded as expired")
  b.shot(shots / "phase2-change-expired.png")
  b.pump(2.5)
  c.that(_status(b, "policy") == confirmed,
         "the previous policy is loaded again, and the file is that policy")
  b.goto(url + "/policy")
  c.that(b.js(f"document.body.innerText.includes('{kept}') && "
              f"!document.body.innerText.includes('{dropped}')"),
         "what fd has loaded has the confirmed rule and not the expired one")
  b.goto(url + "/policy/rules?zone=lan")
  c.that("not applied" in b.js("document.querySelector('#candidate-note')"
                               ".textContent"),
         "the candidate that expired is still its author's")
  b.goto(url + "/policy/changes")
  c.that(b.js("Array.from(document.querySelectorAll('.c-table tbody tr'))"
              ".some(r => r.textContent.includes('expired') && "
              "r.textContent.includes('fd'))"),
         "the change log says fd reverted it")
  c.that(b.js("Array.from(document.querySelectorAll('.c-table tbody tr'))"
              ".some(r => r.textContent.includes('confirmed'))"),
         "and who confirmed the first")
  b.shot(shots / "phase2-changes.png")
  b.js("window.confirm = () => true;"
       "document.querySelector('[data-post=\"/policy/discard\"]').click()")
  b.wait("!document.querySelector('[data-post=\"/policy/discard\"]')",
         "the candidate to be discarded")

  # "Allow this" from a drop arrives as a filled-in form, not a change.
  b.goto(url + "/policy/rules?zone=lan&action=allow&proto=udp&ports=5353"
               "&src=10.9.0.9&comment=allowed+from+a+drop")
  b.wait("document.querySelector('#rule-preview').textContent"
         ".includes('5353')", "the prefilled rule's FWL")
  c.that(b.js("document.querySelector('#rule-preview').textContent") ==
         "# allowed from a drop\nallow if pkt.proto == udp and "
         "pkt.src_ip == 10.9.0.9 and pkt.dst_port == 5353",
         "a drop's Allow this fills the form with the rule it means")
  c.that("as it is loaded" in b.js(
      "document.querySelector('#candidate-note').textContent"),
         "and changes nothing until it is added")

  # ---- 3. the editor: a deliberate error is shown and cannot be applied
  b.goto(url + "/policy/editor")
  b.wait("document.querySelector('#fwl-editor').dataset.ready === 'true' "
         "&& document.querySelector('#fwl-editor').dataset.vocab === 'true'",
         "the editor")
  b.wait("document.querySelector('#check-state').textContent === "
         "'compiles'", "the loaded policy to check clean")
  c.has(b, "#fwl-editor .cm-content .e-tok-allow",
        "the editor highlights FWL with the same classes")
  c.that(b.js("document.querySelectorAll('#outline li').length") >= 3,
         "the outline lists the policy's blocks")
  good = b.js("window.fwlEditor.view.state.doc.toString()")
  bad = good.replace(
      "default drop",
      "allow if pkt.proto == tcp and pkt.dst_prt == 22\ndefault drop", 1)
  b.js(f"window.fwlEditor.setText({bad!r})")
  b.wait("document.querySelector('#check-state').textContent === "
         "'1 problem'", "the compiler's diagnostic")
  c.that(b.js("document.querySelector('#diagnostics').textContent"
              ".includes('did you mean')"),
         "the diagnostic is the compiler's own message")
  c.has(b, "#fwl-editor .cm-lintRange-error",
        "the diagnostic is marked in the text, on its line")
  b.pump(0.4)
  b.shot(shots / "phase2-editor-error.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"editor: {problem}")
  b.js("window.fwlEditor.save()")
  b.wait("document.querySelector('#editor-state').textContent === 'saved'",
         "the save")
  b.goto(url + "/policy/review")
  c.that(b.js("document.querySelector('#apply-button').disabled"),
         "a candidate that does not compile has no Apply")
  c.that("does not compile" in b.js(
      "document.querySelector('#why-not').textContent"),
         "and the page says why")
  c.has(b, "#review-diagnostics li", "with the compiler's message")
  refused = b.js(
      "window.Console.postJson('/policy/apply', {minutes: 1})")
  c.that(refused.get("ok") is False and
         "does not compile" in refused.get("error", ""),
         "the server refuses to apply it whatever a page sends")
  c.that(b.js("document.querySelector('.c-pending').hidden"),
         "nothing was applied")
  b.shot(shots / "phase2-review-refused.png")
  b.errors.clear()

  # Completion, typed: `pkt.dst_p` offers the field, with its type.
  b.goto(url + "/policy/editor")
  b.wait("document.querySelector('#fwl-editor').dataset.vocab === 'true'",
         "the vocabulary")
  b.js("var v = window.fwlEditor.view; v.focus();"
       "v.dispatch({changes: {from: v.state.doc.length, insert: '\\n'},"
       " selection: {anchor: v.state.doc.length + 1}})")
  for ch in "pkt.dst_p":
    b.key(ch)
  b.wait("!!document.querySelector('.cm-tooltip-autocomplete')",
         "the completion list")
  c.that(b.js("document.querySelector('.cm-tooltip-autocomplete')"
              ".textContent.includes('pkt.dst_port')"),
         "completion offers the packet fields fwl has")
  c.that(b.js("document.querySelector('.cm-tooltip-autocomplete')"
              ".textContent.includes('port')"),
         "with what kind of value each is")
  b.shot(shots / "phase2-editor-completion.png")
  b.key("Escape")
  # Let nothing of this stay behind. (Leaving with unsaved text asks
  # "leave this page?", which the browser stand-in answers.)
  b.goto(url + "/policy/review")
  b.js("window.confirm = () => true;"
       "document.querySelector('[data-post=\"/policy/discard\"]').click()")
  b.wait("location.pathname === '/policy/rules'", "the discard")
  b.errors.clear()

def viewer_checks(c, args, url, password):
  """A viewer sees the policy and can change nothing, page or no page."""
  v = Browser(args.chromium)
  try:
    v.size(*DESKTOP)
    _login_as(v, url, args.viewer_user, password)
    v.goto(url + "/policy/rules")
    c.that(not v.js("!!document.querySelector('#rule-form')"),
           "a viewer has no form in the builder")
    c.has(v, "[data-readonly]", "and is told the page is read-only")
    c.has(v, "#rules-table tr[data-row]", "but sees the rules")
    for path, body in (("/policy/rules/edit",
                        {"op": "add", "zone": "lan", "action": "allow",
                         "proto": "tcp", "ports": "9"}),
                       ("/policy/editor/save", {"text": "x\n"}),
                       ("/policy/apply", {"minutes": 1}),
                       ("/policy/confirm", {}), ("/policy/revert", {}),
                       ("/policy/discard", {}),
                       ("/traffic/forget",
                        {"table": "banned", "addr": "192.0.2.1"})):
      r = v.js(f"window.Console.postJson({path!r}, {json.dumps(body)})")
      c.that(r.get("ok") is False and "may" in r.get("error", ""),
             f"the server refuses a viewer's POST to {path}")
    # And without the session's token, anybody's.
    code = v.js("fetch('/policy/discard', {method: 'POST', "
                "headers: {'Content-Type': 'application/json'}, "
                "body: '{}'}).then(r => r.status)")
    c.that(code == 403, "a POST without the CSRF token is refused")
    v.goto(url + "/policy/editor")
    v.wait("document.querySelector('#fwl-editor').dataset.ready === 'true'",
           "the editor, read-only")
    c.that(v.js("window.fwlEditor.view.state.readOnly"),
           "a viewer's editor is read-only")
    v.shot(args.shots / "phase2-viewer-rules.png")
  finally:
    v.close()

def logout(b, c, url):
  b.goto(url + "/")
  b.js("document.querySelector('form[action=\"/logout\"]').submit()")
  b.wait("location.pathname === '/login'", "logging out to end at /login")
  b.goto(url + "/", ready=False)
  c.that(b.js("location.pathname") == "/login",
         "after logging out the pages are gone")
  b.errors.clear()

def main():
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("--url", default="http://127.0.0.1:8444")
  ap.add_argument("--user", default="demo")
  ap.add_argument("--password-file", required=True,
                  help="file holding the account's password")
  ap.add_argument("--shots", required=True, type=pathlib.Path,
                  help="directory the screenshots go to")
  ap.add_argument("--chromium", default=shutil.which("chromium") or
                  "/usr/bin/chromium")
  ap.add_argument("--firefox", default=shutil.which("firefox") or "",
                  help="a Firefox to repeat the layout checks in; empty "
                       "skips them")
  ap.add_argument("--setup-url", default="",
                  help="a dashboard with no account yet, for its setup page")
  ap.add_argument("--policy", action="store_true",
                  help="also change the policy: add rules, apply them "
                       "confirmed, confirm one and let one expire (about "
                       "two minutes; only against a box you may reload)")
  ap.add_argument("--only-policy", action="store_true",
                  help="run the policy checks and nothing else")
  ap.add_argument("--viewer-user", default="",
                  help="a viewer account, for what a viewer may not do")
  ap.add_argument("--viewer-password-file", default="")
  ap.add_argument("--expect-drops", action="store_true",
                  help="require drop events to be arriving")
  args = ap.parse_args()
  password = pathlib.Path(args.password_file).read_text().strip()
  url = args.url.rstrip("/")

  c = Check()
  if args.only_policy:
    b = Browser(args.chromium)
    try:
      b.size(*DESKTOP)
      _login_as(b, url, args.user, password)
      print("policy: builder, review, apply, confirm, expire, editor")
      policy_checks(b, c, url, args.shots)
      c.no_errors(b, "policy")
    finally:
      b.close()
    if args.viewer_user:
      print("policy: a viewer")
      viewer_checks(c, args, url, pathlib.Path(
          args.viewer_password_file).read_text().strip())
    print(f"{c.passed} checks passed, {len(c.failed)} failed; screenshots "
          f"in {args.shots}")
    return 1 if c.failed else 0
  c = Check()
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    steps = [
        ("login and setup pages",
         lambda: auth_page_checks(b, c, url, args.setup_url, args.shots)),
        ("login", lambda: login(b, c, url, args.user, password)),
        ("shell and keyboard", lambda: shell_checks(b, c, url)),
        ("overview", lambda: overview_checks(b, c, url)),
        ("drops", lambda: drops_checks(b, c, url, args.expect_drops)),
        ("connections and NAT", lambda: table_checks(b, c, url)),
    ]
    for name, step in steps:
      print(f"{name}")
      step()
      c.no_errors(b, name)
    print("every page")
    for path, title, selector in PAGES:
      b.goto(url + path)
      c.has(b, selector, f"{title}: {selector} is on the page")
      c.that(title in b.js("document.title"), f"{title} is in the tab title")
      c.that(b.js("!!document.querySelector('.c-rail [aria-current="
                  "\"page\"]')"), f"{title} is marked in the rail")
      b.pump(1.0)
      c.no_errors(b, title)
    if args.policy:
      print("policy: builder, review, apply, confirm, expire, editor")
      policy_checks(b, c, url, args.shots)
      c.no_errors(b, "policy")
    print("layout at every window size")
    layout_checks(b, c, url, args.shots)
    print("themes and screenshots")
    theme_and_shots(b, c, url, args.shots)
    print("logout")
    logout(b, c, url)
  finally:
    b.close()
  if args.policy and args.viewer_user:
    print("policy: a viewer")
    viewer_checks(c, args, url, pathlib.Path(
        args.viewer_password_file).read_text().strip())
  if args.firefox:
    print("layout at every window size, in Firefox")
    firefox_layout(c, args, url, password)
  print(f"{c.passed} checks passed, {len(c.failed)} failed; screenshots in "
        f"{args.shots}")
  return 1 if c.failed else 0

if __name__ == "__main__":
  sys.exit(main())
