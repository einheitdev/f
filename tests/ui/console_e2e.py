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

  def size(self, width, height):
    self.call("Emulation.setDeviceMetricsOverride", width=width,
              height=height, deviceScaleFactor=1, mobile=width < 600)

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
    ("/policy", "Policy", "#policy-rules"),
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
               "Recent reloads"):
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
  ap.add_argument("--expect-drops", action="store_true",
                  help="require drop events to be arriving")
  args = ap.parse_args()
  password = pathlib.Path(args.password_file).read_text().strip()
  url = args.url.rstrip("/")

  c = Check()
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    steps = [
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
    print("themes and screenshots")
    theme_and_shots(b, c, url, args.shots)
    print("logout")
    logout(b, c, url)
  finally:
    b.close()
  print(f"{c.passed} checks passed, {len(c.failed)} failed; screenshots in "
        f"{args.shots}")
  return 1 if c.failed else 0

if __name__ == "__main__":
  sys.exit(main())
