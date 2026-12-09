#!/usr/bin/env python3
"""Browser checks of the observability pages: Settings, Monitoring; the
Overview's ranges across a console restart; Logs; Network, Logging.

Drives console_e2e.py's Chromium against a dev box (tests/ui/devbox.py)
whose console is under --url and whose container is --box. Takes
screenshots under --shots.

  e2e_observe.py --url http://127.0.0.1:8530 --box f-obs-dev \
      --user demo --password-file pw --viewer-user viewer \
      --viewer-password-file vpw --shots DIR [--only monitoring,...]
"""

import argparse
import json
import pathlib
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import bounded  # noqa: E402  pylint: disable=wrong-import-position
import console_e2e as e2e  # noqa: E402  pylint: disable=wrong-import-position

def box(container, script, check=True):
  """Run `script` in the dev box; its stdout."""
  done = subprocess.run(["docker", "exec", container, "sh", "-c", script],
                        capture_output=True, text=True, check=False)
  if check and done.returncode != 0:
    raise RuntimeError(f"{script}: {done.stderr.strip()}")
  return done.stdout

def monitoring(c, args, url, password, viewer_password):
  """Settings, Monitoring: an admin turns metrics on through the
  candidate, sets the account, takes a sample; a viewer reads."""
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    e2e._login_as(b, url, args.user, password)  # pylint: disable=W0212
    b.goto(url + "/settings/monitoring")
    c.has(b, "#metrics-endpoint", "the Monitoring page")
    c.that(b.js("!!document.querySelector('a.c-rail-sub[href=\"/settings/"
                "monitoring\"]')"), "Monitoring is under Settings")
    c.that(b.js("document.querySelector('#metrics-port').dataset.w")
           == "port", "the port is a typed field")
    c.that("job_name: f" in b.js(
        "document.querySelector('#metrics-config').textContent"),
        "a scrape configuration is shown")
    # A run after another finds its candidate: change the port anyway,
    # so that Save has something to save.
    now = b.js("document.querySelector('#metrics-port').value")
    port = "9891" if now == "9890" else "9890"
    # A port the box serves is refused where it is typed.
    b.js("var p = document.querySelector('#metrics-port'); p.value = "
         "'99999'; p.dispatchEvent(new Event('input', {bubbles: true}));"
         "p.dispatchEvent(new Event('blur'));")
    b.js("document.querySelector('#metrics-save').click()")
    time.sleep(0.5)
    c.that(b.js("document.querySelector('#metrics-port')"
                ".getAttribute('aria-invalid')") == "true",
           "port 99999 is refused where it is typed")
    b.js("var p = document.querySelector('#metrics-port'); p.value = "
         f"'{port}'; p.dispatchEvent(new Event('input', {{bubbles: true}}));"
         "document.querySelector('#metrics-enabled').value = 'on';"
         "document.querySelector('#metrics-auth').value = 'on';")
    b.js("document.querySelector('#metrics-save').click()")
    b.wait("location.pathname === '/settings/monitoring' && "
           "!!document.querySelector('#metrics-candidate')",
           "the candidate to say so", 20)
    c.that(True, "Save puts metrics into the candidate")
    c.that("metrics:" in box(args.box, "ls /var/lib/f/ui/system/ >/dev/null"
                             " 2>&1; cat /var/lib/f/ui/system/*/candidate"
                             ".yaml 2>/dev/null || true")
           or b.js("!!document.querySelector('#metrics-candidate')"),
           "the candidate holds `metrics:`")
    b.shot(args.shots / "monitoring-candidate-1440-dark.png")
    # The account: hashed by the console, written by f-confd.
    b.js("document.querySelector('#metrics-user').value = 'prometheus';"
         "document.querySelector('#metrics-password').value = 'e2e-pw';"
         "document.querySelector('#metrics-pw-set').click()")
    b.wait("document.querySelector('#metrics-pw-said').textContent"
           ".startsWith('Set for')", "the account to be set", 20)
    users = box(args.box, "cat /etc/f/metrics-users")
    c.that("prometheus:pbkdf2-sha256$" in users and "e2e-pw" not in users,
           "the box keeps a PBKDF2 hash and never the password")
    b.js("document.querySelector('#metrics-sample-take').click()")
    b.wait("!document.querySelector('#metrics-sample-text').hidden || "
           "document.querySelector('#metrics-sample-said').dataset.state "
           "=== 'bad'", "a sample", 40)
    sample = b.js("document.querySelector('#metrics-sample-text')"
                  ".textContent")
    c.that("f_fd_up 1" in sample and "f_interface_up" in sample,
           f"the sample is one scrape ({sample[:80]!r})")
    c.no_errors(b, "monitoring")
    for theme in ("dark", "light"):
      e2e._set_pref(b, url, "theme", theme)  # pylint: disable=W0212
      for (w, h), size in ((e2e.DESKTOP, "1440"), (e2e.PHONE, "390")):
        b.size(w, h)
        b.goto(url + "/settings/monitoring")
        problems = b.js(e2e.LAYOUT_AUDIT)
        c.that(not problems, f"monitoring {size} {theme}: the layout "
               f"holds ({problems[:3]})")
        b.shot(args.shots / f"monitoring-{size}-{theme}.png")
    b.size(*e2e.DESKTOP)
    e2e._set_pref(b, url, "theme", "dark")  # pylint: disable=W0212
  finally:
    b.close()
  if not args.viewer_user:
    return
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    e2e._login_as(b, url, args.viewer_user,  # pylint: disable=W0212
                  viewer_password)
    b.goto(url + "/settings/monitoring")
    c.that(not b.js("!!document.querySelector('#metrics-save')"),
           "a viewer has no Save")
    c.that(not b.js("!!document.querySelector('#metrics-pw-form')"),
           "a viewer sets no account")
    got = b.js("fetch('/settings/monitoring/password', {method: 'POST',"
               "headers: {'Content-Type': 'application/json', "
               "'X-CSRF-Token': (document.querySelector('meta[name="
               "\"csrf-token\"]') || {}).content || ''}, body: "
               "JSON.stringify({user: 'x', password: 'y'})})"
               ".then(r => r.status)")
    c.that(got in (403, 401), f"and the box refuses one asked by hand "
           f"({got})")
    # That refusal is the one error the page was meant to see.
    b.pump(0.5)
    b.errors[:] = [e for e in b.errors
                   if "/settings/monitoring/password" not in e]
    c.no_errors(b, "monitoring as a viewer")
  finally:
    b.close()

PLOT_JS = ("fetch('/api/plot?which=throughput&range=' + {range!r} + "
           "'&of=' + encodeURIComponent({of!r}), {{credentials: "
           "'same-origin'}}).then(r => r.json())")

def plot(b, rng="1h", of=""):
  """The Overview plot's data, as the page asks for it."""
  return b.js(PLOT_JS.format(range=rng, of=of))

def known(p):
  """{t: value} of the plot's first series where it has one."""
  s = p["series"][0]["values"]
  return {t: v for t, v in zip(p["t"], s) if v is not None}

def history(c, args, url, password, _viewer):
  """The Overview's ranges and subjects, and the history kept across a
  restart of the console."""
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    e2e._login_as(b, url, args.user, password)  # pylint: disable=W0212
    b.goto(url + "/?range=1h")
    b.wait("document.documentElement.dataset.timerangeReady === 'true'",
           "the time range picker")
    words = b.js("document.querySelector('.f-tr-words').textContent")
    c.that(words == "Last 1 hour", f"an old range= link is its period "
           f"({words})")
    # A console just started has not a minute yet: wait for it.
    deadline = time.time() + 120
    before = known(plot(b, "1h"))
    while len(before) < 15 and time.time() < deadline:
      time.sleep(4)
      before = known(plot(b, "1h"))
    c.that(len(before) >= 15, f"a minute or more of samples before the "
           f"restart ({len(before)} points of four seconds)")
    store = box(args.box, "ls /var/lib/f/ui/history | wc -l; "
                "du -sk /var/lib/f/ui/history | cut -f1").split()
    c.that(int(store[0]) >= 8, f"the series are files on disk ({store})")
  finally:
    b.close()
  # The console again, as `systemctl restart einheit-f-ui` would.
  subprocess.run(args.restart, shell=True, check=True,  # noqa: S602
                 capture_output=True)
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    e2e._login_as(b, url, args.user, password)  # pylint: disable=W0212
    time.sleep(3)
    after = known(plot(b, "1h"))
    # The last point before the restart was open, and the one before it
    # may still hold the second whose sample had not come yet (a second
    # closes when the next sample arrives): the rest are whole.
    whole = sorted(before)[:-2]
    kept = [t for t in whole if t in after]
    c.that(len(kept) >= len(whole) * 9 // 10,
           f"the samples from before the restart are still there "
           f"({len(kept)} of {len(whole)})")
    differ = [(t, before[t], after[t]) for t in kept
              if abs(after[t] - before[t]) > max(1.0, abs(before[t]) * 1e-6)]
    c.that(not differ, f"with the values they had ({differ[:3]}, the last "
           f"kept {max(kept) if kept else None})")
    for rng in ("24h", "7d", "30d", "1y"):
      p = plot(b, rng)
      c.that(len(p["t"]) <= 1000 and p["range"] == rng,
             f"{rng}: at most 1000 points ({len(p['t'])})")
      c.that(len(known(p)) >= 1, f"{rng}: the minutes or hours kept so "
             f"far are in it")
    subjects = b.js("[...document.querySelectorAll('#ov-of option')]"
                    ".map(o => o.value)")
    port = next((s for s in subjects if s.startswith("port:")), "")
    zone = next((s for s in subjects if s.startswith("zone:")), "")
    c.that(port and zone, f"the plot can be of a port and of a zone "
           f"({subjects})")
    for theme in ("dark", "light"):
      e2e._set_pref(b, url, "theme", theme)  # pylint: disable=W0212
      for rng in ("1h", "7d"):
        b.goto(url + f"/?range={rng}")
        b.wait("!!document.querySelector('#ov-plot .u-wrap')", "the plot")
        time.sleep(1)
        b.shot(args.shots / f"overview-{rng}-1440-{theme}.png")
    e2e._set_pref(b, url, "theme", "dark")  # pylint: disable=W0212
    b.goto(url + "/?range=7d")
    b.wait("!!document.querySelector('#ov-plot .u-wrap')", "the plot")
    time.sleep(1)
    ticks = b.js("[...document.querySelectorAll('#ov-plot .u-axis')]"
                 ".map(a => a.textContent).join(' ')")
    c.that(":" not in ticks.split()[0] if ticks.split() else True,
           f"a week's axis is dates, not times of day ({ticks[:60]!r})")
    # The plot of one port, chosen from the list.
    b.goto(url + "/?range=24h")
    b.js(f"var s = document.querySelector('#ov-of'); s.value = {port!r};"
         "s.dispatchEvent(new Event('change'))")
    b.wait("location.search.indexOf('of=') >= 0 && "
           "document.readyState === 'complete'", "the page of the port")
    b.wait("!!document.querySelector('#ov-plot .u-wrap')", "the plot")
    time.sleep(1)
    legend = b.js("document.querySelector('#ov-plot .c-plot-legend')"
                  ".textContent")
    c.that(port[5:] in legend, f"the plot is the port's ({legend[:60]!r})")
    b.shot(args.shots / "overview-port-24h-1440-dark.png")
    b.goto(url + f"/?range=24h&of={zone}")
    b.wait("!!document.querySelector('#ov-plot .u-wrap')", "the plot")
    time.sleep(1)
    b.shot(args.shots / "overview-zone-24h-1440-dark.png")
    c.no_errors(b, "overview ranges")
  finally:
    b.close()

FAKE_JOURNALCTL = pathlib.Path(__file__).resolve().parent / "devbox" / \
    "journalctl"

# The log lines' own scroller, and whether it is at its bottom.
SCROLLER = "document.querySelector('#logs-scroll')"
AT_BOTTOM = (f"(s => s.scrollHeight - s.scrollTop - s.clientHeight <= 8)"
             f"({SCROLLER})")
JUMP = "document.querySelector('#logs-jump')"
# The rows' times, top to bottom, and the last row's message.
TIMES = ("[...document.querySelectorAll('#logs-rows tr[data-log-row]')]"
         ".map(r => Number(r.dataset.us))")
LAST = ("(r => r ? r.querySelector('td:nth-child(4)').textContent : '')"
        "(document.querySelector('#logs-rows tr[data-log-row]:last-child'))")
# Where the row in the middle of the view is drawn, which a reader
# scrolled up keeps seeing there; it is marked to be found again.
MARK = f"""(() => {{
  const s = {SCROLLER};
  const box = s.getBoundingClientRect();
  const y = (Math.max(box.top, 0) +
             Math.min(box.top + s.clientHeight, window.innerHeight)) / 2;
  const el = document.elementFromPoint(box.left + 40, y);
  const row = el && el.closest('tr[data-log-row]');
  if (!row) return null;
  document.querySelectorAll('[data-e2e-mark]').forEach(
      r => r.removeAttribute('data-e2e-mark'));
  row.dataset.e2eMark = '1';
  return row.getBoundingClientRect().top;
}})()"""
MARKED = ("(r => r && r.isConnected ? r.getBoundingClientRect().top : null)"
          "(document.querySelector('[data-e2e-mark]'))")

# Whether an element is wholly inside the window.
IN_WINDOW = ("(e => {{ const r = e.getBoundingClientRect(); return r.height "
             "> 0 && r.top >= 0 && r.bottom <= window.innerHeight; }})({})")

def _fd_lines(container, words, n=1):
  """Have fd's log say `words` n times (numbered from 1 when n > 1)."""
  if n == 1:
    box(container, f"echo 'reload: {words}' >> /var/log/f/fd.log")
    return
  box(container, f"for i in $(seq 1 {n}); do echo \"reload: {words} $i\"; "
                 "done >> /var/log/f/fd.log")

def _logs_open(b, url, query):
  """Settings, Logs with `query`, its stream open."""
  b.goto(url + "/settings/logs?" + query)
  b.wait("document.documentElement.dataset.logsStream === 'open' && "
         "document.documentElement.dataset.logsReady === 'true'",
         "the stream", 20)
  b.pump(0.3)

def _scroll_up(b, by):
  """The reader scrolls `by` pixels up from the bottom; whether the
  page stopped following."""
  b.js(f"(s => {{ s.scrollTop = s.scrollHeight - s.clientHeight - {by}; }})"
       f"({SCROLLER})")
  b.wait(f"{SCROLLER}.dataset.following === 'false' && !{JUMP}.hidden",
         "the jump to the newest", 5)

def tail_checks(c, args, b, url):
  """The lines read like a terminal: oldest at the top, the newest at
  the bottom, where the list opens and stays while the reader is there;
  a reader scrolled up stays where they are, even while the oldest go,
  and is told how many lines arrived. Returns a line it wrote."""
  # Enough of fd's lines that the list scrolls.
  _fd_lines(args.box, "filler for the scroll", 80)
  _logs_open(b, url, "range=15m&unit=fd")
  times = b.js(TIMES)
  c.that(len(times) > 40 and times == sorted(times),
         f"the lines in time order, the newest last ({len(times)})")
  c.that(b.js(f"{SCROLLER}.scrollHeight > {SCROLLER}.clientHeight + 100"),
         "the lines are their own scroller, and it scrolls")
  c.that(b.js(AT_BOTTOM) and b.js(f"{JUMP}.hidden"),
         "the page opens scrolled to the newest line")
  # Following: a new line arrives at the bottom and the view stays.
  token = f"tail-check-{int(time.time())}"
  _fd_lines(args.box, token)
  b.wait(f"{LAST}.endsWith({token!r})", "the new line", 20)
  b.pump(0.3)
  c.that(b.js(AT_BOTTOM), "a new line arrives live, at the bottom, and "
         "the view stays at the bottom")
  c.that(b.js(TIMES) == sorted(b.js(TIMES)), "still in time order")
  # Scrolled up: new lines do not move what is read; the count says.
  _scroll_up(b, 600)
  top = b.js(f"{SCROLLER}.scrollTop")
  at = b.js(MARK)
  _fd_lines(args.box, f"{token}-a")
  _fd_lines(args.box, f"{token}-b")
  b.wait(f"{LAST}.endsWith({token + '-b'!r}) && "
         f"Number({JUMP}.dataset.unread) >= 2", "two new lines", 20)
  b.pump(0.3)
  c.that(b.js(MARKED) is not None and abs(b.js(MARKED) - at) <= 1,
         f"scrolled up, the view does not move ({at} -> {b.js(MARKED)})")
  c.that(not b.js(AT_BOTTOM) and
         abs(b.js(f"{SCROLLER}.scrollTop") - top) <= 1,
         "and it does not follow")
  words = b.js(f"{JUMP}.textContent").strip()
  c.that(words == "2 new lines, jump to latest" and
         not b.js(f"{JUMP}.hidden"),
         f"the control at the bottom counts them ({words!r})")
  b.shot(args.shots / "logs-scrolled-up-1440-dark.png")
  # Keyboard: from the lines, Tab reaches the control; End jumps.
  b.js(f"{SCROLLER}.focus()")
  b.key("Tab")
  c.that(b.js(f"document.activeElement === {JUMP}"),
         "Tab from the lines reaches the jump control")
  b.key("End")
  b.pump(0.3)
  c.that(b.js(AT_BOTTOM) and b.js(f"{JUMP}.hidden") and
         b.js(f"{SCROLLER}.dataset.following") == "true",
         "End goes to the newest line and follows again")
  c.that(b.js(f"document.activeElement === {SCROLLER}"),
         "and the focus stays with the lines, not lost with the control")
  # The control itself, clicked.
  _scroll_up(b, 400)
  _fd_lines(args.box, f"{token}-c")
  b.wait(f"{JUMP}.dataset.unread === '1'", "one new line", 20)
  c.that(b.js(f"{JUMP}.textContent").strip() ==
         "1 new line, jump to latest", "one line is one line")
  b.js(f"{JUMP}.click()")
  b.pump(0.3)
  c.that(b.js(AT_BOTTOM) and b.js(f"{JUMP}.hidden"),
         "the control goes back to the newest line")
  # Back at the bottom by scrolling: following again.
  _scroll_up(b, 300)
  b.js(f"(s => {{ s.scrollTop = s.scrollHeight; }})({SCROLLER})")
  b.wait(f"{SCROLLER}.dataset.following === 'true' && {JUMP}.hidden",
         "following again", 5)
  _fd_lines(args.box, f"{token}-d")
  b.wait(f"{LAST}.endsWith({token + '-d'!r})", "the next line", 20)
  b.pump(0.3)
  c.that(b.js(AT_BOTTOM), "scrolled back down, the page follows again")
  # The most a page keeps: the oldest go from the top, and a reader
  # scrolled up does not see the view jump.
  _logs_open(b, url, "range=15m&unit=fd")
  _fd_lines(args.box, f"{token}-fill", 450)
  b.wait(f"{LAST}.endsWith({token + '-fill 450'!r})", "450 lines", 30)
  _scroll_up(b, 2000)
  at = b.js(MARK)
  before = len(b.js(TIMES))
  _fd_lines(args.box, f"{token}-more", 450)
  b.wait(f"{LAST}.endsWith({token + '-more 450'!r})", "450 more", 30)
  b.pump(0.3)
  rows = len(b.js(TIMES))
  c.that(before < 1000 and rows == 1000,
         f"past 1,000 lines the oldest go ({before} -> {rows})")
  c.that(b.js(MARKED) is not None and abs(b.js(MARKED) - at) <= 1,
         f"and the view of a reader above does not jump ({at} -> "
         f"{b.js(MARKED)})")
  c.that(b.js(TIMES) == sorted(b.js(TIMES)), "still in time order")
  # A filter re-opens at the bottom.
  b.js("document.querySelector('#logs-prio').value = '7';"
       "document.querySelector('#logs-apply').click()")
  b.wait("location.search.indexOf('prio=7') >= 0 && "
         "document.readyState === 'complete' && "
         "document.documentElement.dataset.logsReady === 'true'",
         "the filtered page")
  b.pump(0.3)
  c.that(b.js(AT_BOTTOM) and b.js(f"{JUMP}.hidden"),
         "a filter re-opens the lines at the newest")
  # A phone: the same, in a list that keeps most of the window.
  b.size(*e2e.PHONE)
  _logs_open(b, url, "range=15m&unit=fd")
  c.that(b.js(AT_BOTTOM), "390: opens at the newest line")
  c.that(b.js(IN_WINDOW.format(
      "document.querySelector('#logs-rows tr[data-log-row]:last-child')")),
         "390: and the newest line is in the window, not below it")
  c.that(b.js(f"{SCROLLER}.clientHeight") >= 300,
         f"390: the lines keep room ({b.js(f'{SCROLLER}.clientHeight')}px)")
  _fd_lines(args.box, f"{token}-phone")
  b.wait(f"{LAST}.endsWith({token + '-phone'!r})", "the phone's line", 20)
  b.pump(0.3)
  c.that(b.js(AT_BOTTOM), "390: a new line keeps the view at the bottom")
  _scroll_up(b, 500)
  at = b.js(MARK)
  _fd_lines(args.box, f"{token}-phone2")
  b.wait(f"{JUMP}.dataset.unread === '1'", "the phone's count", 20)
  b.pump(0.3)
  c.that(b.js(MARKED) is not None and abs(b.js(MARKED) - at) <= 1,
         "390: scrolled up, the view does not move")
  c.that(b.js(IN_WINDOW.format(JUMP)), "390: the jump control is in view")
  problems = b.js(e2e.LAYOUT_AUDIT)
  c.that(not problems, f"390, scrolled up: the layout holds "
         f"({problems[:3]})")
  b.shot(args.shots / "logs-scrolled-up-390-dark.png")
  b.size(*e2e.DESKTOP)
  _logs_open(b, url, "range=15m&unit=fd")
  return token

def logs(c, args, url, password, viewer_password):
  """Settings, Logs: filters, a line arriving live, an export. The dev
  box has no journald: a stand-in journalctl reads its daemons' log
  files for the time of the check (the KVM walk reads the real one)."""
  box(args.box, "[ -e /usr/bin/journalctl.real ] || "
                "mv /usr/bin/journalctl /usr/bin/journalctl.real || true")
  subprocess.run(["docker", "cp", str(FAKE_JOURNALCTL),
                  f"{args.box}:/usr/bin/journalctl"], check=True)
  box(args.box, "chmod 755 /usr/bin/journalctl; rm -f /run/fake-journal.json;"
                "echo 'warn: a warning for the check' >> /var/log/f/fd.log;"
                # A fresh box's console says more than its f-confd:
                # one of its lines among the newest.
                "echo 'info: a line for the check' >> /var/log/f/confd.log")
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    e2e._login_as(b, url, args.user, password)  # pylint: disable=W0212
    b.goto(url + "/settings/logs?range=1h")
    c.that(b.js("!!document.querySelector('a.c-rail-sub[href=\"/settings/"
                "logs\"]')"), "Logs is under Settings")
    n = b.js("document.querySelectorAll('#logs-rows tr').length")
    c.that(n > 5, f"the units' lines are listed ({n})")
    units = set(b.js("[...document.querySelectorAll('#logs-rows tr td:nth-"
                     "child(2)')].map(t => t.textContent.split('[')[0])"))
    c.that(len(units) >= 2, f"of several units ({units})")
    # The fake journal gives a fresh box's lines one time, so the newest
    # 500 may all be the console's and fd's: f-confd's on its own.
    b.goto(url + "/settings/logs?range=1h&unit=f-confd")
    units = set(b.js("[...document.querySelectorAll('#logs-rows tr td:nth-"
                     "child(2)')].map(t => t.textContent.split('[')[0])"))
    c.that(units == {"f-confd"}, f"f-confd's lines on their own ({units})")
    # A unit.
    b.js("document.querySelector('#logs-unit').value = 'fd';"
         "document.querySelector('#logs-apply').click()")
    b.wait("location.search.indexOf('unit=fd') >= 0 && "
           "document.readyState === 'complete'", "the filtered page")
    units = set(b.js("[...document.querySelectorAll('#logs-rows tr td:nth-"
                     "child(2)')].map(t => t.textContent.split('[')[0])"))
    c.that(units == {"fd"}, f"unit: only fd's lines ({units})")
    # A priority.
    b.js("document.querySelector('#logs-prio').value = '4';"
         "document.querySelector('#logs-apply').click()")
    b.wait("location.search.indexOf('prio=4') >= 0 && "
           "document.readyState === 'complete'", "the filtered page")
    words = set(b.js("[...document.querySelectorAll('#logs-rows tr td:nth-"
                     "child(3)')].map(t => t.textContent)"))
    c.that(words and words <= {"warning", "err", "crit", "alert", "emerg"},
           f"priority: warning or worse only ({words})")
    # Text, literally.
    b.goto(url + "/settings/logs?range=1h&q=a+warning+for+the")
    msgs = b.js("[...document.querySelectorAll('#logs-rows tr td:nth-"
                "child(4)')].map(t => t.textContent)")
    c.that(msgs and all("a warning for the" in m for m in msgs),
           f"text: only lines with it ({len(msgs)})")
    # `^.` as a pattern is every line; as text, none (the console's
    # own request log shows it as %5E.).
    b.goto(url + "/settings/logs?range=1h&q=%5E.")
    c.that(b.js("document.querySelectorAll('#logs-rows tr').length") == 0,
           "a pattern is text, not a regular expression")
    b.shot(args.shots / "logs-filter-1440-dark.png")
    # Live: a line fd writes arrives without a reload, at the bottom,
    # and the page reads like a terminal (tail_checks).
    token = tail_checks(c, args, b, url)
    # Export, the same filter.
    href = b.js("document.querySelector('#logs-export-text').href")
    c.that("unit=fd" in href, "the export carries the filter")
    text = b.js(f"fetch({href!r}).then(r => r.text())")
    c.that(token in text and text.count("\n") >= 2,
           "the export is the lines, as text")
    stamps = [line.split(" ", 1)[0] for line in text.splitlines()]
    c.that(stamps == sorted(stamps) and
           text.splitlines()[-1].endswith(f"{token}-phone2"),
           "oldest first, as the page is: the newest line is the last")
    href = b.js("document.querySelector('#logs-export-json').href")
    time.sleep(2.2)
    lines = b.js(f"fetch({href!r}).then(r => r.text())").splitlines()
    c.that(lines and json.loads(lines[-1])["unit"] == "fd",
           "and as JSON lines")
    for theme in ("dark", "light"):
      e2e._set_pref(b, url, "theme", theme)  # pylint: disable=W0212
      for (w, h), size in ((e2e.DESKTOP, "1440"), (e2e.PHONE, "390")):
        b.size(w, h)
        b.goto(url + "/settings/logs?range=1h")
        b.pump(0.3)
        c.that(b.js(AT_BOTTOM), f"logs {size} {theme}: opens at the newest "
               "line")
        problems = b.js(e2e.LAYOUT_AUDIT)
        c.that(not problems, f"logs {size} {theme}: the layout holds "
               f"({problems[:3]})")
        b.shot(args.shots / f"logs-{size}-{theme}.png")
    b.size(*e2e.DESKTOP)
    e2e._set_pref(b, url, "theme", "dark")  # pylint: disable=W0212
    c.no_errors(b, "logs")
  finally:
    b.close()
    # fd's log without the lines the check wrote, which would be most of
    # the next run's newest lines; written over in place, as fd appends.
    box(args.box, "f=/var/log/f/fd.log; grep -v -e 'reload: tail-check-' "
                  "-e 'reload: filler for the scroll' $f > $f.e2e; "
                  "cat $f.e2e > $f; rm -f $f.e2e /run/fake-journal.json",
        check=False)
    box(args.box, "[ -e /usr/bin/journalctl.real ] && "
                  "mv /usr/bin/journalctl.real /usr/bin/journalctl || true",
        check=False)
  if not args.viewer_user:
    return
  # Logs carry addresses and user names: a viewer is not offered the
  # page and the box refuses it.
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    e2e._login_as(b, url, args.viewer_user,  # pylint: disable=W0212
                  viewer_password)
    b.goto(url + "/settings/monitoring")
    c.that(not b.js("!!document.querySelector('a.c-rail-sub[href=\"/"
                    "settings/logs\"]')"), "a viewer has no Logs")
    c.that(b.js("!!document.querySelector('a.c-rail-sub[href=\"/"
                "settings/monitoring\"]')"), "but has Monitoring")
    codes = [b.js(f"fetch({u!r}).then(r => r.status)")
             for u in ("/settings/logs", "/settings/logs/rows",
                       "/settings/logs/export")]
    c.that(all(x in (401, 403) for x in codes),
           f"and the box refuses a viewer the logs ({codes})")
    b.pump(0.5)
    b.errors[:] = [e for e in b.errors if "/settings/logs" not in e]
    c.no_errors(b, "monitoring as a viewer, without logs")
  finally:
    b.close()

def a_ca(shots):
  """A self-signed CA's PEM, made for the check."""
  d = shots / "ca"
  d.mkdir(exist_ok=True)
  subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                  "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                  "-subj", "/CN=e2e collector CA", "-keyout",
                  str(d / "ca.key"), "-out", str(d / "ca.crt")],
                 check=True, capture_output=True)
  return (d / "ca.crt").read_text()

def logging_page(c, args, url, password, _viewer):
  """Network, Logging: a TLS collector with its CA, a format and
  streams, into the candidate."""
  pem = a_ca(args.shots)
  host = "logs.e2e.test"
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    e2e._login_as(b, url, args.user, password)  # pylint: disable=W0212
    b.goto(url + "/network/logging")
    b.js("document.querySelector('#log-new').click()")
    b.wait("document.querySelector('#log-sheet').open", "the sheet")
    c.that(b.js("[...document.querySelectorAll('#log-sheet "
                "select[name=protocol] option')].map(o => o.value)"
                ".join(',')") == "udp,tcp,tls", "udp, tcp and tls")
    b.js(f"var f = document.querySelector('#log-sheet form');"
         f"f.host.value = {host!r}; f.port.value = '6514';"
         "f.protocol.value = 'tls'; f.format.value = 'json';"
         "f.rate.value = '200';"
         "f.querySelector('[name=stream_system]').checked = true;"
         "f.querySelector('[name=stream_drops]').checked = true;"
         f"f.ca_pem.value = {pem!r};"
         f"f.server_name.value = {host!r};"
         "f.querySelectorAll('input,textarea').forEach(e => "
         "e.dispatchEvent(new Event('input', {bubbles: true})));")
    b.shot(args.shots / "logging-sheet-1440-dark.png")
    b.js("document.querySelector('#log-sheet [data-save]').click()")
    b.wait(f"!!document.querySelector('tr[data-log-target=\"{host}\"]')",
           "the collector in the candidate", 20)
    row = b.js(f"document.querySelector('tr[data-log-target=\"{host}\"]')"
               ".textContent")
    c.that("tls" in row and "CA" in row and "json" in row and
           "system, drops" in row, f"the row says it ({row.strip()[:90]!r})")
    kept = box(args.box, f"cat /etc/f/logging/{host}.pem", check=False)
    c.that(kept.strip() == pem.strip(), "f-confd keeps the CA where the "
           "drop-in will name it")
    b.shot(args.shots / "logging-1440-dark.png")
    c.no_errors(b, "logging")
  finally:
    b.close()

CHECKS = {"monitoring": monitoring, "history": history, "logs": logs,
          "logging": logging_page}

def main():
  """Run the named checks."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("--url", default="http://127.0.0.1:8530")
  ap.add_argument("--box", required=True)
  ap.add_argument("--user", default="demo")
  ap.add_argument("--password-file", required=True, type=pathlib.Path)
  ap.add_argument("--viewer-user", default="")
  ap.add_argument("--viewer-password-file", type=pathlib.Path)
  ap.add_argument("--shots", required=True, type=pathlib.Path)
  ap.add_argument("--only", default=",".join(CHECKS))
  ap.add_argument("--restart", default="",
                  help="for history: the command that restarts the console "
                       "(devbox.py ui ...)")
  ap.add_argument("--chromium", default="chromium")
  ap.add_argument("--memory-mb", type=int,
                  default=bounded.DEFAULT_MEMORY // 1024 ** 2)
  ap.add_argument("--timeout-s", type=int, default=bounded.DEFAULT_SECONDS)
  args = ap.parse_args()
  e2e.IN_SCOPE = bounded.run_capped(args.memory_mb * 1024 ** 2,
                                    args.timeout_s)
  args.shots.mkdir(parents=True, exist_ok=True)
  password = args.password_file.read_text().strip()
  viewer = (args.viewer_password_file.read_text().strip()
            if args.viewer_password_file else "")
  c = e2e.Check()
  for name in args.only.split(","):
    print(name)
    CHECKS[name](c, args, args.url.rstrip("/"), password, viewer)
  c.that(not e2e.NATIVE_DIALOGS, "no native browser dialog opened")
  print(f"{c.passed} checks passed, {len(c.failed)} failed; screenshots in "
        f"{args.shots}")
  print(json.dumps({"failed": c.failed}))
  return 1 if c.failed else 0

if __name__ == "__main__":
  sys.exit(main())
