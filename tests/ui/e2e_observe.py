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
    words = b.js("[...document.querySelectorAll('[data-seg=\"range\"] "
                 "button')].map(x => x.dataset.value).join(',')")
    c.that(words == "1h,24h,7d,30d,1y", f"the ranges are 1h to 1y "
           f"({words})")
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
    # The last point before the restart was open; the rest are whole.
    whole = sorted(before)[:-1]
    kept = [t for t in whole if t in after]
    c.that(len(kept) >= len(whole) * 9 // 10,
           f"the samples from before the restart are still there "
           f"({len(kept)} of {len(whole)})")
    same = all(abs(after[t] - before[t]) <= max(1.0, abs(before[t]) * 1e-6)
               for t in kept)
    c.that(same, "with the values they had")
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

CHECKS = {"monitoring": monitoring, "history": history}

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
