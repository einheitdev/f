"""Browser checks of the time range picker (adapters/ui/assets/
timerange.js): `console_e2e.py --only timerange`.

It needs a dev box (`devbox.py dev`) whose container is `--box`, and
`--user`, an admin (Logs is an operator's or an admin's). The Logs page
reads the box's journal through f-confd; the dev box has no journald,
so the stand-in journalctl of tests/ui/devbox/journalctl is put in for
the run and taken out again, as e2e_observe.py does.

  closed    the trigger in words and in the browser's zone (the status
            bar's), the Drops table headed with the same, the old
            segmented control gone, Later off and Now hidden while live
  zone      a period across the change to summer time, in the
            browser's zone's own rules; UTC where the user chose it
  presets   a quick range, into the address, remembered as recently used
  relative  "last 3h" and Enter; what is not a length of time is said
  mouse     a first and a last day by mouse, the days between previewed
            on hover, From and To written, applied
  keyboard  arrows, Page Up and Page Down, Enter for both days, Escape
            and the focus back on the trigger; Tab stays in the dialog
  times     From after To, To in the future, a time and a day that are
            not one: refused, said where; a valid pair applied
  oldest    days before what the page keeps are greyed out
  urls      old range= links, from/to links, a reload, an address the
            box cannot read (said on the trigger)
  step      back by the period's length, forward again, Now
  logs      the Logs page lists only the lines of the period
  drops     the Drops plot spans the period and its rows are of it
  overview  the Overview's plot follows the period
  phone     390 px: a sheet the width of the screen, at its bottom, with
            targets a finger can hit; the layout holds
  shots     the closed trigger, the open dialog with a range of days,
            the phone sheet; dark and light
"""

import datetime
import pathlib
import subprocess
import time

# The console_e2e module, handed in by run().
E = None

FAKE_JOURNALCTL = (pathlib.Path(__file__).resolve().parent / "devbox" /
                   "journalctl")

OPEN = "!!document.querySelector('dialog.f-tr-pop[open]')"
TRIGGER = "document.querySelector('.f-tr-trigger')"
WORDS = "document.querySelector('.f-tr-words').textContent"

def _box(args, script):
  """Run a shell script in the dev box."""
  return subprocess.run(["docker", "exec", args.box, "sh", "-c", script],
                        capture_output=True, text=True, check=False).stdout

def _q(b, key):
  return b.js(f"new URLSearchParams(location.search).get({key!r})")

def _page(b, url, path):
  """A page, with the picker wired up."""
  b.goto(url + path)
  b.wait("document.documentElement.dataset.timerangeReady === 'true' && "
         "!!document.querySelector('.f-tr-trigger')", f"the picker on {path}")

def _open(b):
  b.js(f"{TRIGGER}.click()")
  b.wait(OPEN, "the time range dialog to open")

def _left(b, before):
  """Wait until the page was loaded again by a choice."""
  b.wait(f"location.href !== {before!r} && document.readyState === "
         "'complete' && document.documentElement.dataset.timerangeReady "
         "=== 'true'", "the page of the new period", 15)

def _center(b, selector):
  r = b.js(f"(() => {{ const r = document.querySelector({selector!r})"
           ".getBoundingClientRect(); return {x: r.left + r.width / 2, "
           "y: r.top + r.height / 2}; })()")
  return r["x"], r["y"]

def _iso(s):
  return datetime.datetime.fromtimestamp(
      s, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def _enabled_days(b):
  """The day buttons that may be picked, as [seconds]."""
  return b.js("[...document.querySelectorAll('dialog[open] button"
              "[data-day]:not([aria-disabled=\"true\"])')]"
              ".map(x => +x.dataset.day)")

def _status_zone(b):
  """The zone the status bar's clock names: its last word."""
  b.wait("/[0-9]{2}:[0-9]{2}:[0-9]{2}/.test(document.querySelector("
         "'[data-clock]').textContent)", "the status bar's clock")
  return b.js("document.querySelector('[data-clock]').textContent.trim()"
              ".split(' ').pop()")

def closed_checks(b, c, url):
  """The trigger, closed."""
  _page(b, url, "/traffic/drops")
  c.that(b.js(WORDS) == "Last 15 minutes",
         f"Drops: the default period in words ({b.js(WORDS)!r})")
  zone = _status_zone(b)
  c.that(zone and b.js("document.querySelector('.f-tr-zone').textContent")
         == zone, f"the trigger names the zone the status bar's clock "
                  f"does ({zone})")
  b.wait("!!document.querySelector('#drops-rows th')", "the drops table")
  head = b.js("document.querySelector('#drops-rows th').textContent")
  c.that(head == f"Time ({zone})",
         f"the Drops table heads its times with the same zone ({head!r})")
  c.that(not b.js("!!document.querySelector('[data-seg=\"range\"]')"),
         "the old segmented range control is gone")
  c.that(b.js("document.querySelector('.f-tr-step[data-step=forward]')"
              ".disabled"), "Later is off while the period is live")
  c.that(b.js("document.querySelector('.f-tr-now').hidden"),
         "Now is hidden while the period is live")
  c.that(b.js(f"{TRIGGER}.getAttribute('aria-haspopup')") == "dialog" and
         b.js(f"{TRIGGER}.getAttribute('aria-expanded')") == "false",
         "the trigger says it opens a dialog, closed")
  label = b.js(f"{TRIGGER}.getAttribute('aria-label')")
  c.that("Last 15 minutes" in label and zone in label,
         f"the trigger's name says the period and the zone ({label!r})")
  c.no_errors(b, "timerange: closed")

def zone_checks(b, c, url):
  """The browser's zone with its own rules; UTC where chosen."""
  b.call("Emulation.setTimezoneOverride", timezoneId="Europe/Berlin")
  try:
    # Midnight to midnight across the change to summer time: 23 hours.
    _page(b, url, "/settings/logs?from=2026-03-28T23:00:00Z"
          "&to=2026-03-29T22:00:00Z")
    words = b.js(WORDS)
    c.that(words.startswith("29 Mar") and words.endswith(
        "00:00 to 30 Mar 00:00"), f"across summer time: midnight to "
                                  f"midnight ({words!r})")
    c.that(b.js("document.querySelector('.f-tr-zone').textContent")
           == _status_zone(b), "named as the status bar names it")
    _open(b)
    vals = b.js("[...document.querySelectorAll('dialog[open] .f-tr-times "
                "input')].map(x => x.value)")
    c.that(vals == ["2026-03-29", "00:00", "2026-03-29", "24:00"],
           f"From and To are that day's 00:00 and 24:00 ({vals})")
    b.key("Escape")
  finally:
    b.call("Emulation.setTimezoneOverride", timezoneId="")
  E._set_pref(b, url, "time_zone", "utc")  # pylint: disable=W0212
  try:
    _page(b, url, "/traffic/drops?from=now-1h")
    b.wait("!!document.querySelector('#drops-rows th')", "the table")
    names = b.js("[document.querySelector('.f-tr-zone').textContent, "
                 "document.querySelector('#drops-rows th').textContent]")
    c.that(names == ["UTC", "Time (UTC)"] and _status_zone(b) == "UTC",
           f"UTC chosen: the picker, the table and the clock say UTC "
           f"({names})")
  finally:
    E._set_pref(b, url, "time_zone", "browser")  # pylint: disable=W0212
  c.no_errors(b, "timerange: zone")

def preset_checks(b, c, url):
  """A quick range, and the recently used list."""
  _page(b, url, "/traffic/drops")
  b.js("localStorage.clear()")
  _open(b)
  c.that(b.js("document.activeElement.closest('dialog.f-tr-pop') !== "
              "null"), "the focus is in the dialog when it opens")
  b.pump(0.2)
  c.that(b.js(f"{TRIGGER}.getAttribute('aria-expanded')") == "true",
         "the trigger says it is open")
  dlg = b.js("(() => { const d = document.querySelector('dialog.f-tr-pop"
             "[open]'); const t = document.getElementById(d.getAttribute("
             "'aria-labelledby')); return t ? t.textContent : ''; })()")
  c.that(bool(dlg), f"the dialog is named by its title ({dlg!r})")
  words = b.js("[...document.querySelectorAll('dialog[open] .f-tr-presets "
               "button')].map(x => x.textContent).join(',')")
  c.that(words.startswith("5m,15m,1h,6h,24h,7d,30d") and "Today" in words
         and "This week" in words, f"the quick ranges ({words})")
  # Yesterday is offered where the page holds data of it: the plots of
  # a console started today do not.
  oldest = b.js("+document.querySelector('[data-timerange]').dataset"
                ".oldest")
  midnight = b.js("Date.parse(document.querySelector('dialog[open] "
                  ".f-tr-days button').dataset.from) / 1000")
  c.that(("Yesterday" in words) == (midnight > oldest),
         f"Yesterday only where there is data of it ({words}, oldest "
         f"{oldest}, midnight {midnight})")
  c.that(b.js("document.querySelector('dialog[open] .f-tr-recent')"
              ".hidden"), "nothing used yet: no recently used list")
  before = b.js("location.href")
  b.js("document.querySelector('dialog[open] .f-tr-choice[data-from="
       "\"now-1h\"]').click()")
  _left(b, before)
  c.that(_q(b, "from") == "now-1h" and _q(b, "to") == "now",
         f"1h: the address says from=now-1h&to=now ({b.js('location.search')})")
  c.that(b.js(WORDS) == "Last 1 hour", f"1h: in words ({b.js(WORDS)!r})")
  _open(b)
  recent = b.js("[...document.querySelectorAll('dialog[open] .f-tr-recent "
                "button')].map(x => x.textContent)")
  c.that(recent[:1] == ["Last 1 hour"],
         f"1h is the first recently used range ({recent})")
  c.that(b.js("document.querySelector('dialog[open] .f-tr-presets "
              "[data-from=\"now-1h\"]').getAttribute('aria-pressed')")
         == "true", "the chosen quick range is marked")
  before = b.js("location.href")
  b.js("document.querySelector('dialog[open] .f-tr-days button')"
       ".click()")
  _left(b, before)
  c.that(b.js(WORDS) == "Today", f"Today: in words ({b.js(WORDS)!r})")
  c.that(_q(b, "to") == "now" and _q(b, "from").endswith("Z"),
         "Today: from its midnight, live")
  b.key("Escape")
  c.no_errors(b, "timerange: presets")

def relative_checks(b, c, url):
  """The relative field."""
  _page(b, url, "/traffic/drops")
  _open(b)
  field = "document.querySelector('dialog[open] .f-tr-relin')"
  b.js(f"{field}.focus(); {field}.value = '3 fortnights'")
  b.key("Enter")
  b.pump(0.3)
  msg = b.js("document.querySelector('dialog[open] .f-tr-rel .f-tr-msg')"
             ".textContent")
  c.that(b.js(OPEN) and "not a length of time" in msg,
         f"what is not a length of time is said, the dialog stays ({msg!r})")
  c.that(b.js(f"{field}.getAttribute('aria-invalid')") == "true",
         "and the field is marked invalid")
  before = b.js("location.href")
  b.js(f"{field}.focus(); {field}.value = 'last 3h'")
  b.key("Enter")
  _left(b, before)
  c.that(_q(b, "from") == "now-3h", f"last 3h is from=now-3h "
                                    f"({b.js('location.search')})")
  c.that(b.js(WORDS) == "Last 3 hours", f"in words ({b.js(WORDS)!r})")
  # today and a time of day, in the browser's zone: absolute starts.
  for typed in ("today", "00:00"):
    _page(b, url, "/traffic/drops?from=now-1h")
    _open(b)
    before = b.js("location.href")
    b.js(f"{field}.focus(); {field}.value = {typed!r}")
    b.key("Enter")
    _left(b, before)
    c.that(b.js(WORDS) == "Today" and _q(b, "to") == "now",
           f"{typed!r} is today ({b.js(WORDS)!r}, {_q(b, 'from')})")
  _open(b)
  b.js(f"{field}.focus(); {field}.value = '23:59:59'")
  b.key("Enter")
  b.pump(0.3)
  msg = b.js("document.querySelector('dialog[open] .f-tr-rel .f-tr-msg')"
             ".textContent")
  c.that(b.js(OPEN) and "later than now" in msg,
         f"a time of day still to come is not a start ({msg!r})")
  b.key("Escape")
  for typed, token in (("2d", "now-2d"), ("90 min", "now-1h30m")):
    _open(b)
    before = b.js("location.href")
    b.js(f"{field}.focus(); {field}.value = {typed!r}")
    b.key("Enter")
    _left(b, before)
    c.that(_q(b, "from") == token, f"{typed!r} is from={token} "
                                   f"({_q(b, 'from')})")
  c.no_errors(b, "timerange: relative")

def mouse_checks(b, c, url, shots):
  """Two days by mouse, the days between previewed."""
  _page(b, url, "/settings/logs")
  _open(b)
  days = _enabled_days(b)
  if len(days) < 4:
    b.js("document.querySelector('dialog[open] .f-tr-month-btn').click()")
    days = _enabled_days(b)
  c.that(len(days) >= 4, f"days of the month may be picked ({len(days)})")
  a, z = days[-4], days[-2]
  b.click(*_center(b, f"dialog[open] button[data-day=\"{a}\"]"))
  b.pump(0.2)
  b.mouse("move", *_center(b, f"dialog[open] button[data-day=\"{z}\"]"))
  b.pump(0.3)
  mid = days[-3]
  c.that(b.js(f"document.querySelector('dialog[open] button[data-day="
              f"\"{mid}\"]').dataset.preview") == "in",
         "hovering the last day previews the days between")
  look = b.js(f"(() => {{ const s = getComputedStyle(document.querySelector("
              f"'dialog[open] button[data-day=\"{mid}\"]')); return "
              "[s.borderTopStyle, s.backgroundColor]; })()")
  clear = ("rgba(0, 0, 0, 0)", "transparent")
  c.that(look[0] == "dashed" and look[1] in clear,
         f"a preview is a dashed outline, not a fill ({look})")
  b.click(*_center(b, f"dialog[open] button[data-day=\"{z}\"]"))
  b.pump(0.2)
  shade = b.js(
      "(() => { const bg = x => getComputedStyle(x).backgroundColor;"
      f" const q = d => document.querySelector('dialog[open] button"
      f"[data-day=\"' + d + '\"]'); const a = q({a}), m = q({mid}),"
      f" z = q({z}); return {{caps: [bg(a), bg(z)], marks: [a.dataset.sel,"
      " m.dataset.sel, z.dataset.sel], band: bg(m.parentNode), mid: bg(m),"
      " today: (() => { const t = document.querySelector('dialog[open] "
      "[aria-current=\"date\"]'); if (!t) return null; const s = "
      "getComputedStyle(t); return [t.dataset.sel || '', s.borderTopColor,"
      " s.backgroundColor]; })()}; })()")
  c.that(shade["marks"] == ["start", "in", "end"] and
         shade["caps"][0] == shade["caps"][1],
         f"two caps alike, and the day between in the band ({shade})")
  c.that(shade["band"] not in ("rgba(0, 0, 0, 0)", "transparent") and
         shade["mid"] in ("rgba(0, 0, 0, 0)", "transparent"),
         f"the band is the cells', one colour, not the day's own ({shade})")
  t = shade["today"]
  c.that(t is None or t[0] or (t[1] == "rgba(0, 0, 0, 0)" and
                               t[2] in ("rgba(0, 0, 0, 0)", "transparent")),
         f"today, not selected, has no box and no fill ({t})")
  sel = b.js("[...document.querySelectorAll('dialog[open] button"
             "[data-sel]')].map(x => +x.dataset.day)")
  c.that(sel == [a, mid, z], f"the three days are selected ({sel})")
  c.that(b.js("document.querySelectorAll('dialog[open] td[aria-selected="
              "\"true\"]').length") == 3, "and say so to a screen reader")
  vals = b.js("[...document.querySelectorAll('dialog[open] .f-tr-times "
              "input')].map(x => x.value)")
  c.that(vals[1] == "00:00" and vals[3] == "24:00",
         f"From is the first day's 00:00, To the last day's 24:00 ({vals})")
  b.shot(shots / "timerange2-open-1440-dark.png")
  before = b.js("location.href")
  b.js("document.querySelector('dialog[open] .f-tr-apply').click()")
  _left(b, before)
  c.that(_q(b, "from") == _iso(a), f"from is the first day's midnight "
                                   f"({_q(b, 'from')} {_iso(a)})")
  c.that(_q(b, "to") == _iso(z + 86400) or abs(
      _parse(_q(b, "to")) - (z + 86400)) <= 3600,
         f"to is the last day's end ({_q(b, 'to')})")
  words = b.js(WORDS)
  c.that(" to " in words and "00:00" in words,
         f"the period in words ({words!r})")
  c.that(not b.js("document.querySelector('.f-tr-step[data-step=forward]')"
                  ".disabled") and not b.js(
                      "document.querySelector('.f-tr-now').hidden"),
         "a period that ended: Later and Now are there")
  c.that(b.js("document.querySelector('#logs-live').disabled"),
         "Logs: Live is off for a period that ended")
  c.no_errors(b, "timerange: mouse")
  return a, z

def _parse(text):
  return int(datetime.datetime.strptime(
      text, "%Y-%m-%dT%H:%M:%SZ").replace(
          tzinfo=datetime.timezone.utc).timestamp())

def keyboard_checks(b, c, url):
  """The calendar by keyboard; the focus kept and given back."""
  _page(b, url, "/settings/logs?from=now-24h")
  b.own_focus()
  b.js(f"{TRIGGER}.focus()")
  b.key("Enter")
  b.wait(OPEN, "Enter on the trigger to open the dialog")
  b.js("document.querySelector('dialog[open] button[data-day]"
       "[tabindex=\"0\"]').focus()")
  start = b.js("+document.activeElement.dataset.day")
  month = b.js("document.querySelector('dialog[open] .f-tr-month')"
               ".textContent")
  b.key("PageUp")
  b.pump(0.2)
  other = b.js("document.querySelector('dialog[open] .f-tr-month')"
               ".textContent")
  c.that(other != month, f"Page Up: the month before ({month} -> {other})")
  c.that(b.js("!!document.activeElement.dataset.day"),
         "the focus stays on a day")
  b.key("PageDown")
  b.pump(0.2)
  c.that(b.js("document.querySelector('dialog[open] .f-tr-month')"
              ".textContent") == month, "Page Down: back")
  c.that(b.js("+document.activeElement.dataset.day") == start,
         "on the same day")
  for _ in range(3):
    b.key("ArrowLeft")
  first = b.js("+document.activeElement.dataset.day")
  c.that(abs(start - first - 3 * 86400) <= 3600,
         "three arrows left: three days back")
  b.key("ArrowUp")
  up = b.js("+document.activeElement.dataset.day")
  c.that(abs(first - up - 7 * 86400) <= 3600, "an arrow up: a week back")
  b.key("ArrowDown")
  b.key("Enter")
  b.pump(0.2)
  b.key("ArrowRight")
  b.key("ArrowRight")
  b.pump(0.2)
  c.that(b.js("document.querySelectorAll('dialog[open] button"
              "[data-preview]').length") >= 1,
         "moving after the first day previews the range")
  b.key("Enter")
  b.pump(0.2)
  sel = b.js("[...document.querySelectorAll('dialog[open] button"
             "[data-sel]')].map(x => +x.dataset.day)")
  c.that(len(sel) == 3 and sel[0] == first,
         f"Enter, two right, Enter: three days ({len(sel)})")
  # Tab stays in the dialog.
  inside = True
  for _ in range(40):
    b.key("Tab")
    inside = inside and b.js("document.activeElement.closest('dialog"
                             "[open]') !== null")
  c.that(inside, "Tab goes round inside the dialog")
  b.key("Escape")
  b.wait("!(" + OPEN + ")", "Escape to close the dialog")
  c.that(b.js("document.activeElement === " + TRIGGER),
         "the focus is back on the trigger")
  c.that(_q(b, "from") == "now-24h", "Escape changed nothing")
  c.no_errors(b, "timerange: keyboard")

def _fields(b, fd, ft, td, tt):
  b.js("(() => { const i = [...document.querySelectorAll('dialog[open] "
       f".f-tr-times input')]; const v = [{fd!r}, {ft!r}, {td!r}, {tt!r}];"
       " i.forEach((x, n) => { x.value = v[n]; x.dispatchEvent(new Event("
       "'input', {bubbles: true})); }); })()")

def _apply_says(b):
  b.js("document.querySelector('dialog[open] .f-tr-apply').click()")
  b.pump(0.2)
  return b.js("(document.querySelector('dialog[open] .f-tr-abs .f-tr-msg')"
              " || {}).textContent || ''")

def times_checks(b, c, url):
  """From and To, judged where they are typed."""
  _page(b, url, "/settings/logs")
  _open(b)
  today = b.js("document.querySelector('dialog[open] .f-tr-times input')"
               ".value")
  y, m, d = (int(x) for x in today.split("-"))
  tomorrow = (datetime.date(y, m, d) + datetime.timedelta(days=1)).isoformat()
  yesterday = (datetime.date(y, m, d) -
               datetime.timedelta(days=1)).isoformat()
  cases = [
      ((yesterday, "12:00", yesterday, "10:00"), "From must be before To"),
      ((yesterday, "12:00", tomorrow, "10:00"), "in the future"),
      ((yesterday, "25:00", today, "10:00"), "not a time of day"),
      ((f"{y}-02-30", "10:00", today, "00:00"), "not a day there is"),
      ((yesterday, "10.00", today, "00:00"), "HH:MM"),
      (("yesterday", "10:00", today, "00:00"), "YYYY-MM-DD"),
  ]
  for values, want in cases:
    _fields(b, *values)
    said = _apply_says(b)
    c.that(want in said and b.js(OPEN),
           f"{values}: refused, saying {want!r} ({said!r})")
    c.that(b.js("!!document.querySelector('dialog[open] .f-tr-times "
                "input[aria-invalid=\"true\"]')"),
           f"{values}: a field is marked invalid")
  before = b.js("location.href")
  _fields(b, yesterday, "10:00", yesterday, "14:30")
  b.js("document.querySelector('dialog[open] .f-tr-apply').click()")
  _left(b, before)
  frm, to = _q(b, "from"), _q(b, "to")
  c.that(_parse(to) - _parse(frm) == 4 * 3600 + 1800,
         f"10:00 to 14:30 is four and a half hours ({frm} {to})")
  words = b.js(WORDS)
  c.that(words.endswith("10:00 to 14:30"), f"in words ({words!r})")
  c.no_errors(b, "timerange: times")

def oldest_checks(b, c, url):
  """Days before what the page keeps are greyed out."""
  _page(b, url, "/settings/logs")
  oldest = b.js("+document.querySelector('[data-timerange]').dataset"
                ".oldest")
  c.that(oldest > 0, f"Logs: the journal's retention is known ({oldest})")
  _open(b)
  for _ in range(3):
    b.js("(() => { const p = document.querySelector('dialog[open] "
         ".f-tr-month-btn'); if (!p.disabled) p.click(); })()")
  grey = b.js("[...document.querySelectorAll('dialog[open] button"
              "[data-day][aria-disabled=\"true\"]')].map(x => +x.dataset.day)")
  c.that(grey and all(x + 86400 <= oldest for x in grey),
         f"Logs: the days before the journal's oldest are greyed out "
         f"({len(grey)})")
  c.that(b.js("document.querySelector('dialog[open] .f-tr-note')"
              ".textContent").startswith("The journal keeps"),
         "and the dialog says why")
  b.key("Escape")
  _page(b, url, "/traffic/drops")
  _open(b)
  now_days = b.js("[...document.querySelectorAll('dialog[open] button"
                  "[data-day]')].filter(x => +x.dataset.day > Date.now() / "
                  "1000).map(x => x.getAttribute('aria-disabled'))")
  c.that(all(x == "true" for x in now_days),
         "days after today are greyed out")
  c.that(b.js("document.querySelector('dialog[open] [aria-current="
              "\"date\"]') !== null"), "today is marked")
  b.key("Escape")
  c.no_errors(b, "timerange: oldest")

def url_checks(b, c, url):
  """Old links, new links, a reload, an address the box cannot read."""
  for path, words in (("/settings/logs?range=24h", "Last 24 hours"),
                      ("/traffic/drops?range=6h", "Last 6 hours"),
                      ("/?range=7d", "Last 7 days"),
                      ("/traffic/drops?from=now-2h&to=now", "Last 2 hours")):
    _page(b, url, path)
    c.that(b.js(WORDS) == words, f"{path}: {words} ({b.js(WORDS)!r})")
  p = b.js("fetch('/api/plot?which=drops&range=6h').then(r => r.json())")
  c.that(p["range"] == "6h" and p["until"] - p["since"] == 6 * 3600,
         "an old range= plot link is the same period")
  frm = _iso(int(time.time()) - 7200)
  to = _iso(int(time.time()) - 3600)
  _page(b, url, f"/settings/logs?from={frm}&to={to}")
  w1 = b.js(WORDS)
  b.goto(b.js("location.href"))
  b.wait("document.documentElement.dataset.timerangeReady === 'true'",
         "the picker after a reload")
  c.that(b.js(WORDS) == w1 and _q(b, "from") == frm,
         f"a reload keeps the period ({w1!r})")
  _page(b, url, "/settings/logs?from=soon")
  c.that(b.js(WORDS) == "Last 1 hour" and b.js(
      f"{TRIGGER}.dataset.state") == "warn",
         "an address the box cannot read: the default, marked")
  c.that("not used" in b.js(f"{TRIGGER}.title"),
         "and the trigger's tip says why")
  c.no_errors(b, "timerange: urls")

def step_checks(b, c, url):
  """Back by the period's length, forward, and Now."""
  _page(b, url, "/settings/logs?from=now-1h&to=now")
  since = b.js("+document.querySelector('[data-timerange]').dataset.since")
  before = b.js("location.href")
  b.js("document.querySelector('.f-tr-step[data-step=back]').click()")
  _left(b, before)
  frm, to = _parse(_q(b, "from")), _parse(_q(b, "to"))
  c.that(to - frm == 3600 and abs(to - since) <= 5,
         f"back: the hour before ({_q(b, 'from')} to {_q(b, 'to')})")
  before = b.js("location.href")
  b.js("document.querySelector('.f-tr-step[data-step=back]').click()")
  _left(b, before)
  c.that(_parse(_q(b, "to")) == frm, "back again: the hour before that")
  before = b.js("location.href")
  b.js("document.querySelector('.f-tr-step[data-step=forward]').click()")
  _left(b, before)
  c.that(_parse(_q(b, "from")) == frm, "forward: the hour after")
  before = b.js("location.href")
  b.js("document.querySelector('.f-tr-step[data-step=forward]').click()")
  _left(b, before)
  c.that(_q(b, "from") == "now-1h" and _q(b, "to") == "now",
         "forward into now: live again")
  b.js("document.querySelector('.f-tr-step[data-step=back]').click()")
  b.wait("location.search.indexOf('Z') >= 0 && document.readyState === "
         "'complete' && !!document.querySelector('.f-tr-now')", "back")
  b.pump(0.5)
  before = b.js("location.href")
  b.js("document.querySelector('.f-tr-now').click()")
  _left(b, before)
  c.that(_q(b, "from") == "now-1h", "Now: the last hour, live")
  c.no_errors(b, "timerange: step")

def logs_checks(b, c, url, args):
  """The Logs page lists only the lines of the period."""
  token = f"timerange-check-{int(time.time())}"
  _box(args, f"echo 'info: {token}' >> /var/log/f/fd.log")
  _page(b, url, "/settings/logs?from=now-1h&unit=fd")
  b.wait(f"document.querySelector('#logs-rows').textContent.indexOf("
         f"{token!r}) >= 0", "the marked line", 15)
  ts = b.js(f"[...document.querySelectorAll('#logs-rows tr')].filter(r => "
            f"r.textContent.indexOf({token!r}) >= 0).map(r => "
            "+r.querySelector('time').dataset.ts)[0]")
  c.that(ts > 0, f"the line has its time ({ts})")
  _page(b, url, f"/settings/logs?unit=fd&from={_iso(ts - 1)}"
        f"&to={_iso(ts + 2)}")
  shown = b.js("[...document.querySelectorAll('#logs-rows tr time')]"
               ".map(t => +t.dataset.ts)")
  c.that(shown and all(ts - 1 <= x <= ts + 2 for x in shown),
         f"a period around it: only lines of it ({len(shown)})")
  c.that(token in b.js("document.querySelector('#logs-rows').textContent"),
         "and the marked line among them")
  _page(b, url, f"/settings/logs?unit=fd&from={_iso(ts - 7200)}"
        f"&to={_iso(ts - 3600)}")
  c.that(token not in b.js("document.querySelector('#logs-rows')"
                           ".textContent"),
         "a period before it: not the marked line")
  href = b.js("document.querySelector('#logs-export-text').href")
  c.that("from=" in href and "to=" in href,
         "the export carries the period")
  c.no_errors(b, "timerange: logs")

def drops_checks(b, c, url):
  """The Drops plot spans the period; its rows are of it."""
  frm = int(time.time()) - 1800
  to = frm + 600
  _page(b, url, f"/traffic/drops?from={_iso(frm)}&to={_iso(to)}")
  p = b.js("fetch('/api/plot?which=drops' + location.search.replace('?', "
           "'&')).then(r => r.json())")
  c.that(p["since"] == frm and p["until"] == to and not p["live"],
         f"the plot is asked for the period ({p['since']}, {p['until']})")
  c.that(p["t"] and p["t"][-1] <= to and p["t"][0] >= frm - 60,
         f"its points are of the period ({p['t'][:1]} .. {p['t'][-1:]})")
  b.wait("!!document.querySelector('#drops-plot .u-wrap')", "the plot")
  # Half a minute that ended twenty seconds ago, while the box's
  # traffic ran (the console holds a few minutes of drops at most): its
  # drops, and only its.
  until = int(time.time()) - 20
  since = until - 30
  _page(b, url, f"/traffic/drops?from={_iso(since)}&to={_iso(until)}")
  b.wait("!!document.querySelector('#drops-rows tr[data-row]')",
         "the rows of the half minute", 10)
  got = b.js("[...document.querySelectorAll('#drops-rows tr[data-row] "
             "time[data-ms]')].map(t => [+t.dataset.ms, t.textContent])")
  inside = [ms for ms, _ in got if since * 1000 <= ms <= until * 1000 + 999]
  c.that(got and len(inside) == len(got),
         f"Drops: the rows are of the period chosen ({len(got)} rows)")
  # Written in the browser's zone, to the millisecond, as the status
  # bar's clock is.
  want = b.js(f"(() => {{ const d = new Date({got[0][0] if got else 0}); "
              "const two = n => String(n).padStart(2, '0'); return "
              "two(d.getHours()) + ':' + two(d.getMinutes()) + ':' + "
              "two(d.getSeconds()) + '.' + String(d.getMilliseconds())"
              ".padStart(3, '0'); })()")
  c.that(got and got[0][1] == want,
         f"Drops: a row's time is the browser's ({got[:1]}, {want})")
  _page(b, url, f"/traffic/drops?from={_iso(frm - 86400 * 3)}"
        f"&to={_iso(frm - 86400 * 3 + 60)}")
  b.wait("document.readyState === 'complete'", "the page")
  b.pump(1.5)
  c.that(b.js("document.querySelectorAll('#drops-rows tr[data-row]')"
              ".length") == 0, "a minute three days ago: no drop listed")
  c.no_errors(b, "timerange: drops")

def overview_checks(b, c, url):
  """The Overview's plot follows the period."""
  _page(b, url, "/?from=now-6h")
  c.that(b.js(WORDS) == "Last 6 hours", "Overview: the period in words")
  p = b.js("fetch('/api/plot?which=throughput' + location.search.replace("
           "'?', '&')).then(r => r.json())")
  c.that(p["until"] - p["since"] == 6 * 3600 and p["live"],
         "Overview: the plot is of the last six hours")
  c.no_errors(b, "timerange: overview")

def phone_checks(b, c, url, shots):
  """390 px: a sheet from the bottom with big targets."""
  b.size(*E.PHONE)
  try:
    for path in ("/settings/logs", "/traffic/drops", "/"):
      _page(b, url, path)
      problems = b.js(E.LAYOUT_AUDIT)
      c.that(not problems, f"{path} at 390: the layout holds "
                           f"({problems[:3]})")
    _page(b, url, "/settings/logs")
    trig = b.js(f"(() => {{ const r = {TRIGGER}.getBoundingClientRect(); "
                "return [r.left, r.right, r.height]; })()")
    c.that(trig[0] >= 0 and trig[1] <= 390 and trig[2] >= 40,
           f"the trigger fits and a finger can hit it ({trig})")
    _open(b)
    box = b.js("(() => { const r = document.querySelector('dialog[open]')"
               ".getBoundingClientRect(); return [r.left, r.right, r.bottom,"
               " window.innerWidth, window.innerHeight]; })()")
    c.that(abs(box[0]) <= 1 and abs(box[1] - box[3]) <= 1 and
           abs(box[2] - box[4]) <= 1,
           f"the dialog is a sheet the screen's width, at its bottom "
           f"({box})")
    small = b.js("[...document.querySelectorAll('dialog[open] button, "
                 "dialog[open] input')].filter(x => x.offsetParent && "
                 "x.getBoundingClientRect().height < 40).map(x => "
                 "x.className + ':' + x.textContent).slice(0, 5)")
    c.that(not small, f"every target is 40 px high or more ({small})")
    wide = b.js("document.querySelector('dialog[open]').scrollWidth <= "
                "document.querySelector('dialog[open]').clientWidth + 1")
    c.that(wide, "nothing in the sheet scrolls sideways")
    b.key("Escape")
  finally:
    b.size(*E.DESKTOP)
  c.no_errors(b, "timerange: phone")

def shots_of(b, c, url, shots, mouse_days):
  """The closed trigger, the open dialog with a range of days, the
  phone sheet; dark and light."""
  a, z = mouse_days
  for theme in ("dark", "light"):
    E._set_pref(b, url, "theme", theme)  # pylint: disable=protected-access
    _page(b, url, "/settings/logs?from=now-1h")
    b.shot(shots / f"timerange2-closed-1440-{theme}.png")
    _page(b, url, f"/settings/logs?from={_iso(a)}&to={_iso(z + 86400)}")
    _open(b)
    b.js("document.querySelector('dialog[open] .f-tr-relin').blur()")
    b.shot(shots / f"timerange2-open-1440-{theme}.png")
    problems = b.js(E.LAYOUT_AUDIT)
    c.that(not problems,
           f"the page under the open dialog holds ({theme}: {problems[:3]})")
    b.key("Escape")
    _page(b, url, "/traffic/drops?from=now-6h")
    b.shot(shots / f"timerange2-drops-1440-{theme}.png")
    b.size(*E.PHONE)
    try:
      _page(b, url, "/settings/logs?from=now-24h")
      b.shot(shots / f"timerange2-closed-390-{theme}.png")
      _open(b)
      b.shot(shots / f"timerange2-sheet-390-{theme}.png")
      b.key("Escape")
    finally:
      b.size(*E.DESKTOP)
  E._set_pref(b, url, "theme", "dark")  # pylint: disable=protected-access

def run(c, args, url, password, e2e):
  """Every check above."""
  global E  # pylint: disable=global-statement
  E = e2e
  if not args.box:
    c.that(False, "--only timerange needs --box")
    return
  _box(args, "[ -e /usr/bin/journalctl.real ] || "
             "mv /usr/bin/journalctl /usr/bin/journalctl.real || true")
  subprocess.run(["docker", "cp", str(FAKE_JOURNALCTL),
                  f"{args.box}:/usr/bin/journalctl"], check=True)
  _box(args, "chmod 755 /usr/bin/journalctl")
  b = E.Browser(args.chromium)
  try:
    b.size(*E.DESKTOP)
    b.own_focus()
    E._login_as(b, url, args.user, password)  # pylint: disable=W0212
    steps = [("closed", lambda: closed_checks(b, c, url)),
             ("zone", lambda: zone_checks(b, c, url)),
             ("presets", lambda: preset_checks(b, c, url)),
             ("relative", lambda: relative_checks(b, c, url)),
             ("keyboard", lambda: keyboard_checks(b, c, url)),
             ("times", lambda: times_checks(b, c, url)),
             ("oldest", lambda: oldest_checks(b, c, url)),
             ("urls", lambda: url_checks(b, c, url)),
             ("step", lambda: step_checks(b, c, url)),
             ("logs", lambda: logs_checks(b, c, url, args)),
             ("drops", lambda: drops_checks(b, c, url)),
             ("overview", lambda: overview_checks(b, c, url)),
             ("phone", lambda: phone_checks(b, c, url, args.shots))]
    print("timerange: mouse")
    days = mouse_checks(b, c, url, args.shots)
    for name, step in steps:
      print(f"timerange: {name}")
      step()
    print("timerange: screenshots")
    shots_of(b, c, url, args.shots, days)
    c.no_errors(b, "timerange")
  finally:
    b.close()
    _box(args, "[ -e /usr/bin/journalctl.real ] && "
               "mv /usr/bin/journalctl.real /usr/bin/journalctl || true")
