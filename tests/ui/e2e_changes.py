"""Browser checks of the Changes area (/changes): `console_e2e.py --only
changes`.

It needs the dev box at its base state (`devbox.py dev`, which puts it
back there) and four accounts on it: `--user`
an admin, `--policy-user` an operator whose candidate the run makes,
`--other-user` a second operator whose change waits while the first's
candidate does, and `--viewer-user`. `--box` is the box's container: the
run sets the box's change rules with einheit-f there, reads what f-confd
and fd wrote, puts a features file in and takes it out again, and gives
the box git and f-history for the history's commits.

  mixed     a candidate of the policy (a file and the test it breaks)
            and of system.yaml (routes, DNS, NTP, a log collector):
            each part a group with its own diff, DNS in words, the
            failing test under the line that breaks it, the validator's
            warning under its key; a group discarded; refused before
            every group is ticked viewed (review), without a comment
            (comment), without an override and its reason (tests), and
            with a window the rules do not allow; applied
  watch     the bar on another page with the countdown and the buttons,
            the area's own strip on Live with the bar's buttons gone,
            each group's health; confirmed from the bar on another page;
            the box holds it; history shows it and f-history's commit
  revert    a change reverted now from Live, and the box as before
  expiry    a change left to its window: expired, the box as before
  other     another operator's change: the bar names them, your Apply
            waits, the base says after it; confirmed by you with a
            dialog that names them; your policy candidate is then
            rebased; a viewer meanwhile sees it and may do nothing
  restore   a version of the history put back into the candidates
  urls      the pages the area replaced send you to it
  phone     390 px: the list, a group's diff with Back, Apply in the
            footer that opens
  look      both themes and both densities, measured
  features  policy-edit off: no policy group, the rest stays
  shots     the mock's scenes, real: pending, pending-wan, apply, watch,
            history and other, at 1440 and 390, dark and light, as
            real-<scene>-<w>-<theme>.png beside the mock's
"""

import pathlib
import re
import subprocess
import time

# The console_e2e module, handed in by run(): its browser, its checks and
# its helpers.
E = None

MOCK = pathlib.Path.home() / ".local" / "state" / "f-changes-mock" / "shots"
REAL = pathlib.Path.home() / ".local" / "state" / "f-changes"

RULES = {"review": "on", "comment": "on", "tests": "override-reason",
         "confirm-min": "2", "confirm-max": "30", "confirm-default": "5"}

# What the operator's candidate does to the dev box's policy: a table of
# admins, SSH from the uplink only from them, 8080 no more. The policy's
# test that SSH from the uplink reaches the box then fails.
ADMINS = """
# Who may reach the box's SSH from the uplink.
table admins {
  kind = cidr4
  max = 256
  source = "/etc/f/tables/admins.txt"
  writable = true
}
"""
SSH_OLD = "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
SSH_NEW = ("allow if pkt.proto == tcp and pkt.dst_port == 22 and "
           "pkt.src_ip in admins\n")
WEB_OLD = "allow if pkt.proto == tcp and pkt.dst_port == 8080\n"

SYSTEM_OPS = [
    {"op": "route", "to": "172.16.0.0/16", "via": "10.9.0.254",
     "metric": "100"},
    {"op": "dns", "zone": "lan", "upstreams": "9.9.9.9 1.1.1.1"},
    {"op": "ntp", "zone": "lan", "upstreams": "pool.ntp.org",
     "serve": "true"},
    {"op": "log_remote", "host": "192.0.2.5", "port": "514",
     "protocol": "udp"},
]


def secret(path):
  """A password file's content."""
  return pathlib.Path(path).read_text(encoding="utf-8").strip()


def box(args, *argv, check=False):
  """A command in the dev box."""
  # pylint: disable-next=protected-access
  return E._box(args.box, *argv, check=check)


def login(b, url, user, password):
  """Log in as `user`."""
  # pylint: disable-next=protected-access
  E._login_as(b, url, user, password)


def post(b, path, body):
  """POST JSON as the page does: [status, reply text]."""
  # pylint: disable-next=protected-access
  return E._post(b, path, body)


def live_policy(args):
  """The policy file as it is on the box."""
  return box(args, "cat", "/etc/f/rules.fw", check=True)[1]


def system_yaml(args):
  """system.yaml as it is on the box."""
  return box(args, "cat", "/etc/f/system.yaml", check=True)[1]


def save_policy(b, c, text, what):
  """Put `text` in the caller's policy candidate, as the editor does."""
  got = post(b, "/policy/editor/save", {"text": text})
  c.that(got[0] == 200, f"{what}: the policy candidate took it ({got})")


def edit_system(b, c, op, what):
  """One edit of the caller's system candidate, as a page's form does."""
  got = post(b, "/network/edit", op)
  c.that(got[0] == 200 and '"ok":true' in got[1],
         f"{what}: {op['op']} in the network candidate ({got[1][:160]})")


def clean(b, c, url, args, who):
  """No candidate for the signed-in user."""
  post(b, "/changes/discard", {"group": ""})
  # pylint: disable-next=protected-access
  E._forget(b, "/changes/discard")
  b.goto(url + "/changes/pending")
  c.that(b.js("document.querySelectorAll('.chg-li').length") == 0,
         f"{who} starts with no candidate")


def end_live(b, url):
  """Revert whatever change is live, so the run starts from what runs."""
  b.goto(url + "/changes/live")
  if b.js("location.pathname").startswith("/changes/live"):
    post(b, "/changes/revert", {})
    # pylint: disable-next=protected-access
    E._forget(b, "/changes/revert")


def set_rules(args, rules):
  """The box's change rules, with einheit-f in the box."""
  for k, v in rules.items():
    box(args, "einheit-f", "set", "change-rule", k, v, check=True)


def groups(b):
  """The ids of the groups of the list."""
  return b.js("Array.from(document.querySelectorAll('.chg-li'))"
              ".map(a => a.dataset.pick)")


def strip(b, key):
  """One check of the strip: [state, value]."""
  return b.js("(e => e ? [e.dataset.state, e.querySelector('.chg-long')"
              ".textContent] : null)(document.querySelector("
              f"'[data-check=\"{key}\"]'))")


def shoot(b, scene, width, theme):
  """A screenshot of the area as the mock's scene, for the comparison."""
  b.js(f"document.documentElement.dataset.theme = '{theme}'")
  b.pump(0.4)
  path = REAL / f"real-{scene}-{width}-{theme}.png"
  b.shot(path)
  return path


def shots_of(b, url, scene, path, before=None):
  """A scene in both widths and both themes."""
  for w, h in ((1440, 900), (390, 844)):
    b.size(w, h)
    b.goto(url + path)
    b.wait("document.documentElement.dataset.consoleReady === 'true'",
           f"{scene} at {w}")
    if before:
      before(w)
    b.pump(0.8)
    for theme in ("dark", "light"):
      shoot(b, scene, w, theme)
  b.js("document.documentElement.dataset.theme = 'dark'")
  b.size(1440, 900)


def fill_apply(b, url):
  """The apply's sheet open and filled in, as the mock shows it."""
  # pylint: disable-next=protected-access
  E._changes_open_apply(b, url)
  b.js("(o => o && !o.checked && o.click())(document.querySelector("
       "'[data-chg-override]'))")
  b.js("(r => r && (r.value = 'the test still uses 192.0.2.10'))("
       "document.querySelector('#chg-apply-fields input[name=reason]'))")
  b.js("document.querySelector('#chg-apply-fields input[name=comment]')"
       ".value = 'Admins only on SSH'")


def stage_mixed(b, c, url, args):
  """The scenario's candidate: the policy and four parts of system.yaml."""
  policy = live_policy(args)
  c.that(SSH_OLD in policy and WEB_OLD in policy,
         "the dev box's policy is the one the scenario edits")
  text = policy.replace("  writable = true\n}\n", "  writable = true\n}\n" +
                        ADMINS, 1)
  text = text.replace(SSH_OLD, SSH_NEW, 1).replace(WEB_OLD, "", 1)
  save_policy(b, c, text, "mixed")
  for op in SYSTEM_OPS:
    edit_system(b, c, op, "mixed")


def stage_phone(b, c, args):
  """A candidate for the phone: a policy line and a resolver, on what
  runs after the scenario's changes."""
  policy = live_policy(args)
  save_policy(b, c, policy.replace(
      "allow if pkt.proto == icmp\ncount wan_dropped",
      "allow if pkt.proto == tcp and pkt.dst_port == 8447\n"
      "allow if pkt.proto == icmp\ncount wan_dropped", 1), "phone")
  edit_system(b, c, {"op": "dns", "zone": "lan",
                     "upstreams": "9.9.9.9 1.1.1.1 9.9.9.11"}, "phone")


def mixed_checks(b, c, url, args):
  """A candidate of both documents, read group by group and applied."""
  stage_mixed(b, c, url, args)
  b.goto(url + "/changes/pending")
  ids = groups(b)
  for want in ("fw-rules", "sys-routes", "sys-dns", "sys-ntp",
               "sys-logging"):
    c.that(want in ids, f"mixed: {want} is a group of the list ({ids})")
  order = [ids.index(i) if i in ids else -1
           for i in ("fw-rules", "sys-routes", "sys-dns")]
  c.that(-1 not in order and order == sorted(order),
         "mixed: the policy first, then the network, then the services")
  # The group with something to say is the one shown first.
  c.that(b.js("document.querySelector('#chg').dataset.pick") == "fw-rules",
         "mixed: the policy's file, whose test fails, is shown first")
  c.that(b.js("document.querySelector('[data-detail=\"fw-rules\"]')"
              ".dataset.mode") == "split",
         "mixed: FWL opens side by side")
  c.that(b.js("document.querySelector('[data-detail=\"sys-dns\"]')"
              ".dataset.mode") == "sem", "mixed: YAML opens in words")
  sem = b.js("document.querySelector('[data-detail=\"sys-dns\"] "
             ".chg-view[data-v=\"sem\"]').textContent")
  c.that("lan: upstream" in sem and "1.1.1.1" in sem,
         f"mixed: DNS in words says the upstreams ({sem.strip()[:120]!r})")
  # The checks, one strip, each also on its line.
  tests = strip(b, "tests")
  c.that(tests and tests[0] == "bad" and "/" in tests[1],
         f"mixed: Tests says one fails ({tests})")
  system = strip(b, "system")
  c.that(system and system[0] == "warn",
         f"mixed: System has the validator's warning ({system})")
  under = b.js(
      "(function () { var a = document.querySelector('[data-detail="
      "\"fw-rules\"] .chg-view[data-v=\"inline\"] .chg-anno');"
      " if (!a) return null; var r = a.previousElementSibling;"
      " return [a.textContent, r.dataset.kind, r.textContent]; })()")
  c.that(under is not None and "ssh-from-uplink" in under[0] and
         under[1] == "add" and "admins" in under[2],
         "mixed: the failing test is under the line that breaks it, the "
         f"one the change put in ({under})")
  c.that(b.js("Array.from(document.querySelectorAll('[data-detail="
              "\"sys-logging\"] .chg-anno')).some(a => /SC072|UDP|udp/"
              ".test(a.textContent))"),
         "mixed: the validator's warning is under the log collector")
  # Nothing is applied before every group was read.
  got = post(b, "/changes/apply", {"minutes": "5", "comment": "too early"})
  c.that(got[0] != 200 and "review" in got[1],
         f"mixed: refused before every group is viewed ({got[1][:200]})")
  # pylint: disable-next=protected-access
  E._forget(b, "/changes/apply")
  # A group goes back to what runs: rsyslog is not in the dev box.
  b.goto(url + "/changes/pending/sys-logging")
  c.that(not b.js("document.querySelector('[data-detail=\"sys-logging\"]')"
                  ".hidden"), "mixed: a group has an address of its own")
  b.js("document.querySelector('[data-detail=\"sys-logging\"] "
       ".chg-discard').click()")
  # pylint: disable-next=protected-access
  facts = E._dialog(b, c, "discard a group")
  c.that("not touched" in facts["effect"],
         "mixed: discarding a group says what it leaves alone")
  # pylint: disable-next=protected-access
  E._dialog_press(b)
  # The whole of the new page: a list still being parsed has neither
  # the group that went nor yet all of the ones that stay.
  b.wait("location.pathname === '/changes/pending' && "
         "document.readyState === 'complete' && "
         "!document.querySelector('[data-pick=\"sys-logging\"]')",
         "the group to be gone")
  c.that("sys-dns" in groups(b),
         f"mixed: the other groups stay ({groups(b)})")
  # Read, group by group.
  # pylint: disable-next=protected-access
  E._changes_view_all(b, c, url, "mixed")
  b.goto(url + "/changes/pending")
  n = b.js("document.querySelector('[data-chg-viewed-n]').textContent")
  c.that(n == f"{len(groups(b))}/{len(groups(b))}",
         f"mixed: every group ticked viewed ({n})")
  return n


def apply_checks(b, c, url, args):
  """The apply's sheet: what the rules ask, refused until it is said."""
  # pylint: disable-next=protected-access
  E._changes_open_apply(b, url)
  windows = b.js("Array.from(document.querySelectorAll("
                 "'#chg-apply-fields select[name=minutes] option'))"
                 ".map(o => +o.value)")
  c.that(windows and min(windows) >= 2 and max(windows) <= 30,
         f"apply: only the windows the rules allow are offered ({windows})")
  c.that(b.js("document.querySelector('#chg-rule-review').dataset.state")
         == "good", "apply: the sheet says every group was viewed")
  c.has(b, "[data-chg-override]", "apply: the failing test can be "
        "overridden (tests: override-reason)")
  c.that(b.js("document.querySelector('[data-chg-reason]').hidden"),
         "apply: the reason is asked once the override is ticked")
  # A comment, no override: refused by the tests.
  b.js("document.querySelector('#chg-apply-fields input[name=comment]')"
       ".value = 'Admins only on SSH'")
  b.js("document.querySelector('#chg-apply').click()")
  # pylint: disable-next=protected-access
  b.wait(f"!{E.CHG_ERROR}.hidden", "the refusal without an override", 30)
  said = b.js(f"{E.CHG_ERROR}.textContent")
  c.that("tests" in said, f"apply: refused without the override ({said})")
  # The override and its reason, no comment: refused by `comment`.
  b.js(f"{E.CHG_ERROR}.hidden = true")
  b.js("document.querySelector('[data-chg-override]').click()")
  b.js("document.querySelector('#chg-apply-fields input[name=reason]')"
       ".value = 'the test still uses 192.0.2.10'")
  b.js("document.querySelector('#chg-apply-fields input[name=comment]')"
       ".value = ''")
  b.js("document.querySelector('#chg-apply').click()")
  b.wait(f"!{E.CHG_ERROR}.hidden", "the refusal without a comment", 30)
  said = b.js(f"{E.CHG_ERROR}.textContent")
  c.that("comment" in said, f"apply: refused without a comment ({said})")
  # pylint: disable-next=protected-access
  E._forget(b, "/changes/apply")
  # A window the rules do not allow, sent by hand.
  got = post(b, "/changes/apply",
             {"minutes": "60", "comment": "x", "override_tests": "yes",
              "reason": "y"})
  c.that(got[0] != 200 and "confirm" in got[1],
         f"apply: a window of 60 min is refused ({got[1][:200]})")
  E._forget(b, "/changes/apply")  # pylint: disable=protected-access
  # The override and its reason: applied.
  # pylint: disable-next=protected-access
  state = E._changes_apply(b, c, url, 5, comment="Admins only on SSH",
                           reason="the test still uses 192.0.2.10",
                           what="mixed")
  c.that(state.get("live", 0) > 0 and state.get("system") and
         state.get("policy_id"),
         f"apply: one change with both parts is live ({state})")
  return state


def watch_checks(b, c, url, args, state):
  """The change that waits: the bar everywhere, the strip on Live."""
  n = state["live"]
  b.goto(url + "/traffic/drops")
  bar = b.js("(p => p && !p.hidden ? p.textContent : '')("
             "document.querySelector('.c-pending'))")
  c.that(f"#{n} by you" in bar and "UNCONFIRMED" in bar,
         f"watch: the bar on another page says whose change waits ({bar!r})")
  c.that(re.search(r"\d+:\d\d", bar) is not None,
         "watch: the bar leads with the countdown")
  c.that(b.js("Array.from(document.querySelectorAll('.c-pending-actions "
              "button')).filter(x => x.offsetParent).map(x => "
              "x.textContent.trim())") == ["Confirm", "Revert now"],
         "watch: Confirm and Revert now on the bar; no Extend for a change "
         "f-confd holds a part of")
  badge = b.js("(e => e ? [e.textContent, e.dataset.state] : null)("
               "document.querySelector('.c-rail-badge'))")
  c.that(badge and re.match(r"\d+:\d\d", badge[0]) and badge[1] == "warn",
         f"watch: Changes in the rail counts down ({badge})")
  first = b.js("document.querySelector('.c-pending-clock b').textContent")
  b.pump(2.5)
  c.that(b.js("document.querySelector('.c-pending-clock b').textContent")
         != first, "watch: the countdown runs")
  b.goto(url + "/changes/live")
  c.that(b.js("getComputedStyle(document.querySelector("
              "'.c-pending-actions')).display") == "none",
         "watch: on Live the bar drops its buttons")
  c.has(b, "#chg-confirm", "watch: the area's strip has Confirm")
  c.has(b, "#chg-no-extend", "watch: and says why there is no Extend")
  dots = b.js("Array.from(document.querySelectorAll('.chg-hdot'))"
              ".map(d => d.dataset.state)")
  c.that(len(dots) >= 4 and all(d in ("good", "warn", "info", "bad")
                                for d in dots),
         f"watch: each group has a health mark ({dots})")
  c.that(b.js("document.querySelector('[data-detail=\"fw-rules\"] "
              ".chg-dhealth') !== null"),
         "watch: a group says what the box measured since the apply")
  # Confirmed from the bar, on another page.
  b.goto(url + "/network/interfaces")
  b.js("Array.from(document.querySelectorAll('.c-pending-actions button'))"
       ".find(x => x.textContent.trim() === 'Confirm').click()")
  b.wait(f"location.pathname === '/changes/history/{n}'",
         "the confirm from the bar to land on its history", 60)
  c.that(b.js("document.querySelector('.c-pending').hidden"),
         "watch: after the confirm the bar is gone")
  c.that(b.js("document.querySelector('#chg-cmeta').textContent")
         .count("confirmed") >= 1, "watch: the history says it was confirmed")
  c.that("1.1.1.1" in system_yaml(args) and "admins" in live_policy(args),
         "watch: the box runs both parts")


def history_commit_checks(b, c, url, args, n):
  """f-history's commit of the change, matched to it."""
  rc, out = box(args, "sh", "-c", "PATH=/opt/devbox/bin:$PATH "
                "f-history record")
  c.that(rc == 0, f"history: f-history recorded the change ({out[-200:]})")
  b.goto(url + f"/changes/history/{n}")
  sha = b.js("(e => e ? e.textContent : '')(document.querySelector("
             "'#chg-cmeta .chg-sha'))")
  c.that(len(sha) >= 7, f"history: #{n} names its commit ({sha!r})")
  c.that(b.js("Array.from(document.querySelectorAll('.chg-cfile b'))"
              ".map(x => x.textContent)").count("rules.fw") == 1,
         "history: its groups are shown")


def revert_checks(b, c, url, args):
  """A change reverted now: the box as it was."""
  before = system_yaml(args)
  edit_system(b, c, {"op": "dns", "zone": "lan",
                     "upstreams": "9.9.9.9 1.1.1.1 8.8.8.8"}, "revert")
  # pylint: disable-next=protected-access
  state = E._changes_apply(b, c, url, 5, comment="one more resolver",
                           what="revert")
  c.that("8.8.8.8" in system_yaml(args), "revert: the change runs")
  # pylint: disable-next=protected-access
  E._changes_end(b, c, url, "revert", "revert")
  c.that(b.js("location.pathname") == "/changes/pending",
         "revert: Revert now lands on Pending")
  b.goto(url + f"/changes/history/{state['live']}")
  c.that(b.js("(e => e ? e.dataset.o : '')(document.querySelector("
              "'#chg-cmeta .chg-out'))") == "reverted",
         "revert: the history says it was reverted")
  c.that(system_yaml(args) == before, "revert: the box is as it was")


def expiry_checks(b, c, url, args):
  """A change nobody confirms reverts by itself."""
  set_rules(args, {"confirm-min": "1"})
  before = live_policy(args)
  save_policy(b, c, before.replace(
      "allow if pkt.proto == icmp\ncount wan_dropped",
      "allow if pkt.proto == tcp and pkt.dst_port == 8444\n"
      "allow if pkt.proto == icmp\ncount wan_dropped", 1), "expiry")
  # pylint: disable-next=protected-access
  state = E._changes_apply(b, c, url, 1, comment="left to expire",
                           reason="the test still uses 192.0.2.10",
                           what="expiry")
  b.goto(url + "/traffic/drops")
  b.wait("document.querySelector('.c-pending').hidden",
         "the window to run out and the bar to go", 120)
  deadline = time.time() + 20
  outcome = ""
  while time.time() < deadline:
    b.goto(url + f"/changes/history/{state['live']}")
    outcome = b.js("(e => e ? e.dataset.o : '')(document.querySelector("
                   "'#chg-cmeta .chg-out'))")
    if outcome == "expired":
      break
    b.pump(1)
  c.that(outcome == "expired", f"expiry: the history says expired "
         f"({outcome!r})")
  c.that("8444" not in live_policy(args), "expiry: the box is as it was")
  set_rules(args, {"confirm-min": RULES["confirm-min"]})
  post(b, "/changes/discard", {"group": ""})


def other_checks(b, c, url, args, other, viewer):
  """Another operator's change while yours waits."""
  # The operator's candidate: a policy line and a resolver, made before
  # the other one's change.
  policy = live_policy(args)
  save_policy(b, c, policy.replace(
      "allow if pkt.proto == icmp\ncount lan_dropped",
      "allow if pkt.proto == tcp and pkt.dst_port == 8446\n"
      "allow if pkt.proto == icmp\ncount lan_dropped", 1), "other")
  edit_system(b, c, {"op": "dns", "zone": "lan",
                     "upstreams": "9.9.9.9 1.1.1.1 9.9.9.10"}, "other")
  # The other operator applies a change of the policy.
  save_policy(other, c, policy.replace(
      "allow if pkt.proto == icmp\ncount wan_dropped",
      "allow if pkt.proto == tcp and pkt.dst_port == 8443\n"
      "allow if pkt.proto == icmp\ncount wan_dropped", 1), "other's")
  # pylint: disable-next=protected-access
  state = E._changes_apply(other, c, url, 10,
                           comment="8443 for the captive portal",
                           reason="the test still uses 192.0.2.10",
                           what="the other's change")
  n = state["live"]
  b.goto(url + "/traffic/drops")
  bar = b.js("document.querySelector('.c-pending').textContent")
  c.that(f"#{n} by {args.other_user}" in bar,
         f"other: the bar names whose change waits ({bar.strip()[:120]!r})")
  c.that(b.js("(e => e ? e.textContent : '')(document.querySelector("
              "'.c-pending-avatar'))") == args.other_user[:2].lower(),
         "other: with their avatar")
  b.goto(url + "/changes/pending")
  c.that(b.js("(e => e ? [e.disabled, e.textContent.trim()] : null)("
              "document.querySelector('#chg-waits'))") ==
         [True, f"Waits for #{n}"], "other: your Apply waits for theirs")
  base = strip(b, "base")
  c.that(base and base[0] == "warn" and base[1] == f"after #{n}",
         f"other: the base says after their change ({base})")
  c.that(f"{args.other_user}'s #{n} is live" in b.js(
      "document.querySelector('#chg-live-strip').textContent"),
         "other: the area says whose change is live")
  c.that(b.js("Array.from(document.querySelectorAll('#chg-live-strip "
              ".chg-flag')).some(f => f.textContent.includes('rules.fw'))"),
         "other: and that it touches your file too")
  got = post(b, "/changes/apply", {"minutes": "5", "comment": "mine"})
  c.that(got[0] != 200 and f"#{n}" in got[1],
         f"other: your apply is refused while theirs waits ({got[1][:160]})")
  E._forget(b, "/changes/apply")  # pylint: disable=protected-access
  shots_of(b, url, "other", "/changes/pending")
  # A viewer sees it all and may do nothing.
  viewer.goto(url + "/changes/live")
  c.that(not viewer.js("!!document.querySelector('#chg-confirm')"),
         "other: a viewer sees the change and no Confirm")
  c.that(viewer.js("document.querySelectorAll('.c-pending-actions button')"
                   ".length") == 0, "other: a viewer's bar has no button")
  for path in ("/changes/confirm", "/changes/revert", "/changes/apply",
               "/changes/discard", "/changes/viewed"):
    got = post(viewer, path, {"group": "fw-rules", "digest": "x"})
    c.that(got[0] == 403, f"other: a viewer is refused {path} ({got[0]})")
    E._forget(viewer, path)  # pylint: disable=protected-access
  viewer.goto(url + "/changes/pending")
  c.that(not viewer.js("!!document.querySelector('[data-chg-viewed], "
                       "#chg-apply-open')"),
         "other: a viewer's Pending has no tick and no Apply")
  # Confirmed by you, after a dialog that names them.
  b.goto(url + "/changes/live")
  b.js("document.querySelector('#chg-confirm').click()")
  # pylint: disable-next=protected-access
  facts = E._dialog(b, c, "confirm another's change")
  c.that(args.other_user in facts["title"],
         f"other: the dialog names whose change it is ({facts['title']!r})")
  E._dialog_press(b)  # pylint: disable=protected-access
  b.wait(f"location.pathname === '/changes/history/{n}'",
         "their change confirmed", 60)
  c.that(f"by {args.policy_user}" in b.js(
      "document.querySelector('#chg-cmeta').textContent"),
         "other: the history says who confirmed it")
  # Your policy candidate was started before: rebase it.
  b.goto(url + "/changes/pending")
  base = strip(b, "base")
  c.that(base and base[0] == "bad", f"other: your base is stale ({base})")
  c.has(b, "#chg-rebase-bar", "other: Rebase is offered")
  b.js("document.querySelector('#chg-rebase-bar').click()")
  b.wait("!document.querySelector('#chg-rebase-bar')", "the rebase", 30)
  base = strip(b, "base")
  c.that(base and base[0] == "good", f"other: rebased ({base})")
  post(b, "/changes/discard", {"group": ""})


def restore_checks(b, c, url, args):
  """A version of the history back into the candidates (an admin)."""
  b.goto(url + "/changes/history")
  shas = b.js("Array.from(document.querySelectorAll('.chg-hli'))"
              ".map(a => a.dataset.pick).filter(k => /^[0-9a-f]{40}$/"
              ".test(k))")
  c.that(len(shas) >= 2, f"restore: the history lists commits ({len(shas)})")
  if len(shas) < 2:
    return
  b.goto(url + f"/changes/history/{shas[-1]}")
  c.has(b, "#chg-restore", "restore: an older version can be restored")
  b.js("document.querySelector('#chg-restore').click()")
  E._dialog(b, c, "restore a version")  # pylint: disable=protected-access
  E._dialog_press(b)  # pylint: disable=protected-access
  b.wait("location.pathname === '/changes/pending'", "the restore", 30)
  c.that(len(groups(b)) >= 1,
         f"restore: the version is staged into Pending ({groups(b)})")
  c.that(b.js("document.querySelector('.c-pending').hidden"),
         "restore: nothing was applied")
  post(b, "/changes/discard", {"group": ""})
  b.goto(url + "/changes/remote")
  c.has(b, "#hist-remote", "restore: the history's remote has a page")


def url_checks(b, c, url):
  """The pages the area replaced send you to it."""
  for old, new in (("/policy/review", "/changes/pending"),
                   ("/network/review", "/changes/"),
                   ("/policy/changes", "/changes/history"),
                   ("/settings/history", "/changes/history"),
                   ("/changes", "/changes/")):
    b.goto(url + old)
    c.that(b.js("location.pathname").startswith(new),
           f"urls: {old} goes to {new} ({b.js('location.pathname')})")


def phone_checks(b, c, url):
  """390 px: the list, a group with Back, Apply in the footer."""
  b.size(390, 844)
  b.goto(url + "/changes/pending")
  c.that(b.js("getComputedStyle(document.querySelector('.chg-tbar'))"
              ".display") == "none", "phone: no Apply in the toolbar")
  c.that(b.js("!!document.querySelector('.chg-foot-open').offsetParent"),
         "phone: Apply is in the footer under the list")
  c.that(b.js("document.querySelector('.chg-right').offsetParent === "
              "null"), "phone: the list first, no diff beside it")
  b.js("document.querySelector('.chg-li[data-pick=\"fw-rules\"]').click()")
  b.wait("document.querySelector('#chg').dataset.pane === 'detail'",
         "a group's screen")
  c.that(b.js("location.pathname") == "/changes/pending/fw-rules",
         "phone: the group's screen has its address")
  c.that(b.js("document.querySelector('[data-detail=\"fw-rules\"]')"
              ".dataset.mode") == "inline",
         "phone: side by side has no room: one column")
  shots_of(b, url, "pending-wan", "/changes/pending/fw-rules")
  b.size(390, 844)
  b.goto(url + "/changes/pending/fw-rules")
  b.js("document.querySelector('[data-detail=\"fw-rules\"] [data-chg-back]')"
       ".click()")
  b.wait("document.querySelector('#chg').dataset.pane === 'list'",
         "Back to the list")
  b.js("document.querySelector('.chg-foot-open').click()")
  b.wait("document.querySelector('#chg-foot').dataset.open === 'true' && "
         "!!document.querySelector('#chg-foot #chg-apply-fields')",
         "the footer to open with the apply's fields")
  for theme in ("dark", "light"):
    shoot(b, "apply", 390, theme)
  b.js("document.querySelector('[data-chg-cancel]').click()")
  c.that(b.js("document.querySelector('#chg-foot').dataset.open") == "false",
         "phone: Cancel folds the footer again")
  for problem in b.js(E.LAYOUT_AUDIT):
    c.that(False, f"phone: {problem}")
  b.size(1440, 900)


def look_checks(b, c, url):
  """Both themes and both densities, at both widths, measured."""
  # pylint: disable=protected-access
  for density in ("comfortable", "compact"):
    E._set_pref(b, url, "density", density)
    for w, h in ((1440, 900), (390, 844)):
      b.size(w, h)
      for path in ("/changes/pending", "/changes/history"):
        b.goto(url + path)
        for theme in ("dark", "light"):
          b.js(f"document.documentElement.dataset.theme = '{theme}'")
          b.pump(0.2)
          for problem in b.js(E.LAYOUT_AUDIT):
            c.that(False, f"look: {path} {w} {theme} {density}: {problem}")
  E._set_pref(b, url, "density", "comfortable")
  b.js("document.documentElement.dataset.theme = 'dark'")
  b.size(1440, 900)


def feature_checks(b, c, url, args):
  """policy-edit off: the policy's groups are not in the area."""
  tree = pathlib.Path(__file__).resolve().parents[2]
  subprocess.run(["docker", "cp", str(tree / "tests" / "ui" / "devbox" /
                                      "features" / "policy-edit-off.yaml"),
                  f"{args.box}:/etc/f/features.yaml"], check=True,
                 capture_output=True)
  try:
    time.sleep(1.5)
    b.goto(url + "/changes/pending")
    ids = groups(b)
    c.that(ids and not any(i.startswith(("fw-", "pkt-")) for i in ids),
           f"features: policy-edit off, no policy group ({ids})")
    c.that(strip(b, "compile")[0] == "none",
           "features: and nothing of the policy is checked")
    b.goto(url + "/changes/record/x")
    E._forget(b, "/changes/record/x")  # pylint: disable=protected-access
    c.that("no such page" in b.js("document.body.innerText"),
           "features: a policy change's page is not there")
  finally:
    box(args, "rm", "-f", "/etc/f/features.yaml")
    time.sleep(1.5)


def compare_shots():
  """Each real screenshot beside the mock's, for the comparison."""
  try:
    from PIL import Image  # pylint: disable=import-outside-toplevel
  except ImportError:
    return []
  out = []
  for real in sorted(REAL.glob("real-*.png")):
    name = real.name[len("real-"):]
    mock = MOCK / f"b-{name}"
    if not mock.exists():
      continue
    a, m = Image.open(real), Image.open(mock)
    h = max(a.height, m.height)
    both = Image.new("RGB", (a.width + m.width + 16, h), (128, 128, 128))
    both.paste(m, (0, 0))
    both.paste(a, (m.width + 16, 0))
    path = REAL / f"compare-{name}"
    both.save(path)
    out.append(path)
  return out


def run(c, args, url, password, e2e):
  """Every check above, in the order the box goes through them."""
  global E  # pylint: disable=global-statement
  E = e2e
  for need in ("box", "policy_user", "other_user", "viewer_user"):
    if not getattr(args, need):
      c.that(False, f"--only changes needs --{need.replace('_', '-')}")
      return
  REAL.mkdir(parents=True, exist_ok=True)
  set_rules(args, RULES)
  admin = E.Browser(args.chromium)
  b = E.Browser(args.chromium)
  other = E.Browser(args.chromium)
  viewer = E.Browser(args.chromium)
  try:
    for x in (admin, b, other, viewer):
      x.size(*E.DESKTOP)
    login(admin, url, args.user, password)
    login(b, url, args.policy_user, secret(args.policy_password_file))
    login(other, url, args.other_user, secret(args.other_password_file))
    login(viewer, url, args.viewer_user, secret(args.viewer_password_file))
    end_live(admin, url)
    for x, who in ((b, args.policy_user), (other, args.other_user),
                   (admin, args.user)):
      clean(x, c, url, args, who)
    print("changes: a mixed candidate, group by group")
    mixed_checks(b, c, url, args)
    shots_of(b, url, "pending", "/changes/pending")
    print("changes: the apply")
    shots_of(b, url, "apply", "/changes/pending",
             before=lambda w: fill_apply(b, url) if w == 1440 else None)
    state = apply_checks(b, c, url, args)
    shots_of(b, url, "watch", "/changes/live")
    print("changes: the change that waits")
    watch_checks(b, c, url, args, state)
    print("changes: history and its commit")
    E._prepare_history_box(args.box)  # pylint: disable=protected-access
    history_commit_checks(admin, c, url, args, state["live"])
    shots_of(b, url, "history", f"/changes/history/{state['live']}")
    print("changes: revert now")
    revert_checks(b, c, url, args)
    print("changes: another operator's change")
    other_checks(b, c, url, args, other, viewer)
    print("changes: a version restored")
    restore_checks(admin, c, url, args)
    print("changes: old addresses")
    url_checks(b, c, url)
    print("changes: on a phone")
    stage_phone(b, c, args)
    phone_checks(b, c, url)
    print("changes: themes and densities")
    look_checks(b, c, url)
    print("changes: feature switches")
    feature_checks(b, c, url, args)
    post(b, "/changes/discard", {"group": ""})
    print("changes: a change left to its window")
    expiry_checks(b, c, url, args)
    for x, who in ((admin, "admin"), (b, "operator"), (other, "other"),
                   (viewer, "viewer")):
      c.no_errors(x, f"changes, {who}")
  finally:
    for x in (admin, b, other, viewer):
      x.close()
    # The box as it comes: no change rule set. There is no `no
    # change-rule`; the file goes, as every other check takes it away,
    # and a group run after this one is not held by these rules.
    box(args, "rm", "-f", "/etc/f/change-rules.yaml", check=True)
  made = compare_shots()
  print(f"changes: {len(list(REAL.glob('real-*.png')))} screenshots, "
        f"{len(made)} beside the mock's, in {REAL}")
