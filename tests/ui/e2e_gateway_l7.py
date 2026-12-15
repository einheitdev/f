"""Browser checks of the gateway's Layer 7 operator surface.

`console_e2e.py --only proxies,verdict,hairpin --box <container>` runs
them as `--user`, an admin, against the dev box (`devbox.py dev`):

  proxies  Policy, Rules: the Proxies panel under the rules. A proxy is
           declared in its sheet, refused a second time under the same
           name and a port that is not one, changed (keeping its name),
           made the target of a rule (`hand to proxy`, then no longer
           disabled), refused deletion while that rule names it, and
           deleted once the rule is gone; each step an edit of the
           policy candidate, as `set upstream` and `no upstream` write
           it.
  verdict  Policy, Names: "What decides a connection". The zone is
           found by the box (the LAN host's address is reached by
           lan0); a refusal is said under the form; with a policy that
           drops a name and filtering by name on, a TLS connection
           with that name is denied by its rule, one with no name lists
           the rules its name decides between.
  hairpin  Policy, Forwards: "Also from inside". A forward reached from
           the LAN by a named public address is one row that says so,
           the candidate holds the hairpin in the LAN's block, the
           sheet opens with it ticked, an uplink whose address is not
           static is refused without a named one, and removing the
           forward takes the hairpin with it.

Each draws its page dark and light at 1440 and 390 and audits the
layout. Each leaves no candidate, and `verdict` puts the box's policy
and the filtering switch back as it found them.
"""

import json
import pathlib

import e2e_names

LAN_HOST = "10.9.0.2"


def _discard(b, e2e):
  e2e._post(b, "/policy/discard", {})  # pylint: disable=protected-access


def _diff(b, url, e2e):
  """The candidate's diff on Changes, Pending."""
  b.goto(url + "/changes/pending")
  return e2e._changes_diff(b)  # pylint: disable=protected-access


def _shots(b, c, url, path, out, stem, e2e, ready, also=""):
  """`path` dark and light at both widths, audited and drawn; `also`, a
  script that has to be true there too."""
  for theme in ("dark", "light"):
    e2e._set_pref(b, url, "theme", theme)  # pylint: disable=W0212
    for w, h in (e2e.DESKTOP, e2e.PHONE):
      b.size(w, h)
      b.goto(url + path)
      b.wait(ready, f"{stem} drawn")
      b.pump(0.4)
      where = f"{stem}, {theme} at {w}px"
      for problem in b.js(e2e.LAYOUT_AUDIT):
        c.that(False, f"{where}: {problem}")
      c.that(b.js("document.documentElement.scrollWidth <= "
                  "window.innerWidth + 1"),
             f"{where}: the page does not scroll sideways")
      if also:
        c.that(b.js(also), f"{where}: {stem} is drawn whole")
      b.shot(out / f"{stem}-{theme}-{w}.png")
      c.no_errors(b, where)
  b.size(*e2e.DESKTOP)
  e2e._set_pref(b, url, "theme", "dark")  # pylint: disable=W0212


# ---- proxies ---------------------------------------------------------------

def _upstream_save(b, e2e, fields):
  """Fill the proxy sheet and press Save: the sheet's refusal, or ''
  when the page went on."""
  for name, value in fields.items():
    b.js(f"document.querySelector('#upstream-form [name={name}]').value = "
         f"{value!r}")
  b.js("document.querySelector('#upstream-save').click()")
  b.pump(0.8)
  if not b.js("!!document.querySelector('#upstream-sheet') && "
              "document.querySelector('#upstream-sheet').open"):
    return ""
  return b.js(e2e.REFUSAL % "#upstream-sheet")


def _upstream_sheet(b, opener):
  b.js(f"document.querySelector({opener!r}).click()")
  b.wait("document.querySelector('#upstream-sheet').open", "the proxy sheet")


def _upstream_rows(b):
  return b.js(
      "Object.fromEntries(Array.from(document.querySelectorAll("
      "'[data-upstream-row]')).map(r => [r.dataset.upstreamRow, "
      "Array.from(r.cells).map(e => e.textContent.trim())]))")


def proxies_checks(b, c, url, out, e2e):
  """The Proxies panel: declare, change, use, refuse, delete."""
  rules = url + "/policy/rules?zone=lan"
  _discard(b, e2e)
  try:
    b.goto(rules)
    b.wait("!!document.querySelector('#upstreams')", "the Proxies panel")
    c.that(b.js("document.querySelector('#rule-form [name=action] "
                "option[value=proxy]').disabled"),
           "hand to proxy is disabled while no proxy is declared")
    c.that("declare a proxy below" in b.js(
        "document.querySelector('#rule-form [name=action] "
        "option[value=proxy]').textContent"),
           "and the form says where one is declared")
    b.shot(out / "proxies-none-1440.png")
    _upstream_sheet(b, "#upstream-new")
    said = _upstream_save(b, e2e, {"name": "squid", "address": "10.9.0.20",
                                   "port": "99999"})
    c.that("port" in said, f"a port that is not one is refused ({said!r})")
    said = _upstream_save(b, e2e, {"port": "3128"})
    c.that(said == "", f"a proxy is declared ({said!r})")
    b.wait("!!document.querySelector('[data-upstream-row=squid]')",
           "its row")
    row = _upstream_rows(b).get("squid", [])
    c.that(len(row) >= 4 and row[1] == "10.9.0.20" and row[2] == "3128" and
           "no rule" in row[3],
           f"its row says the address, the port and that no rule uses it "
           f"({row})")
    c.that(not b.js("document.querySelector('#rule-form [name=action] "
                    "option[value=proxy]').disabled"),
           "hand to proxy is offered once a proxy is declared")
    c.that(b.js("Array.from(document.querySelectorAll('#rule-form "
                "[name=upstream] option')).map(o => o.value)") == ["squid"],
           "and the form picks from it")
    _upstream_sheet(b, "#upstream-new")
    said = _upstream_save(b, e2e, {"name": "squid", "address": "10.9.0.21",
                                   "port": "3128"})
    c.that("already" in said, f"a second squid is refused ({said!r})")
    b.js("document.querySelector('#upstream-sheet [data-sheet-close]')"
         ".click()")
    # Changed where it is, under its name.
    _upstream_sheet(b, "[data-upstream-row=squid] [data-upstream]")
    opened = b.js("(function () { var f = document.querySelector("
                  "'#upstream-form'); return [f.elements.name.value, "
                  "f.elements.name.readOnly, f.elements.address.value, "
                  "f.elements.port.value]; })()")
    c.that(opened == ["squid", True, "10.9.0.20", "3128"],
           f"the sheet opens with the proxy, its name fixed ({opened})")
    said = _upstream_save(b, e2e, {"address": "10.9.0.21", "port": "3129"})
    c.that(said == "", f"a change is taken ({said!r})")
    b.wait("document.readyState === 'complete' && !!document.querySelector("
           "'[data-upstream-row=squid]')", "its row")
    row = _upstream_rows(b).get("squid", [])
    c.that(row[1:3] == ["10.9.0.21", "3129"],
           f"the row is the changed proxy ({row})")
    # A rule hands it connections: then it cannot go.
    got = e2e._post(b, "/policy/rules/edit", {  # pylint: disable=W0212
        "op": "add", "zone": "lan", "action": "proxy", "upstream": "squid",
        "proto": "tcp", "ports": "8080", "src_kind": "any",
        "dst_kind": "any"})
    c.that('"ok":true' in got[1], f"a rule hands squid tcp/8080 ({got})")
    b.goto(rules)
    b.wait("!!document.querySelector('[data-upstream-row=squid]')", "row")
    row = _upstream_rows(b).get("squid", [])
    c.that("line" in row[3], f"the row names the rule's line ({row})")
    c.that(b.js("document.querySelector('[data-upstream-row=squid] "
                "[aria-label=\"Delete proxy squid\"]').disabled"),
           "and its delete button is disabled")
    got = e2e._post(b, "/policy/rules/edit",  # pylint: disable=W0212
                    {"op": "upstream_remove", "zone": "lan",
                     "name": "squid"})
    c.that("still handed connections" in got[1],
           f"deleting it is refused, naming the rule ({got[1][:120]})")
    diff = _diff(b, url, e2e)
    c.that("upstream squid { address = 10.9.0.21 port = 3129 }" in diff and
           "proxy to squid if pkt.proto == tcp and pkt.dst_port == 8080"
           in diff, "the candidate holds the proxy and the rule")
    _shots(b, c, url, "/policy/rules?zone=lan", out, "proxies", e2e,
           "!!document.querySelector('#upstreams')")
    b.goto(rules)
    b.wait("!!document.querySelector('[data-upstream-row=squid]')", "row")
    _upstream_sheet(b, "[data-upstream-row=squid] [data-upstream]")
    b.pump(0.3)
    b.shot(out / "proxies-sheet-dark-1440.png")
    b.js("document.querySelector('#upstream-sheet [data-sheet-close]')"
         ".click()")
    # The rule gone, the proxy goes, after the dialog.
    index = b.js("[...document.querySelectorAll('#rules-table tr.c-rule')]"
                 ".find(r => r.dataset.text.startsWith('proxy to squid'))"
                 ".dataset.row")
    got = e2e._post(b, "/policy/rules/edit",  # pylint: disable=W0212
                    {"op": "remove", "zone": "lan", "index": index})
    c.that('"ok":true' in got[1], f"the rule is removed ({got[1][:80]})")
    b.goto(rules)
    b.wait("!!document.querySelector('[data-upstream-row=squid]')", "row")
    b.js("document.querySelector('[data-upstream-row=squid] "
         "[aria-label=\"Delete proxy squid\"]').click()")
    facts = e2e._dialog(b, c, "delete a proxy",  # pylint: disable=W0212
                        out / "proxies-delete")
    c.that(facts["ok"].strip() == "Delete" and
           "candidate" in facts["effect"],
           f"deleting asks first, saying it is the candidate "
           f"({facts['effect'][:80]!r})")
    e2e._dialog_press(b)  # pylint: disable=protected-access
    b.wait("document.readyState === 'complete' && "
           "!document.querySelector('[data-upstream-row=squid]')",
           "the proxy gone")
    c.has(b, "#upstreams .c-empty", "the panel says none is declared")
    c.no_errors(b, "proxies")
  finally:
    _discard(b, e2e)


# ---- verdict ---------------------------------------------------------------

# The answer is drawn whole where it is: not clipped by a panel that
# leaves it no room.
ANSWER_SHOWN = """(function () {
  var a = document.querySelector('#names-ask-answer, #names-ask-error');
  if (!a || !a.checkVisibility()) return false;
  var s = a.closest('.c-scroll');
  return a.getBoundingClientRect().height > 20 &&
         (!s || s.clientHeight + 1 >= s.scrollHeight ||
          s.clientHeight >= a.offsetHeight);
})()"""


def _ask(b, url, fields, c=None):
  """Ask the Names page's question; the answer's text, or the error."""
  query = "&".join(f"{k}={v}" for k, v in fields.items())
  b.goto(url + "/policy/names?" + query)
  b.wait("!!document.querySelector('#names-ask-answer, #names-ask-error')",
         "the answer")
  if c is not None:
    c.that(b.js(ANSWER_SHOWN), f"the answer has room on the page ({query})")
  return b.js("(document.querySelector('#names-ask-answer') || "
              "document.querySelector('#names-ask-error')).textContent"
              ".replace(/\\s+/g, ' ')")


def verdict_checks(b, c, url, out, box, e2e):
  """What decides a connection, asked on the Names page."""
  before = e2e_names.box(box, "cat /etc/f/rules.fw")
  was_on = json.loads(e2e_names.box(box, "fctl l7")).get("enabled") is True
  try:
    b.goto(url + "/policy/names")
    c.has(b, "#names-ask-form", "Names asks what decides a connection")
    c.that(not b.js("!!document.querySelector('#names-ask-answer')"),
           "and answers nothing until asked")
    # Through the form, as a person would.
    b.js(f"""(function () {{
      var f = document.querySelector('#names-ask-form');
      f.elements.from.value = '{LAN_HOST}';
      f.elements.to.value = '198.51.100.40:443';
      f.elements.kind.value = 'sni';
      f.elements.ask_name.value = 'www.example.org';
      f.submit();
    }})()""")
    b.wait("!!document.querySelector('#names-ask-answer, #names-ask-error')",
           "the answer")
    said = b.js("(document.querySelector('#names-ask-answer') || "
                "document.querySelector('#names-ask-error')).textContent"
                ".replace(/\\s+/g, ' ')")
    c.that(f"tcp {LAN_HOST}" in said and "arriving in zone lan" in said and
           f"this box reaches {LAN_HOST} by lan0" in said,
           f"the box finds the zone by its route ({said[:160]!r})")
    c.that(b.js("document.querySelector('#names-ask-form').elements"
                ".ask_name.value") == "www.example.org",
           "the form keeps what was asked")
    said = _ask(b, url, {"from": "banana", "to": "198.51.100.40:443"})
    c.that("is not an address" in said,
           f"a source that is not an address is refused ({said!r})")
    # A policy that drops a name, and filtering by name on.
    e2e_names.load(box, e2e_names.policy(e2e_names.LAN_WITH_NAMES))
    e2e_names.box(box, "einheit-f set l7 on >/dev/null 2>&1 || true")
    said = _ask(b, url, {"from": LAN_HOST, "to": "198.51.100.40:443",
                         "zone": "lan", "kind": "sni",
                         "ask_name": "www.tiktok.com"}, c)
    c.that("denied, with a reset to both ends" in said and
           ".tiktok.com" in said,
           f"a blocked name is denied by its rule ({said[:240]!r})")
    _shots(b, c, url, "/policy/names?from=" + LAN_HOST +
           "&to=198.51.100.40:443&kind=sni&ask_name=www.tiktok.com",
           out, "verdict", e2e, "!!document.querySelector("
           "'#names-ask-answer')", ANSWER_SHOWN)
    said = _ask(b, url, {"from": LAN_HOST, "to": "198.51.100.40:443",
                         "kind": "none"}, c)
    c.that("rules its name decides between" in said and
           "otherwise" in said,
           f"with no name, the rules it decides between ({said[:240]!r})")
    said = _ask(b, url, {"from": LAN_HOST, "to": "198.51.100.40:443",
                         "kind": "sni", "ask_name": "cloudflare-ech.com"})
    c.that("Encrypted Client Hello" in said,
           f"an ECH provider's name is said to hide the real one "
           f"({said[:240]!r})")
    c.no_errors(b, "verdict")
  finally:
    e2e_names.load(box, before)
    if not was_on:
      e2e_names.box(box, "einheit-f set l7 off >/dev/null 2>&1 || true")


# ---- hairpin ---------------------------------------------------------------

def hairpin_checks(b, c, url, out, e2e):
  """A forward reached from the LAN by its public address."""
  path = url + "/policy/forwards"
  _discard(b, e2e)
  try:
    b.goto(path)
    b.wait("document.documentElement.dataset.forwardsReady === 'true'",
           "the Forwards page")
    e2e._forward_sheet(b, "#forward-new")  # pylint: disable=W0212
    c.has(b, "#forward-hairpin input[name=hairpin]",
          "the sheet asks whether the LAN reaches it too")
    b.js("document.querySelector('#forward-form [name=hairpin]').checked "
         "= true")
    said = e2e._forward_save(b, {  # pylint: disable=protected-access
        "zone": "wan", "proto": "tcp", "port": "9443",
        "target": "10.9.0.20"})
    c.that("name the address the forward is reached by" in said,
           f"an uplink with no static address needs one named ({said!r})")
    b.shot(out / "hairpin-refused-1440.png")
    said = e2e._forward_save(b, {  # pylint: disable=protected-access
        "hairpin_public": "198.51.100.9"})
    c.that(said == "", f"the forward with its hairpin is taken ({said!r})")
    b.wait("!!document.querySelector('[data-forward-row]')", "its row")
    rows = e2e._forward_rows(b)  # pylint: disable=protected-access
    c.that(len(rows) == 1, f"one row, the hairpin no forward of its own "
                           f"({rows})")
    note = b.js("(document.querySelector('[data-hairpin]') || {})"
                ".textContent || ''").strip()
    c.that(note == "lan reaches it by 198.51.100.9 too (the server sees "
                   "that address)", f"the row says the hairpin ({note!r})")
    diff = _diff(b, url, e2e)
    for line in ("dnat to 10.9.0.20:9443 if pkt.proto == tcp and "
                 "pkt.dst_ip == 198.51.100.9 and pkt.dst_port == 9443",
                 "snat to 198.51.100.9 if pkt.proto == tcp and pkt.dst_ip "
                 "== 198.51.100.9 and pkt.dst_port == 9443",
                 "redirect to lan if pkt.proto == tcp and pkt.src_ip == "
                 "10.9.0.20 and pkt.src_port == 9443 and pkt.dst_ip == "
                 "198.51.100.9"):
      c.that(line in diff, f"the candidate holds `{line[:48]}...`")
    c.that(not b.js("document.querySelector('#chg-apply').disabled"),
           "the candidate compiles")
    b.goto(path)
    b.wait("document.documentElement.dataset.forwardsReady === 'true'",
           "the page")
    e2e._forward_sheet(b,  # pylint: disable=protected-access
                       "[data-forward-row] [data-forward]")
    opened = b.js("(function () { var f = document.querySelector("
                  "'#forward-form'); return [f.elements.hairpin.checked, "
                  "f.elements.hairpin_public.value]; })()")
    c.that(opened == [True, "198.51.100.9"],
           f"the sheet opens with the hairpin ticked ({opened})")
    b.pump(0.3)
    b.shot(out / "hairpin-sheet-dark-1440.png")
    b.js("document.querySelector('#forward-sheet [data-sheet-close]')"
         ".click()")
    _shots(b, c, url, "/policy/forwards", out, "hairpin", e2e,
           "document.documentElement.dataset.forwardsReady === 'true'")
    got = e2e._post(b, "/policy/forwards/edit",  # pylint: disable=W0212
                    {"op": "remove", "zone": "wan", "proto": "tcp",
                     "port": 9443})
    c.that('"ok":true' in got[1], f"the forward is removed ({got[1][:80]})")
    b.goto(url + "/changes/pending")
    pending = b.js("document.body.textContent")
    c.that("198.51.100.9" not in pending,
           "and its hairpin with it: the candidate holds neither")
    c.no_errors(b, "hairpin")
  finally:
    _discard(b, e2e)


def run(c, args, url, password, e2e, only):
  """`--only proxies,verdict,hairpin`: as `--user`, an admin."""
  if "verdict" in only and not args.box:
    c.that(False, "verdict needs --box, the dev box's container")
    return
  out = pathlib.Path(args.shots)
  out.mkdir(parents=True, exist_ok=True)
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    e2e._login_as(b, url, args.user, password)  # pylint: disable=W0212
    if "proxies" in only:
      print("proxies: declared, changed, used, deleted")
      proxies_checks(b, c, url, out, e2e)
    if "verdict" in only:
      print("verdict: what decides a connection, on Names")
      verdict_checks(b, c, url, out, args.box, e2e)
    if "hairpin" in only:
      print("hairpin: a forward reached from inside")
      hairpin_checks(b, c, url, out, e2e)
  finally:
    b.close()


if __name__ == "__main__":
  raise SystemExit("run through console_e2e.py --only proxies,verdict,hairpin")
