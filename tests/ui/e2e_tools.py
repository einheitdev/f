"""Browser checks of Network, Diagnostics on the run stream.

`console_e2e.py --only tools` runs them, as an admin (`--user`), and
with `--viewer-user` what a viewer gets. They need the dev box
(`devbox.py dev`), whose LAN host 10.9.0.2 answers pings and listens on
the ports in `devbox.LAN_PORTS`.

  stream   a run's lines arrive while it runs, in order and once, after
           the socket was dropped in the middle; a stop ends it; the
           history lists it
  tools    each tool's live view against what its program printed, in
           a scenario the dev box sets up: ping the LAN host, trace to
           the network behind it, dig the box's own host record and
           compare its forwarder with its upstream, scan the LAN host's
           known ports, fetch its HTTPS page; what is not a target is
           refused; a scan outside the box's networks is asked about
  roles    an operator has no scan, a viewer no run at all
  shots    each tool mid-run and finished, dark and light, 1440 and 390
"""

import json
import re


def page(b, url, query=""):
  """Open Diagnostics and wait for it to wire itself up."""
  b.goto(url + "/network/diagnostics" + query)
  b.wait("document.documentElement.dataset.diagnosticsReady === 'true' && "
         "document.documentElement.dataset.diagnosticsLink === 'up'",
         "the Diagnostics page and its stream")


def start(b, form):
  """Start a run over the page's stream; its id, or the refusal."""
  return b.js("window.DiagStream ? new Promise(ok => {"
              "  const f = " + json.dumps(form) + ";"
              "  window.DiagStream.start(f).then(j => ok({id: j.id}),"
              "                                  e => ok({error: e}));"
              "}) : {error: 'no stream'}")


def lines(b):
  """The output lines on the page."""
  return b.js("[...document.querySelectorAll('#diag-output .c-line')]"
              ".map(l => l.textContent.replace(/\\n$/, ''))")


def snapshot(b, run):
  """The run as the box keeps it."""
  return b.js("fetch('/network/diagnostics/runs?id=" + run + "&from=1', "
              "{credentials: 'same-origin'}).then(r => r.json())")


def run_ui(b, form):
  """Fill a tool's form as a person would and press its Run; the run's
  id, or '' when it was refused (then `refusal(b, tool)` says why)."""
  tool = form["tool"]
  b.js("document.querySelector('[data-tool-tab=\"" + tool + "\"]').click();"
       "var f = document.querySelector('[data-tool-form=\"" + tool +
       "\"]');"
       "for (const [k, v] of Object.entries(" + json.dumps(form) + ")) {"
       "  const el = f.elements[k]; if (!el || k === 'tool') continue;"
       "  if (el.type === 'checkbox') el.checked = !!v; else el.value = v;"
       "  el.dispatchEvent(new Event('change', {bubbles: true})); }"
       "document.querySelectorAll('[data-error]').forEach(e => "
       "  e.hidden = true);"
       "document.querySelector('#diag-output').dataset.run = '';"
       "f.querySelector('[data-tool-run]').click()")
  b.wait("!!document.querySelector('#diag-output').dataset.run || "
         "[...document.querySelectorAll('[data-error]')].some(e => "
         "!e.hidden) || !!document.querySelector('[data-tool-form=\"" +
         tool + "\"] [aria-invalid=true]') || "
         "!!document.querySelector('dialog[open]')",
         f"a run of {tool}")
  return b.js("document.querySelector('#diag-output').dataset.run || ''")


def refusal(b, tool):
  """What the page said when a run was refused: the form's error, or a
  typed field's."""
  return b.js(
      "(() => { const f = document.querySelector('[data-tool-form=\"" +
      tool + "\"]'); const e = f.querySelector('[data-error]');"
      "if (e && !e.hidden) return e.textContent;"
      "const g = document.querySelector('#diag-error');"
      "if (g && !g.hidden) return g.textContent;"
      "return [...f.querySelectorAll('.c-fld-err')].filter(x => !x.hidden)"
      ".map(x => x.textContent).join(' '); })()")


def wait_done(b, what, seconds=40):
  """Wait for the followed run's end; its state."""
  b.wait("!!document.querySelector('#diag-output').dataset.state",
         f"{what} to end", seconds)
  return b.js("document.querySelector('#diag-output').dataset.state")


def stream_checks(b, c, url):
  """Lines while it runs, once and in order across a dropped socket, a
  stop, and the history."""
  page(b, url)
  run = run_ui(b, {"tool": "ping", "target": "10.9.0.2", "count": "6",
                   "wait": "1"})
  c.that(bool(run), f"a ping starts on the stream ({run!r})")
  b.wait("document.querySelectorAll('#diag-output .c-line').length >= 2",
         "the first reply", 10)
  running = b.js("!document.querySelector('#diag-output').dataset.state")
  c.that(running and any("bytes from 10.9.0.2" in x for x in lines(b)),
         "a reply is on the page while the ping is still running")
  # The network drops the socket in the middle of the run.
  b.js("window.DiagStream.drop()")
  b.wait("document.documentElement.dataset.diagnosticsLink === 'down'",
         "the socket to drop", 5)
  b.wait("document.documentElement.dataset.diagnosticsLink === 'up'",
         "the socket to come back", 10)
  state = wait_done(b, "the ping")
  c.that(state == "finished", f"the ping ends as finished ({state!r})")
  got = lines(b)
  kept = snapshot(b, run)
  want = [e["t"] for e in kept.get("entries", [])
          if e.get("type") == "line"]
  c.that(got == want,
         f"after the drop the page has every line once, in order "
         f"({len(got)} on the page, {len(want)} on the box)")
  c.that(sum("icmp_seq=" in x for x in got) == 6,
         "and all six replies")
  # Stop.
  b.pump(3.2)
  run = run_ui(b, {"tool": "ping", "target": "10.9.0.2", "count": "10",
                   "wait": "1"})
  b.wait("[...document.querySelectorAll('#diag-output .c-line')]"
         ".some(l => l.textContent.includes('icmp_seq=1 '))",
         "the first reply", 10)
  b.js("document.querySelector('#diag-stop').click()")
  state = wait_done(b, "the stopped ping", 5)
  c.that(state == "stopped", f"Stop ends the run ({state!r})")
  c.that(sum("icmp_seq=" in x for x in lines(b)) < 10,
         "before it sent all it would have")
  history = b.js("fetch('/network/diagnostics/runs', "
                 "{credentials: 'same-origin'}).then(r => r.json())")
  ids = [r["id"] for r in history.get("runs", [])]
  c.that(run in ids and history["runs"][0]["state"] == "stopped",
         "the history lists the runs, the stopped one first")
  # Somebody else's run is not to be followed: an id that is not the
  # caller's is refused like one that does not exist.
  other = b.js("fetch('/network/diagnostics/runs?id=0000000000000000', "
               "{credentials: 'same-origin'}).then(r => r.json())")
  c.that(other.get("ok") is False, "a run that is not yours is refused")
  c.no_errors(b, "diagnostics stream")


RAW = "document.querySelector('#diag-output')"
RAW_JUMP = "document.querySelector('#diag-jump')"
RAW_AT_BOTTOM = ("(s => s.scrollHeight - s.scrollTop - s.clientHeight <= 8)"
                 f"({RAW})")
# The line in the middle of Raw, marked to be found again; its top.
RAW_MARK = f"""(() => {{
  const s = {RAW};
  const box = s.getBoundingClientRect();
  const lines = [...s.querySelectorAll('.c-line')];
  const mid = box.top + s.clientHeight / 2;
  const l = lines.find(x => x.getBoundingClientRect().bottom > mid);
  if (!l) return null;
  l.dataset.e2eMark = '1';
  return l.getBoundingClientRect().top;
}})()"""
RAW_MARKED = ("(l => l ? l.getBoundingClientRect().top : null)"
              "(document.querySelector('#diag-output [data-e2e-mark]'))")


def raw_tail_checks(b, c, url, e2e):
  """Raw reads like a terminal: it stays at the newest line while the
  reader is there; scrolled up it stays put, counts what arrived, and
  End goes back."""
  b.size(e2e.DESKTOP[0], 520)
  try:
    page(b, url)
    b.js("document.querySelector('#diag-result [data-view=raw]')"
         "?.click()")
    # Runs are a few seconds apart (stream_checks waits too).
    b.pump(3.2)
    run = run_ui(b, {"tool": "ping", "target": "10.9.0.2", "count": "24",
                     "wait": "1"})
    c.that(bool(run), f"a ping for Raw starts ({refusal(b, 'ping')!r})")
    b.js("document.querySelector('#diag-result [data-view=raw]').click()")
    b.wait(f"{RAW}.scrollHeight > {RAW}.clientHeight + 40",
           "Raw to overflow", 40)
    b.pump(0.3)
    c.that(b.js(RAW_AT_BOTTOM) and b.js(f"{RAW_JUMP}.hidden"),
           "Raw follows the newest line while the run prints")
    b.js(f"(s => {{ s.scrollTop = 0; }})({RAW})")
    b.wait(f"!{RAW_JUMP}.hidden", "Raw's jump control", 5)
    at = b.js(RAW_MARK)
    n = len(lines(b))
    b.wait(f"document.querySelectorAll('#diag-output .c-line').length >= "
           f"{n + 2}", "two more lines", 10)
    b.pump(0.3)
    c.that(b.js(RAW_MARKED) is not None and abs(b.js(RAW_MARKED) - at) <= 1
           and not b.js(RAW_AT_BOTTOM),
           f"scrolled up, Raw does not move ({at} -> {b.js(RAW_MARKED)})")
    words = b.js(f"{RAW_JUMP}.textContent").strip()
    c.that(re.fullmatch(r"\d+ new lines, jump to latest", words) is not None,
           f"and the control counts what arrived ({words!r})")
    b.js(f"{RAW}.focus()")
    b.key("End")
    b.pump(0.3)
    c.that(b.js(RAW_AT_BOTTOM) and b.js(f"{RAW_JUMP}.hidden"),
           "End goes back to the newest line")
    b.js("document.querySelector('#diag-stop').click()")
    wait_done(b, "the ping for Raw", 10)
    # View has nothing to jump to; Raw again opens at its newest.
    b.js("document.querySelector('#diag-result [data-view=view]').click()")
    c.that(b.js(f"{RAW_JUMP}.hidden"), "View shows no jump control")
    b.js("document.querySelector('#diag-result [data-view=raw]').click()")
    b.pump(0.2)
    c.that(b.js(RAW_AT_BOTTOM), "Raw opens at its newest line again")
    b.js("document.querySelector('#diag-result [data-view=view]').click()")
  finally:
    b.size(*e2e.DESKTOP)


def view(b, js):
  """Evaluate `js` with `v` bound to the live view."""
  return b.js("(() => { try { const v = document.querySelector("
              "'#diag-view'); return " + js + "; } catch (e) { return null; }"
              " })()")


def e2e_module():
  """console_e2e, which runs these checks."""
  # pylint: disable-next=import-outside-toplevel
  import console_e2e
  return console_e2e


def forget(e2e, b, path):
  """A refusal the check asked for is not an error of the page."""
  # pylint: disable-next=protected-access
  e2e._forget(b, path)


def in_box(e2e, box, *argv):
  """Run a command in the box: console_e2e's helper, (code, output)."""
  # pylint: disable-next=protected-access
  return e2e._box(box, *argv)


def login(e2e, b, url, user, password):
  """Log in as `user`: console_e2e's helper."""
  # pylint: disable-next=protected-access
  e2e._login_as(b, url, user, password)


def setup_dns(box, e2e):
  """The box forwards DNS on the LAN to the LAN host's own name server
  and answers one name itself: nothing asked leaves the box."""
  _, out = in_box(e2e, box, "einheit-f", "show", "dns")
  if "10.9.0.2" not in out:
    in_box(e2e, box, "einheit-f", "set", "dns", "lan", "10.9.0.2")
    in_box(e2e, box, "einheit-f", "confirm")
  if "router.lab.test" not in out:
    in_box(e2e, box, "einheit-f", "set", "dns", "host", "router.lab.test",
           "10.9.0.1")
    in_box(e2e, box, "einheit-f", "confirm")


def teardown_dns(box, e2e):
  """The box as the other checks expect it: no forwarder, no record."""
  _, out = in_box(e2e, box, "einheit-f", "show", "dns")
  if "router.lab.test" in out:
    in_box(e2e, box, "einheit-f", "no", "dns", "host", "router.lab.test")
    in_box(e2e, box, "einheit-f", "confirm")
  if "10.9.0.2" in out:
    in_box(e2e, box, "einheit-f", "no", "dns", "lan")
    in_box(e2e, box, "einheit-f", "confirm")


def finished(b, c, form, what, seconds=40):
  """Run `form` and wait for its end; the run's id. A run waits out
  the three seconds a user waits between two."""
  b.pump(3.1)
  run_id = run_ui(b, form)
  c.that(bool(run_id), f"{what} starts ({refusal(b, form['tool'])!r})")
  if not run_id:
    return ""
  state = wait_done(b, what, seconds)
  b.pump(0.3)
  c.that(state in ("finished", "failed"), f"{what} ends ({state!r})")
  return run_id


def ping_checks(b, c, url):
  """Replies, the figures and the chart, against ping's own lines."""
  page(b, url, "?tool=ping")
  finished(b, c, {"tool": "ping", "target": "10.9.0.2", "count": "4",
                  "interval": "0.2"}, "a ping of the LAN host")
  raw = lines(b)
  replies = sum(" bytes from 10.9.0.2: icmp_seq=" in x for x in raw)
  cells = view(b, "Object.fromEntries([...v.querySelectorAll('[data-cell]')]"
                  ".map(x => [x.dataset.cell, x.querySelector('.c-cell-value')"
                  ".textContent.trim()]))")
  summary = [x for x in raw if "rtt min/avg/max/mdev" in x]
  c.that(replies == 4 and cells.get("received") == "4" and
         cells.get("sent") == "4" and cells.get("loss") == "0%",
         f"the figures are ping's: 4 sent, 4 back, no loss ({cells})")
  if summary:
    figures = summary[0].split("=")[1].split()[0].split("/")
    c.that(abs(float(cells["avg"]) - float(figures[1])) < 0.0015,
           f"the average is ping's own ({cells['avg']} and {figures[1]})")
  c.that(view(b, "v.querySelector('.t-chart').dataset.points") == "4",
         "the chart has a point for each reply")
  # A silent address: every probe lost, said in the figures and drawn.
  page(b, url, "?tool=ping")
  b.pump(3.1)
  finished(b, c, {"tool": "ping", "target": "10.9.0.99", "count": "2",
                  "interval": "0.5"}, "a ping of a silent address")
  cells = view(b, "Object.fromEntries([...v.querySelectorAll('[data-cell]')]"
                  ".map(x => [x.dataset.cell, x.dataset.state || '']))")
  c.that(cells.get("loss") == "bad" and cells.get("received") == "bad",
         f"no reply is a loss of 100%, in red ({cells})")
  # A size the path does not take, with DF: the MTU is named.
  page(b, url, "?tool=ping")
  b.pump(3.1)
  finished(b, c, {"tool": "ping", "target": "10.9.0.2", "count": "1",
                  "size": "2000", "df": True}, "a ping too big for the path")
  errs = view(b, "[...v.querySelectorAll('.t-errors li')]"
                 ".map(x => x.textContent).join(' | ')")
  c.that("too long" in errs.lower() or "mtu" in errs.lower(),
         f"a probe larger than the MTU with DF says so ({errs[:90]!r})")


def trace_checks(b, c, url):
  """The hop table against f-probe's raw lines."""
  page(b, url, "?tool=trace")
  b.pump(3.1)
  finished(b, c, {"tool": "trace", "target": "10.99.0.1", "cycles": "3",
                  "names": "off"}, "a trace to the network behind the LAN")
  rows = view(b, "[...v.querySelectorAll('tr[data-hop]')].map(r => "
                 "[r.dataset.hop, r.dataset.addr, r.children[4].textContent])")
  c.that([r[:2] for r in rows] == [["1", "10.9.0.2"], ["2", "10.99.0.1"]],
         f"two hops: the LAN host, then the target ({rows})")
  raw = lines(b)
  for hop, _, sent in rows:
    want = sum(x.startswith(f"x {int(hop) - 1} ") for x in raw)
    c.that(int(sent) == want,
           f"hop {hop}: {sent} sent, as f-probe printed ({want})")


def dns_checks(b, c, url):
  """A card per server, against dig's own lines; compared resolvers."""
  page(b, url, "?tool=dns")
  b.pump(3.1)
  finished(b, c, {"tool": "dns", "name": "router.lab.test",
                  "server": "forwarder"}, "a lookup of the box's own name")
  card = view(b, "(() => { const k = v.querySelector('.t-dns-card');"
                 " return k && {rcode: k.dataset.rcode, data: [...k."
                 "querySelectorAll('.t-data')].map(x => x.textContent)}; })()")
  raw = [x for x in lines(b) if x.startswith("router.lab.test.")]
  c.that(card and card["rcode"] == "NOERROR" and card["data"] == ["10.9.0.1"]
         and raw and raw[0].split()[-1] == "10.9.0.1",
         f"the box answers its own record, as dig printed ({card}, {raw})")
  # Compare: the forwarder and its upstream agree on a name the
  # upstream holds, and not on the box's own.
  page(b, url, "?tool=dns")
  b.pump(3.1)
  finished(b, c, {"tool": "dns", "name": "www.lab.test", "compare": True},
           "a lookup at every resolver")
  same = view(b, "[...v.querySelectorAll('.t-dns-card')].map(k => "
                 "[k.dataset.server, k.dataset.same || ''])")
  c.that(same == [["forwarder 10.9.0.1", ""], ["upstream 10.9.0.2", "true"]],
         f"the forwarder and its upstream give the same answer ({same})")
  page(b, url, "?tool=dns")
  b.pump(3.1)
  finished(b, c, {"tool": "dns", "name": "router.lab.test",
                  "compare": True}, "the box's own name at every resolver")
  cards = view(b, "[...v.querySelectorAll('.t-dns-card')].map(k => "
                  "[k.dataset.rcode, k.dataset.same || ''])")
  c.that(cards == [["NOERROR", ""], ["NXDOMAIN", "false"]],
         f"the upstream does not know the box's own name, and it shows "
         f"({cards})")
  # Backwards.
  page(b, url, "?tool=dns")
  b.pump(3.1)
  finished(b, c, {"tool": "dns", "name": "10.9.0.1", "type": "PTR",
                  "server": "forwarder"}, "a reverse lookup")
  data = view(b, "[...v.querySelectorAll('.t-data')].map(x => x.textContent)")
  c.that(data == ["router.lab.test."], f"10.9.0.1 is router.lab.test ({data})")


def scan_checks(b, c, url):
  """The host and port table against nmap's own words; outside asked."""
  page(b, url, "?tool=scan")
  b.pump(3.1)
  finished(b, c, {"tool": "scan", "target": "10.9.0.2", "profile": "ports",
                  "ports": "22,80,443,5432,8081"}, "a scan of the LAN host")
  ports = view(b, "[...v.querySelectorAll('tr[data-host=\"10.9.0.2\"] "
                  ".t-port')].map(p => p.dataset.port + ':' + p.dataset.state)")
  c.that(ports == ["22:open", "80:open", "443:open", "5432:open"],
         f"the LAN host's known ports are open and 8081 is not ({ports})")
  raw = " ".join(lines(b))
  for p in (22, 80, 443, 5432):
    c.that(re.search(rf"{p}/tcp +open", raw),
           f"and nmap's own report says {p}/tcp open")
  c.that(not re.search(r"8081/tcp +open", raw), "and 8081 not")
  # Outside the box's networks: asked, and a no runs nothing.
  page(b, url, "?tool=scan")
  b.pump(3.1)
  run_ui(b, {"tool": "scan", "target": "10.99.0.1", "profile": "ports",
             "ports": "22"})
  c.that(b.js("!!document.querySelector('dialog[open]')"),
         "a scan outside the box's networks is asked about first")
  b.js("document.querySelector('dialog[open] [data-dialog=\"cancel\"]')"
       ".click()")
  b.pump(0.5)
  c.that(not b.js("document.querySelector('#diag-output').dataset.run"),
         "and cancelled, nothing runs")
  run_ui(b, {"tool": "scan", "target": "10.99.0.1", "profile": "ports",
             "ports": "22"})
  b.wait("!!document.querySelector('dialog[open]')", "the question", 5)
  b.js("document.querySelector('dialog[open] [data-dialog=\"ok\"]').click()")
  b.wait("!!document.querySelector('#diag-output').dataset.run",
         "the confirmed scan", 10)
  state = wait_done(b, "the scan outside")
  ports = view(b, "[...v.querySelectorAll('.t-port')].map(p => "
                  "p.dataset.port + ':' + p.dataset.state)")
  c.that(state == "finished" and ports == ["22:open"],
         f"confirmed, it runs ({state}, {ports})")
  hist = b.js("fetch('/network/diagnostics/runs', {credentials: "
              "'same-origin'}).then(r => r.json())")
  c.that(hist["runs"][0]["outside"] is True,
         "and the history marks it outside")
  # The server, not the page, holds the line: a POST without the
  # confirmation is refused.
  got = b.js("fetch('/network/diagnostics/run', {method: 'POST', "
             "credentials: 'same-origin', headers: {'Content-Type': "
             "'application/json', 'X-CSRF-Token': document.querySelector("
             "'meta[name=csrf-token]').content}, body: JSON.stringify({tool: "
             "'scan', target: '10.99.0.1'})}).then(r => r.text())")
  c.that("confirm" in got, f"the server asks too ({got[:90]})")
  forget(e2e_module(), b, "/network/diagnostics/run")


def http_checks(b, c, url):
  """The answer, timing and certificate against curl's JSON."""
  page(b, url, "?tool=http")
  b.pump(3.1)
  finished(b, c, {"tool": "http", "url": "https://10.9.0.2/"},
           "an HTTPS check of the LAN host")
  raw = [x for x in lines(b) if x.startswith("{")]
  got = json.loads(raw[0]) if raw else {}
  head = view(b, "v.querySelector('.t-http-head').textContent")
  c.that(got.get("http_code") == 200 and "HTTP 200" in head,
         f"the status is curl's ({head!r})")
  verify = view(b, "v.querySelector('.t-verify').textContent")
  c.that(got.get("ssl_verify_result") == 18 and "self-signed" in verify,
         f"the certificate is said to be self-signed ({verify!r})")
  days = view(b, "v.querySelector('.t-cert').dataset.days")
  c.that(days.isdigit() and 25 <= int(days) <= 31,
         f"with its days left ({days})")
  parts = view(b, "[...v.querySelectorAll('.t-wf-row[data-part]')]"
                  ".map(r => r.dataset.part)")
  c.that(parts == ["dns", "connect", "tls", "wait", "transfer"],
         "and the time it took, part by part")


def refusal_checks(b, c, url):
  """What is not a target is refused, and nothing runs."""
  page(b, url, "?tool=ping")
  for form, why in (
      ({"tool": "ping", "target": "-c 100000 10.9.0.2"}, "is not a target"),
      ({"tool": "ping", "target": "10.9.0.2; id"}, "is not a target"),
      ({"tool": "ping", "target": "$(reboot)"}, "is not a target"),
      ({"tool": "ping", "target": "bücher.example"}, "xn--"),
      ({"tool": "ping", "target": "10.9.0.2", "count": "101"},
       "not from 1 to 100"),
      ({"tool": "trace", "target": "--help"}, "is not a target"),
      ({"tool": "dns", "name": "lab.test", "type": "ANY"}, "is not one of"),
      ({"tool": "dns", "name": "lab.test", "server": "@1.1.1.1"},
       "not system, forwarder or an address"),
      ({"tool": "scan", "target": "10.0.0.0/8"}, "at most"),
      ({"tool": "scan", "target": "10.9.0.2", "profile": "udp"},
       "raw sockets"),
      ({"tool": "http", "url": "file:///etc/passwd"}, "http:// or https://"),
      ({"tool": "http", "url": "https://u:p@10.9.0.2/"}, "a user or a"),
      ({"tool": "shell", "target": "x"}, "not a tool of this page")):
    got = start(b, form)
    c.that("error" in got and why in got["error"],
           f"{form} is refused ({got.get('error', 'it ran')[:80]!r})")


def row_action_checks(b, c, url):
  """A row's address opens Diagnostics with the tool and the target."""
  b.goto(url + "/network/diagnostics")
  b.wait("!!document.querySelector('tr[data-neighbour=\"10.9.0.2\"] "
         "a[data-tool-link=trace]')", "the neighbour's actions", 10)
  b.js("document.querySelector('tr[data-neighbour=\"10.9.0.2\"] "
       "a[data-tool-link=trace]').click()")
  b.pump(0.3)
  got = b.js("[document.querySelector('[data-tool-tab=trace]')"
             ".getAttribute('aria-pressed'), document.querySelector("
             "'[data-tool-form=trace] [name=target]').value, "
             "document.querySelector('#diag-output').dataset.run || '']")
  c.that(got == ["true", "10.9.0.2", ""],
         f"a neighbour's trace fills the form and runs nothing ({got})")
  b.goto(url + "/traffic/connections")
  b.wait("!!document.querySelector('a[data-tool-link=ping]') || "
         "!!document.querySelector('[data-empty]')", "the flows", 15)
  href = b.js("(document.querySelector('a[data-tool-link=ping]') || {})"
              ".href || ''")
  c.that("/network/diagnostics?tool=ping&target=" in href,
         f"a flow's source has a ping ({href})")
  if href:
    b.goto(href)
    b.wait("document.documentElement.dataset.diagnosticsReady === 'true'",
           "Diagnostics from a flow")
    target = b.js("document.querySelector('[data-tool-form=ping] "
                  "[name=target]').value")
    c.that(target and target in href, f"with its address ({target})")


def shots(b, c, url, out, e2e):
  """Each tool mid-run and finished, both themes, 1440 and 390."""
  slow = {"ping": {"tool": "ping", "target": "10.9.0.2", "count": "30",
                   "interval": "0.5"},
          "trace": {"tool": "trace", "target": "10.99.0.1", "cycles": "12",
                    "names": "off"},
          "scan": {"tool": "scan", "target": "10.9.0.0/29",
                   "profile": "service"}}
  done = {"dns": {"tool": "dns", "name": "www.lab.test", "compare": True},
          "http": {"tool": "http", "url": "https://10.9.0.2/"}}
  for theme in ("dark", "light"):
    for width, (w, h) in (("1440", e2e.DESKTOP), ("390", e2e.PHONE)):
      b.size(w, h)
      set_theme(e2e, b, url, theme)
      for tool, form in list(slow.items()) + list(done.items()):
        page(b, url, "?tool=" + tool)
        b.pump(3.1)
        if not run_ui(b, form):
          c.that(False, f"{tool} ran for its screenshot ({refusal(b, tool)})")
          continue
        b.js("document.querySelector('#diag-result').scrollIntoView()")
        if tool in slow:
          b.pump(4)
          b.shot(out / f"tools-{tool}-running-{theme}-{width}.png")
          b.js("document.querySelector('#diag-stop').click()")
        wait_done(b, tool, 60)
        b.pump(0.5)
        b.js("document.querySelector('#diag-result').scrollIntoView()")
        b.shot(out / f"tools-{tool}-{theme}-{width}.png")
        audit = b.js(e2e.SHELL_AUDIT)
        c.that(not audit, f"{tool} holds at {w}px in {theme}: {audit}")
      if width == "1440":
        page(b, url, "?tool=scan")
        b.shot(out / f"tools-history-{theme}-{width}.png")
  set_theme(e2e, b, url, "dark")


def operator_checks(c, args, url, e2e):
  """An operator runs everything but a scan."""
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    login(e2e, b, url, args.policy_user,
          pathlib_text(args.policy_password_file))
    page(b, url, "?tool=scan")
    c.that(b.js("document.querySelector('[data-tool-tab=scan]').hidden && "
                "!document.querySelector('[data-tool-form=scan]') && "
                "!document.querySelector('a[data-tool-link=scan]')"),
           "an operator has no scan tab, form or row action")
    c.that(b.js("document.querySelector('[data-tool-tab=ping]')"
                ".getAttribute('aria-pressed')") == "true",
           "and ?tool=scan opens the ping")
    got = start(b, {"tool": "scan", "target": "10.9.0.2"})
    c.that("admin" in got.get("error", ""),
           f"the server refuses an operator's scan ({got})")
    got = start(b, {"tool": "ping", "target": "10.9.0.2", "count": "1"})
    c.that("id" in got, f"and runs an operator's ping ({got})")
    c.no_errors(b, "diagnostics as an operator")
  finally:
    b.close()


def viewer_checks(c, args, url, e2e):
  """A viewer has no run button anywhere, and the server agrees."""
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    login(e2e, b, url, args.viewer_user,
          pathlib_text(args.viewer_password_file))
    b.goto(url + "/network/diagnostics")
    b.wait("document.documentElement.dataset.diagnosticsReady === 'true'",
           "the page, as a viewer")
    c.that(b.js("!document.querySelector('[data-tool-run]') && "
                "!document.querySelector('[data-tool-form]') && "
                "!document.querySelector('#diag-stop') && "
                "!document.querySelector('a[data-tool-link]')"),
           "a viewer has no run button, no form and no row action")
    for path, body in (("/network/diagnostics/run",
                        {"tool": "ping", "target": "10.9.0.2"}),
                       ("/network/diagnostics/stop", {"id": "x"})):
      got = b.js("fetch(" + json.dumps(path) + ", {method: 'POST', "
                 "credentials: 'same-origin', headers: {'Content-Type': "
                 "'application/json', 'X-CSRF-Token': document.querySelector("
                 "'meta[name=csrf-token]').content}, body: " +
                 json.dumps(json.dumps(body)) + "}).then(r => r.status)")
      c.that(got == 403, f"the server refuses a viewer's {path} ({got})")
    b.goto(url + "/traffic/connections")
    b.pump(1)
    c.that(b.js("!document.querySelector('a[data-tool-link]')"),
           "and no flow has a Diagnostics action for a viewer")
    b.pump(0.3)
    b.errors.clear()
  finally:
    b.close()


def set_theme(e2e, b, url, theme):
  """The signed-in user's theme: console_e2e's helper."""
  # pylint: disable-next=protected-access
  e2e._set_pref(b, url, "theme", theme)


def pathlib_text(path):
  """A password file's content."""
  with open(path, encoding="utf-8") as f:
    return f.read().strip()


def run(c, args, url, password, e2e):
  """`--only tools`: everything above, as `--user`."""
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    login(e2e, b, url, args.user, password)
    print("tools: the stream")
    stream_checks(b, c, url)
    raw_tail_checks(b, c, url, e2e)
    if args.box:
      setup_dns(args.box, e2e)
    print("tools: ping, trace, dns, scan, http against their raw output")
    ping_checks(b, c, url)
    trace_checks(b, c, url)
    dns_checks(b, c, url)
    scan_checks(b, c, url)
    http_checks(b, c, url)
    print("tools: refusals and row actions")
    refusal_checks(b, c, url)
    row_action_checks(b, c, url)
    c.no_errors(b, "diagnostics")
    print("tools: screenshots")
    shots(b, c, url, args.shots, e2e)
  finally:
    b.close()
    if args.box:
      teardown_dns(args.box, e2e)
  if args.policy_user:
    print("tools: an operator")
    operator_checks(c, args, url, e2e)
  if args.viewer_user:
    print("tools: a viewer")
    viewer_checks(c, args, url, e2e)
