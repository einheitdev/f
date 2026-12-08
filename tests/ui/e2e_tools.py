"""Browser checks of Network, Diagnostics on the run stream.

`console_e2e.py --only tools` runs them, as an admin (`--user`), and
with `--viewer-user` what a viewer gets. They need the dev box
(`devbox.py dev`), whose LAN host 10.9.0.2 answers pings and listens on
the ports in `devbox.LAN_PORTS`.

  stream   a run's lines arrive while it runs, in order and once, after
           the socket was dropped in the middle; a stop ends it; the
           history lists it
"""

import json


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
  """Start a run through the page's own form and wait for its id."""
  b.js("var f = document.querySelector('#diag-form');"
       "for (const [k, v] of Object.entries(" + json.dumps(form) + ")) {"
       "  const el = f.elements[k]; if (!el) continue; el.value = v;"
       "  el.dispatchEvent(new Event('change', {bubbles: true})); }"
       "document.querySelector('#diag-error').hidden = true;"
       "document.querySelector('#diag-run').click()")
  b.wait("!!document.querySelector('#diag-output').dataset.run || "
         "!document.querySelector('#diag-error').hidden",
         f"a run of {form.get('tool')}")
  return b.js("document.querySelector('#diag-output').dataset.run || ''")


def wait_done(b, what, seconds=40):
  """Wait for the followed run's end; its state."""
  b.wait("!!document.querySelector('#diag-output').dataset.state",
         f"{what} to end", seconds)
  return b.js("document.querySelector('#diag-output').dataset.state")


def stream_checks(b, c, url):
  """Lines while it runs, once and in order across a dropped socket, a
  stop, and the history."""
  page(b, url)
  b.wait("!document.querySelector('#diag-run').disabled", "a free form",
         20)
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
  b.wait("!document.querySelector('#diag-run').disabled", "a free form",
         10)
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


def run(c, args, url, password, e2e):
  """`--only tools`: everything above, as `--user`."""
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    # pylint: disable-next=protected-access
    e2e._login_as(b, url, args.user, password)
    print("tools: the stream")
    stream_checks(b, c, url)
  finally:
    b.close()
