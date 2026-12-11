"""Browser checks of the console's terminal (the drawer and /terminal).

`console_e2e.py --only terminal` runs them as `--user` (an admin), and
with `--policy-user` and `--viewer-user` what an operator and a viewer
get. They need the dev box (`devbox.py dev`), which runs f-terminal
beside the console (`devbox.start_terminal`).

  drawer    Ctrl ` and the top bar's button open it on any page; it is
            einheit-f as the signed-in user; it is dragged taller, is
            minimised and maximised and keeps its height; it follows
            its user to the next page with its scrollback; it pops out
            to /terminal with the same session; it is restarted and
            closed; a page's suggestion is put at the prompt and not
            run; a dropped socket is reconnected
  escapes   no shell, no editor that is a command or comes from the
            environment, `edit` on a policy file only, no file named on
            the command line, no macro or alias file, and Ctrl-Z and
            Ctrl-\\ do not stop it
  full-screen  `log explore` and `history explore` draw and quit, and
            the drawer attached again replays them without typing the
            terminal's answers into the prompt
  identity  a change made in it is recorded as the console user's
  roles     an operator's terminal is an operator's; a viewer has none
  feature   web-terminal off: no button, no page, no socket
  shots     a command's output, dark and light, 1440 and 390
  pipes     `show interfaces | grep up` keeps the table's header,
            `| count`, a refused `| save`, and `show config | less`:
            the CLI's own pager opens, searches and gives the prompt
            back, dark and light
"""

import json
import re


def ready(b, what="the terminal"):
  """Wait for the drawer's terminal and its session."""
  b.wait("document.documentElement.dataset.terminalReady === 'true' && "
         "!!document.documentElement.dataset.terminalSession", what, 20)
  b.wait("/@f > *$/.test(window.FTerminal.text().trimEnd())",
         "the prompt", 15)


def text(b):
  """What the terminal shows."""
  return b.js("window.FTerminal.text()")


def run(b, line, until, seconds=10):
  """Type `line` and Enter; wait until `until` is on the screen after
  the line; what was printed after it."""
  b.js("window.FTerminal.paste(" + json.dumps(line + "\r") + ")")
  # The line as typed at a prompt (operational or configure), and what
  # came after it.
  pattern = r"[>#\]] " + re.escape(line) + r"[ \t]*(?:\n|$)"
  find = ("(t => { const re = new RegExp(" + json.dumps(pattern) +
          ", 'g'); let m, i = -1; while ((m = re.exec(t))) "
          "i = m.index + m[0].length; return i; })(window.FTerminal.text())")
  b.wait("(i => i >= 0 && window.FTerminal.text().slice(i).includes(" +
         json.dumps(until) + "))(" + find + ")",
         f"`{line}` to say {until!r}", seconds)
  b.pump(0.4)
  return text(b)[b.js(find):]


def session(b):
  """The drawer's session id."""
  return b.js("document.documentElement.dataset.terminalSession || ''")


def in_box(e2e, box, *argv):
  """A command in the box: console_e2e's helper."""
  # pylint: disable-next=protected-access
  return e2e._box(box, *argv)


def login(e2e, b, url, user, password):
  """Log in as `user`: console_e2e's helper."""
  # pylint: disable-next=protected-access
  e2e._login_as(b, url, user, password)


def secret(path):
  """A password file's content."""
  with open(path, encoding="utf-8") as f:
    return f.read().strip()


def drawer_checks(b, c, url, user):
  """The drawer: open, identity, size, navigation, pop-out, hint."""
  b.goto(url + "/policy/rules?zone=lan")
  c.that(b.js("document.querySelector('#c-term-button').title") ==
         "Terminal (Ctrl `)", "the top bar has the terminal button and "
         "says its key")
  b.key("`", "Backquote", ctrl=True)
  ready(b)
  c.that(b.js("!document.querySelector('#term-drawer').hidden && "
              "document.querySelector('#c-term-button')"
              ".getAttribute('aria-pressed') === 'true'"),
         "Ctrl ` opens the drawer")
  c.that(f"{user}@f >" in text(b), f"the prompt is {user}'s")
  c.that("[locked]" in text(b), "and the CLI runs locked")
  out = run(b, "show env", "aliases")
  c.that(user in out, f"show env says who: {user}")
  # The page above stays usable: the rules list is still on screen.
  c.that(b.js("(() => { const r = document.querySelector('.c-main')"
              ".getBoundingClientRect(); const d = document.querySelector("
              "'#term-drawer').getBoundingClientRect(); return r.height > "
              "200 && r.bottom <= d.top + 1; })()"),
         "the page stays above the drawer, not under it")
  # A suggestion from the page is put at the prompt and not run.
  c.that(b.js("document.querySelector('.t-hint-cmd').textContent") ==
         "show policy lan", "the Rules page suggests `show policy lan`")
  b.js("document.querySelector('.t-hint-cmd').click()")
  b.pump(1)
  last = text(b).rstrip().splitlines()[-1]
  c.that(last.endswith("show policy lan"),
         f"the suggestion is at the prompt ({last!r})")
  b.pump(1)
  c.that(text(b).rstrip().splitlines()[-1] == last,
         "and nothing ran it")
  b.js("window.FTerminal.paste('\\u0015')")
  # Taller, by its top edge (the keyboard's way: arrow up on the grip).
  h0 = b.js("document.querySelector('#term-drawer').offsetHeight")
  b.js("const g = document.querySelector('.t-drawer-grip'); g.focus();"
       "for (let i = 0; i < 3; i++) g.dispatchEvent(new KeyboardEvent("
       "'keydown', {key: 'ArrowUp', bubbles: true}))")
  b.pump(0.5)
  h1 = b.js("document.querySelector('#term-drawer').offsetHeight")
  c.that(h1 == h0 + 120, f"the drawer grows by its edge ({h0} to {h1})")
  # And by a drag of the edge with the mouse.
  top = b.js("document.querySelector('.t-drawer-grip')"
             ".getBoundingClientRect().top + 4")
  b.mouse("down", 700, top)
  b.mouse("move", 700, top - 60)
  b.mouse("up", 700, top - 60)
  b.pump(0.5)
  h2 = b.js("document.querySelector('#term-drawer').offsetHeight")
  c.that(abs(h2 - (h1 + 60)) <= 6, f"dragged taller ({h1} to {h2})")
  c.that(b.js("window.FTerminal.state().height") == h2,
         "and the height is kept")
  b.js("document.querySelector('[data-term-act=min]').click()")
  b.pump(0.4)
  c.that(b.js("document.querySelector('#term-drawer').offsetHeight") < 50,
         "minimised to its title bar")
  b.js("document.querySelector('[data-term-act=max]').click()")
  b.pump(0.4)
  c.that(b.js("document.body.dataset.terminal === 'max' && "
              "getComputedStyle(document.querySelector('.c-body'))"
              ".display === 'none'"), "maximised over the page")
  b.js("document.querySelector('[data-term-act=max]').click()")
  b.pump(0.4)
  c.that(b.js("document.querySelector('#term-drawer').offsetHeight") == h2,
         "and back to its height")
  # It follows its user to the next page, with its scrollback.
  sid = session(b)
  b.goto(url + "/traffic/drops")
  ready(b, "the drawer on the next page")
  c.that(session(b) == sid and "show env" in text(b),
         "on the next page the same session, with what it printed")
  c.that(b.js("document.querySelector('#term-drawer').offsetHeight") == h2,
         "at the height it had")
  # A dropped socket comes back to the same session, nothing twice.
  b.js("window.FTerminal.drop()")
  b.pump(1.5)
  out = run(b, "show version", "f ")
  c.that(session(b) == sid and text(b).count("show env") == 1,
         "a dropped socket comes back to the session, nothing twice")
  # Pop-out: the same session on a page of its own.
  b.js("document.querySelector('[data-term-act=popout]').click()")
  b.pump(0.5)
  c.that(b.js("document.querySelector('#term-drawer').hidden && "
              "!window.FTerminal.state().open"),
         "popped out, the drawer is closed")
  b.goto(url + "/terminal")
  ready(b, "the page of its own")
  c.that(session(b) == sid and "show env" in text(b),
         "/terminal is the same session with its scrollback")
  c.that(b.js("!document.querySelector('#term-drawer')"),
         "and has no drawer of its own")
  # Restart: a new session; the old one is over.
  b.goto(url + "/")
  b.js("window.FTerminal.open()")
  ready(b)
  b.js("document.querySelector('[data-term-act=restart]').click()")
  b.wait("document.documentElement.dataset.terminalSession !== " +
         json.dumps(sid), "a new session", 20)
  ready(b)
  sessions = b.js("fetch('/terminal/sessions', {credentials: "
                  "'same-origin'}).then(r => r.json())")
  states = {s["id"]: s["open"] for s in sessions.get("sessions", [])}
  c.that(states.get(sid) is False and states.get(session(b)) is True,
         f"Restart ends the old session and opens a new one ({states})")
  return h2


def kept_checks(b, c, args, url, password, e2e, height):
  """Height and open state are the user's, not one browser's."""
  b.pump(0.6)
  other = e2e.Browser(args.chromium)
  try:
    other.size(*e2e.DESKTOP)
    login(e2e, other, url, args.user, password)
    other.goto(url + "/")
    kept = other.js("JSON.parse(document.querySelector("
                    "'meta[name=\"einheit-prefs\"]').content).terminal")
    c.that(kept == {"height": height, "open": True},
           f"the console keeps the drawer's height and that it is open "
           f"({kept})")
    ready(other, "the drawer in another browser")
    c.that(other.js("document.querySelector('#term-drawer').offsetHeight")
           == height, "another browser opens it, at its height")
    other.js("document.querySelector('[data-term-act=close]').click()")
    other.pump(0.6)
    other.errors.clear()
  finally:
    other.close()
  # Closed there, it is closed here at the next page.
  b.goto(url + "/")
  b.pump(0.6)
  c.that(b.js("!document.querySelector('#term-drawer') || "
              "document.querySelector('#term-drawer').hidden"),
         "closed in one browser, it is closed in the other")
  # A value a page could not have set is refused.
  got = b.js("window.Console.postJson('/settings/prefs', "
             "{terminal_height: '99999'}).then(j => j.ok)")
  c.that(got is False, "a height no screen has is refused")
  b.js("window.FTerminal.open()")
  ready(b)


def escape_checks(b, c, url):
  """Nothing in it reaches a shell, a chosen program or a file."""
  for line, said in (
      ("shell", "shell escape disabled by --locked"),
      ("set editor /bin/sh", "not an editor this box runs"),
      ("load config /etc/shadow", "reads no file named"),
      ("macro list", "disabled by --locked"),
      ("alias x show status", "not written in a locked shell")):
    out = run(b, line, said)
    c.that(said in out, f"`{line}` is refused ({said})")
  # In configure mode, where the file verbs and the editor are. The
  # editor runs (sandboxed, tests/pty/suite_editor_sandbox.py) on a
  # policy file only.
  run(b, "configure", "@f")
  out = run(b, "edit /etc/shadow", "not a policy file")
  c.that("not a policy file" in out,
         "`edit` of a file outside the policy is refused")
  out = run(b, "edit", "@f")
  c.that("no editor is configured" in out or "systemd sandbox" in out
         or "sandbox" in text(b),
         "`edit` runs only the configured editor, in its sandbox")
  out = run(b, "delete file /etc/passwd", "plain file name")
  c.that("plain file name" in out,
         "a file given as a path is refused in configure")
  run(b, "exit", "@f >")
  c.that(not b.js("document.documentElement.dataset.terminalState"),
         "exit leaves configure mode and the CLI goes on")
  # Ctrl-Z and Ctrl-\ do not stop or kill the CLI.
  b.js("window.FTerminal.paste('\\u001a'); window.FTerminal.paste('\\u001c')")
  b.pump(1)
  out = run(b, "show version", "@f >")
  c.that(len(out.strip().splitlines()) > 1 and
         not b.js("document.documentElement.dataset.terminalState"),
         "Ctrl-Z and Ctrl-\\ leave the CLI running")


def full_screen_checks(b, c, url):
  """A full-screen program (`log explore`, `history explore`) in the
  drawer, and the drawer attached again on the next page: what the
  program asked the terminal while it ran is not answered again into
  the prompt."""
  programs = [
      ("log explore", "Enter the line", "log: f's units"),
      ("history explore", "history —", "history —"),
  ]
  for line, drawn, says in programs:
    b.js("window.FTerminal.paste(" + json.dumps(line + "\r") + ")")
    b.wait("window.FTerminal.text().includes(" + json.dumps(drawn) + ")",
           f"`{line}` to draw", 15)
    c.that(says in text(b), f"`{line}` draws in the drawer")
    b.js("window.FTerminal.paste('q')")
    b.wait("/@f > *$/.test(window.FTerminal.text().trimEnd())",
           f"the prompt after `q` in `{line}`", 10)
    b.goto(url + "/network/interfaces")
    b.js("window.FTerminal.open(); true")
    ready(b, "the terminal attached again")
    b.pump(1.0)
    c.that(text(b).rstrip().endswith("@f >"),
           f"after `{line}`, attached again, the prompt is empty (no "
           "replayed answer typed into it)")


def identity_checks(b, c, url, box, e2e, user):
  """A change made in the terminal is the console user's."""
  name = "term-e2e.lab.test"
  run(b, f"set dns host {name} 10.9.0.79", "@f >", 30)
  b.goto(url + "/")
  b.wait("!document.querySelector('.c-pending').hidden", "the pending bar")
  line = b.js("document.querySelector('.c-pending-text').textContent")
  c.that(re.match(rf"#\d+ by {re.escape(user)}\b", line) is not None,
         f"the pending change is {user}'s ({line[:70]!r})")
  b.js("window.FTerminal.open()")
  ready(b)
  run(b, "confirm", "kept", 20)
  run(b, f"no dns host {name}", "@f >", 30)
  run(b, "confirm", "kept", 20)
  if box:
    _, log = in_box(e2e, box, "sh", "-c",
                    "tail -50 /var/lib/f/ui/changes.jsonl")
    rows = [json.loads(x) for x in log.splitlines() if x.startswith("{")]
    opened = [r for r in rows if r.get("action") == "terminal opened"]
    c.that(opened and opened[-1].get("who") == user,
           f"the change log has the terminal opened by {user}")
    _, journal = in_box(e2e, box, "sh", "-c",
                        "tail -20 /var/log/f/terminal.log")
    c.that(f"session for {user}" in journal,
           "and f-terminal's log has the session")


def look_checks(b, c, url, shots, e2e):
  """A command's output, both themes, desktop and phone."""
  for theme in ("dark", "light"):
    for width, (w, h) in (("1440", e2e.DESKTOP), ("390", e2e.PHONE)):
      b.size(w, h)
      # pylint: disable-next=protected-access
      e2e._set_pref(b, url, "theme", theme)
      b.goto(url + "/network/interfaces")
      b.js("window.FTerminal.open()")
      ready(b)
      run(b, "show interfaces", "lan0")
      b.pump(0.5)
      b.shot(shots / f"terminal-{theme}-{width}.png")
      if width == "390":
        c.that(b.js("(() => { const d = document.querySelector("
                    "'#term-drawer').getBoundingClientRect(); return "
                    "d.top <= 1 && d.width >= innerWidth - 1; })()"),
               f"on a phone the drawer is a sheet over the screen ({theme})")
        c.that(b.js("(() => { const k = document.querySelector('.t-keys')"
                    ".getBoundingClientRect(); return getComputedStyle("
                    "document.querySelector('.t-keys')).display === 'flex' "
                    "&& k.height > 30 && k.bottom <= innerHeight + 1; })()"),
               "with the keys a phone keyboard lacks, on screen")
        c.that(b.js("(() => { const r = document.querySelector("
                    "'[data-term-act=close]').getBoundingClientRect(); "
                    "return r.right <= innerWidth && r.width > 20; })()"),
               "and its close button inside the screen")
        b.js("document.querySelector('.t-key[data-seq=\"\\u0003\"]')"
             ".dispatchEvent(new PointerEvent('pointerdown', "
             "{bubbles: true}))")
        b.pump(0.6)
        c.that(text(b).rstrip().endswith("@f >"),
               "Ctrl C from the key bar answers with a fresh prompt")
      b.js("window.FTerminal.close()")
  b.size(*e2e.DESKTOP)
  # pylint: disable-next=protected-access
  e2e._set_pref(b, url, "theme", "dark")


def wait_screen(b, needle, what, seconds=10):
  """Wait until the terminal's screen (the pager's, while it is open)
  shows `needle`."""
  b.wait("window.FTerminal.text().includes(" + json.dumps(needle) + ")",
         what, seconds)


def pipe_checks(b, c, url, shots, e2e):
  """Output filters and the built-in pager in a locked terminal."""
  for theme in ("dark", "light"):
    b.size(*e2e.DESKTOP)
    # pylint: disable-next=protected-access
    e2e._set_pref(b, url, "theme", theme)
    b.goto(url + "/network/interfaces")
    b.js("window.FTerminal.open()")
    ready(b)
    whole = run(b, "show interfaces", "lan0")
    out = run(b, "show interfaces | grep up", "@f >")
    rows = [x for x in out.splitlines()[:-1] if x.strip()]
    header = whole.splitlines()[0] if whole.strip() else ""
    c.that(rows and header.strip() and rows[0].strip() == header.strip(),
           f"`| grep up` keeps the table's header ({theme})")
    c.that(len(rows) > 1 and all("up" in r for r in rows[1:]),
           f"and only rows with `up` ({theme})")
    b.pump(0.3)
    b.shot(shots / f"terminal-pipes-grep-{theme}.png")
    out = run(b, "show interfaces | count", "rows")
    c.that(re.search(r"\b\d+ rows?\b", out) is not None,
           f"`| count` counts the rows ({theme})")
    out = run(b, "show interfaces | save /tmp/x", "never writes a file")
    c.that("never writes a file" in out,
           f"`| save` is refused in the locked terminal ({theme})")
    b.js("window.FTerminal.paste('show config | less\\r')")
    wait_screen(b, "h keys, q quits", f"the pager to open ({theme})")
    c.that("@f >" not in text(b),
           f"`| less` takes the terminal's screen ({theme})")
    b.js("window.FTerminal.paste('/lan\\r')")
    b.pump(0.8)
    c.that("pattern not found" not in text(b),
           f"`/lan` finds a match in the pager ({theme})")
    b.shot(shots / f"terminal-pipes-less-{theme}.png")
    b.js("window.FTerminal.paste('q')")
    b.wait("/@f > *$/.test(window.FTerminal.text().trimEnd())",
           f"q to give the prompt back ({theme})", 10)
    c.that("show config | less" in text(b),
           f"and the scrollback is as it was ({theme})")
    b.js("window.FTerminal.paste('show config | less\\r')")
    wait_screen(b, "h keys, q quits", f"the pager again ({theme})")
    b.js("window.FTerminal.paste('\\u0003')")
    b.wait("/@f > *$/.test(window.FTerminal.text().trimEnd())",
           f"Ctrl C to leave the pager ({theme})", 10)
    out = run(b, "show version", "@f >")
    c.that(len(out.strip().splitlines()) > 1,
           f"Ctrl C leaves the pager and the CLI answers ({theme})")
    b.js("window.FTerminal.close()")
  # pylint: disable-next=protected-access
  e2e._set_pref(b, url, "theme", "dark")


def feature_checks(b, c, url, box, e2e):
  """web-terminal off: no button, no page, no socket, no f-terminal."""
  in_box(e2e, box, "sh", "-c",
         "printf 'profile: appliance\\nweb-terminal: off\\n' > "
         "/etc/f/features.yaml")
  try:
    b.pump(2.5)
    b.goto(url + "/")
    c.that(b.js("!document.querySelector('#c-term-button')"),
           "with the feature off there is no terminal button")
    got = b.js("Promise.all(['/terminal', '/terminal/sessions'].map(p => "
               "fetch(p, {credentials: 'same-origin'}).then(r => r.status)))")
    c.that(got == [404, 404], f"and no page ({got})")
    sock = b.js("new Promise(ok => { const w = new WebSocket("
                "location.origin.replace('http', 'ws') + '/terminal/stream');"
                " w.onopen = () => { w.close(1000); ok('open'); };"
                " w.onerror = () => ok('refused'); })")
    c.that(sock == "refused", f"and no socket ({sock})")
    _, out = in_box(e2e, box, "python3", "-c",
                    "import socket, json; s = socket.socket(socket.AF_UNIX);"
                    "s.connect('/run/f/terminal.sock');"
                    "s.send(b'{\"user\":\"tadmin\",\"role\":\"admin\"}\\n');"
                    "print(s.recv(512).decode())")
    c.that("\"ok\":false" in out and "terminal" in out,
           f"and f-terminal itself refuses ({out.strip()[:80]})")
  finally:
    in_box(e2e, box, "rm", "-f", "/etc/f/features.yaml")
    b.pump(2.5)
    for e in list(b.errors):
      if "/terminal" in e:
        b.errors.remove(e)


def operator_checks(c, args, url, e2e):
  """An operator's terminal is an operator's."""
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    login(e2e, b, url, args.policy_user, secret(args.policy_password_file))
    b.goto(url + "/")
    b.js("window.FTerminal.open()")
    ready(b)
    c.that(f"{args.policy_user}@f >" in text(b),
           "an operator's prompt is the operator's")
    out = run(b, "set ui user zed admin", "admin role")
    c.that("requires admin role" in out,
           "and an admin's verb is refused to an operator")
    b.js("document.querySelector('[data-term-act=close]').click()")
    b.pump(0.5)
    c.no_errors(b, "the terminal as an operator")
  finally:
    b.close()


def viewer_checks(c, args, url, e2e):
  """A viewer has no terminal at all."""
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    login(e2e, b, url, args.viewer_user, secret(args.viewer_password_file))
    b.goto(url + "/")
    c.that(b.js("!document.querySelector('#c-term-button') && "
                "!window.FTerminal"), "a viewer has no terminal button")
    b.goto(url + "/terminal")
    c.that(b.js("!!document.querySelector('#term-not-yours')"),
           "and /terminal says it is an operator's or an admin's")
    got = b.js("fetch('/terminal/sessions', {credentials: 'same-origin'})"
               ".then(r => r.status)")
    c.that(got == 403, f"the sessions are refused ({got})")
    sock = b.js("new Promise(ok => { const w = new WebSocket("
                "location.origin.replace('http', 'ws') + '/terminal/stream');"
                " w.onopen = () => { w.close(1000); ok('open'); };"
                " w.onerror = () => ok('refused'); })")
    c.that(sock == "refused", f"and the socket ({sock})")
    b.pump(0.3)
    b.errors.clear()
  finally:
    b.close()


def run_all(c, args, url, password, e2e):
  """`--only terminal`."""
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    login(e2e, b, url, args.user, password)
    print("terminal: the drawer")
    height = drawer_checks(b, c, url, args.user)
    print("terminal: kept for its user")
    kept_checks(b, c, args, url, password, e2e, height)
    print("terminal: escapes")
    escape_checks(b, c, url)
    print("terminal: a full-screen program")
    full_screen_checks(b, c, url)
    print("terminal: who a change is")
    identity_checks(b, c, url, args.box, e2e, args.user)
    print("terminal: screenshots")
    look_checks(b, c, url, args.shots, e2e)
    print("terminal: pipes and the pager")
    pipe_checks(b, c, url, args.shots, e2e)
    if args.box:
      print("terminal: the feature off")
      feature_checks(b, c, url, args.box, e2e)
    b.js("window.FTerminal && window.FTerminal.open().then(() => "
         "document.querySelector('[data-term-act=close]').click())")
    b.pump(0.5)
    c.no_errors(b, "the terminal")
  finally:
    b.close()
  if args.policy_user:
    print("terminal: an operator")
    operator_checks(c, args, url, e2e)
  if args.viewer_user:
    print("terminal: a viewer")
    viewer_checks(c, args, url, e2e)
