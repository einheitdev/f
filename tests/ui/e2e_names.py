"""Browser checks of filtering by name (LAYER7_REDESIGN.md § 7).

`console_e2e.py --only names --box <container>` runs them as `--user`, an
admin, against the dev box (`devbox.py dev`), and with `--viewer-user`
what a viewer gets. A client behind the box's LAN host (10.97.0.2, in a
namespace of its own) opens TLS connections through the box with the
names a rule is about, so f-l7 decides real connections: to
10.99.0.80:443, an address of the network behind the LAN host that the
LAN host routes by the box (`through_the_box`). The box sends them back
out of its LAN port to the LAN host, which routes them on; the answers
come straight back. A connection to the box itself (10.9.0.1:443, the
console) is not held, whatever its name.

  off      Policy, Names says filtering by name is off and offers to
           turn it on; a viewer is told and offered nothing
  form     a rule by name is added in the Rules form: TLS on 443 by
           default, the FWL under the form, the row's badge and the
           zone's held ports; the candidate with it is refused nowhere
           yet, and the page says filtering by name is off, with the
           button that turns it on, which does
  live     with that policy applied, connections to a blocked name are
           reset; Drops names the name, its inspector says f-l7 decided
           on the first bytes; Names says f-l7 is deciding, its counters
           moved, and lists the connections with their names
  shots    Names off and up, Rules with the badge, the form by name and
           the drop inspector, dark and light, 1440 and 390
"""

import json
import pathlib
import subprocess
import time

HERE = pathlib.Path(__file__).resolve().parent
DEVBOX = HERE / "devbox"

# The dev policy's LAN block with no per-packet rule after where a rule
# by name goes: what the form adds to. Its established shortcut is the
# usual one; the form leaves held connections to f-l7 when it adds the
# first rule by name.
LAN_BEFORE = """@xdp(lan)
count lan_total
drop if pkt.src_ip6 in ::/0
drop if pkt.src_ip in banned
remember pkt.src_ip in banned if pkt.proto == tcp and pkt.dst_port in [23, 445]
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == udp and pkt.dst_port in [53, 67, 123]
allow if pkt.proto == tcp and pkt.dst_port in [22, 80, 443, 8080]
allow if pkt.proto == icmp
default drop
"""

# The same with its rules by name, as applied for `live`.
LAN_WITH_NAMES = """@xdp(lan)
count lan_total
drop if pkt.src_ip6 in ::/0
drop if pkt.src_ip in banned
remember pkt.src_ip in banned if pkt.proto == tcp and pkt.dst_port in [23, 445]
allow if conntrack(pkt).state in [established, related] and not l7
# Names nobody on the LAN reaches.
drop if pkt.dst_port == 443 and tls.sni in blocked_names
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
allow if pkt.proto == udp and pkt.dst_port in [53, 67, 123]
allow if pkt.proto == tcp and pkt.dst_port in [22, 80, 443, 8080]
allow if pkt.proto == icmp
default drop
"""

NAMES_TABLE = """table blocked_names {
  kind = fqdn
  max = 10000
  source = "/etc/f/tables/blocked_names.txt"
  writable = true
}

"""


def box(container, script, check=True):
  """Run `script` in the dev box; its stdout."""
  done = subprocess.run(["docker", "exec", container, "sh", "-c", script],
                        capture_output=True, text=True, check=False)
  if check and done.returncode != 0:
    raise RuntimeError(f"{script}: {done.stdout}{done.stderr}".strip())
  return done.stdout


def policy(lan_block):
  """The dev policy with `lan_block` for its LAN and the names table."""
  base = (DEVBOX / "rules.fw").read_text(encoding="utf-8")
  head, rest = base.split("@xdp(lan)\n", 1)
  _, guests = rest.split("\n# What a guest sends.", 1)
  head = head.replace("zone wan = [eth0]", NAMES_TABLE + "zone wan = [eth0]")
  return head + lan_block + "\n# What a guest sends." + guests


def load(container, text):
  """Make `text` the live policy, as the dev box loads one."""
  subprocess.run(["docker", "exec", "-i", container, "sh", "-c",
                  "cat > /etc/f/rules.fw"], input=text, text=True,
                 check=True)
  out = box(container, "printf '*.facebook.com=1\\n*.doubleclick.net=1\\n'"
            " > /etc/f/tables/blocked_names.txt; rm -rf "
            "/var/lib/f/ui/candidates; einheit-f reload firewall 2>&1 | "
            "tail -3", check=False)
  if "error" in out.lower():
    raise RuntimeError(f"the policy did not load: {out}")


# A server reached through the box: an address of the network behind
# the LAN host (devbox.py's `remote`, whose listener answers TLS on 443),
# which the LAN host routes by the box.
THROUGH = "10.99.0.80"
# The client, in a namespace behind the LAN host: a packet the box sends
# back to the LAN host with the LAN host's own source would be a martian
# there.
CLIENT_NS = "lanclient"


def through_the_box(container):
  """A client behind the LAN host whose connections to THROUGH the LAN
  host routes by the box (a rule for what arrives from the client),
  which forwards them back out of its LAN port to the LAN host and on
  to the network behind it; the answers come straight back. The box
  routes the client's network by the LAN host, for f-l7's resets. Every
  change is in the dev box's own namespaces."""
  box(container, f"""
ip netns list | grep -qw {CLIENT_NS} || {{
  ip netns add {CLIENT_NS}
  ip -n lanhost link add c0 type veth peer name eth0 netns {CLIENT_NS}
  ip -n lanhost addr add 10.97.0.1/30 dev c0
  ip -n lanhost link set c0 up
  ip -n {CLIENT_NS} addr add 10.97.0.2/30 dev eth0
  ip -n {CLIENT_NS} link set eth0 up
  ip -n {CLIENT_NS} link set lo up
  ip -n {CLIENT_NS} route add default via 10.97.0.1
  ip netns exec {CLIENT_NS} ethtool -K eth0 tx off >/dev/null 2>&1 || true
  ip netns exec lanhost ethtool -K c0 tx off >/dev/null 2>&1 || true
}}
ip -n remote addr show dev lo | grep -q {THROUGH}/32 ||
  ip -n remote addr add {THROUGH}/32 dev lo
ip -n remote route replace 10.97.0.0/30 via 10.98.0.1
# What comes from the client goes by the box; what the box sends back
# goes on by the main table, to the network behind.
ip -n lanhost route del {THROUGH}/32 via 10.9.0.1 2>/dev/null || true
ip -n lanhost rule show | grep -q "iif c0 lookup 197" ||
  ip -n lanhost rule add iif c0 lookup 197
ip -n lanhost route replace {THROUGH}/32 via 10.9.0.1 table 197
ip route replace 10.97.0.0/30 via 10.9.0.2 dev lan0
echo 1 > /proc/sys/net/ipv4/ip_forward
echo 0 > /proc/sys/net/ipv4/conf/lan0/send_redirects
echo 0 > /proc/sys/net/ipv4/conf/all/send_redirects
""")


def connect(container, name, to=THROUGH):
  """A TLS connection from the client behind the LAN host through the
  box (or to `to`), naming `name`; curl's exit status."""
  out = box(container,
            f"ip netns exec {CLIENT_NS} curl -sk -m 4 -o /dev/null "
            f"--resolve {name}:443:{to} https://{name}/; echo $?",
            check=False)
  return int(out.strip().splitlines()[-1] or "-1")


def names_page(b, url, query=""):
  """Open Policy, Names."""
  b.goto(url + "/policy/names" + query)
  b.wait("!!document.querySelector('#names-status')", "the Names page")


def post_confirmed(b, selector, what):
  """Press a button that asks first, and answer yes."""
  b.js(f"document.querySelector({json.dumps(selector)}).click()")
  b.wait("!!document.querySelector('dialog[open]')", f"the question: {what}",
         5)
  b.js("document.querySelector('dialog[open] [data-dialog=\"ok\"]')"
       ".click()")


def off_checks(b, c, url, args, e2e):
  """Off, as an admin and as a viewer."""
  names_page(b, url)
  c.that(b.js("document.querySelector('#names-state').textContent") == "off",
         "Names says off")
  c.that("Filtering by name is off" in b.js(
      "document.querySelector('#names-headline').textContent"),
         "and says what that means")
  c.has(b, "#names-toggle", "an admin is offered Turn on")
  c.that(b.js("!document.querySelector('#names-flows')"),
         "no connections are listed while it is off")
  c.that(b.js("!!document.querySelector('a.c-rail-sub[href=\"/policy/"
              "names\"]')"), "Names is under Policy")
  if args.viewer_user:
    v = e2e.Browser(args.chromium)
    try:
      v.size(*e2e.DESKTOP)
      e2e._login_as(v, url, args.viewer_user,  # pylint: disable=W0212
                    pathlib.Path(args.viewer_password_file)
                    .read_text().strip())
      names_page(v, url)
      c.that(v.js("!document.querySelector('#names-toggle')"),
             "a viewer is offered no switch")
      got = v.js("fetch('/policy/names/set', {method: 'POST', credentials: "
                 "'same-origin', headers: {'Content-Type': 'application/json',"
                 " 'X-CSRF-Token': document.querySelector('meta[name=csrf-"
                 "token]').content}, body: JSON.stringify({enabled: true})})"
                 ".then(r => r.status)")
      c.that(got == 403, f"and the server refuses a viewer's switch ({got})")
      v.errors.clear()
    finally:
      v.close()


def form_checks(b, c, url, box_name):
  """A rule by name, added in the form."""
  b.goto(url + "/policy/rules?zone=lan")
  b.wait("!!document.querySelector('#rules-table')", "Rules of lan")
  c.that(b.js("!document.querySelector('#zone-held')"),
         "the zone holds nothing before a rule by name")
  b.js("document.querySelector('[data-rule-add]').click()")
  b.wait("document.querySelector('#rule-sheet').open", "the rule sheet")
  b.js("""(function () {
    var f = document.querySelector('#rule-form');
    var set = function (n, v) {
      f.elements[n].value = v;
      f.elements[n].dispatchEvent(new Event('change', {bubbles: true}));
      f.elements[n].dispatchEvent(new Event('input', {bubbles: true}));
    };
    set('action', 'drop');
    set('proto', 'any');
    set('name_field', 'tls.sni');
    set('name_op', 'ends_with');
    set('name', '.TikTok.com');
    set('comment', 'no short videos on the LAN');
  })()""")
  c.that(b.js("!document.querySelector('#f-name').hidden && "
              "!document.querySelector('#f-name-op').hidden"),
         "By name shows the match and the name")
  # Any protocol: a rule by name holds TLS over TCP and QUIC alike
  # (`udp` would hold QUIC alone, `tcp` TCP alone).
  c.that(b.js("document.querySelector('#rule-form').elements.proto.value")
         == "any", "a rule by name keeps its protocol, any")
  b.wait("document.querySelector('#rule-preview').textContent.includes("
         "'tls.sni ends_with')", "the FWL under the form")
  fwl = b.js("document.querySelector('#rule-preview').textContent")
  c.that('pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"' in fwl,
         f"the FWL holds 443 and the suffix, lowercase ({fwl!r})")
  b.pump(0.5)
  return fwl


def form_save(b, c, url):
  """Save the rule into the candidate and read the row back."""
  b.js("document.querySelector('#rule-form button[data-when=add]').click()")
  b.wait("!!document.querySelector('.c-l7-badge') || "
         "!document.querySelector('#rule-form [data-error]').hidden",
         "the row's badge", 15)
  err = b.js("document.querySelector('#rule-form [data-error]').hidden ? '' "
             ": document.querySelector('#rule-form [data-error]')"
             ".textContent")
  c.that(not err, f"the rule by name is saved ({err})")
  if err:
    raise AssertionError(err)
  c.that(b.js("document.querySelectorAll('.c-l7-badge').length") == 1,
         "one rule by name, one badge")
  held = b.js("(document.querySelector('#zone-held') || {}).textContent")
  c.that(held == "holds tcp/443, udp/443 for f-l7",
         f"the zone's header says what is held ({held!r})")
  dst = b.js("document.querySelector('.c-l7-badge').closest('tr')"
             ".querySelector('.c-rule-dst').textContent")
  c.that(dst == "TLS name ends with .tiktok.com",
         f"the row says the name where it says where to ({dst!r})")
  c.has(b, "#l7-off", "the page says filtering by name is off")
  shortcut = b.js("[...document.querySelectorAll('#rules-table tr.c-rule')]"
                  ".map(r => r.dataset.text).find(t => t.includes("
                  "'established')) || ''")
  c.that(shortcut.endswith("and not l7"),
         f"the established shortcut leaves held connections to f-l7 "
         f"({shortcut!r})")


def live_checks(b, c, url, box_name):
  """Connections decided by name, read back everywhere."""
  load(box_name, policy(LAN_WITH_NAMES))
  through_the_box(box_name)
  # The datapath and f-l7 take the handoff; a second is plenty.
  time.sleep(1.5)
  denied = connect(box_name, "www.tiktok.com")
  c.that(denied == 35, f"a blocked name is reset (curl {denied})")
  denied = connect(box_name, "m.facebook.com")
  c.that(denied == 35, f"a name in the table is reset (curl {denied})")
  # A name no rule is about is let through to the server.
  allowed = connect(box_name, "www.lab.test")
  c.that(allowed == 0, f"another name reaches the server (curl {allowed})")
  # The box's own console on 443 is not held, whatever name its client
  # sends: no rule by name decides a connection to the box.
  before = json.loads(box(box_name, "fctl l7")).get("to_the_box") or 0
  connect(box_name, "www.tiktok.com", to="10.9.0.1")
  after = json.loads(box(box_name, "fctl l7")).get("to_the_box") or 0
  c.that(after > before,
         f"a connection to the box itself is not held ({before}, {after})")
  # f-l7 reports its counters once a second.
  for _ in range(8):
    st = json.loads(box(box_name, "fctl l7"))
    if st.get("decided", {}).get("allowed", 0) >= 1:
      break
    time.sleep(0.5)
  c.that(st.get("decided", {}).get("allowed", 0) >= 1,
         f"another name is let through ({st.get('decided')})")
  time.sleep(1.2)
  b.goto(url + "/traffic/drops?q=tiktok")
  b.wait("!!document.querySelector('#drops-rows tr[data-row]')",
         "the drop by name in Drops", 15)
  cell = b.js("[...document.querySelectorAll('#drops-rows tr[data-row] td')]"
              ".map(t => t.textContent).join(' | ')")
  c.that("www.tiktok.com" in cell, f"the row names the name ({cell[:160]})")
  b.js("document.querySelector('#drops-rows tr[data-row]').click()")
  b.key("Enter")
  b.wait("(document.querySelector('[data-inspector-body]') || {})"
         ".textContent && document.querySelector('[data-inspector-body]')"
         ".textContent.includes('Dropped by name')", "the inspector", 10)
  text = b.js("document.querySelector('[data-inspector-body]').textContent")
  c.that("first bytes" in text and "www.tiktok.com" in text,
         "the inspector says f-l7 decided on the first bytes, and the name")
  names_page(b, url)
  c.that(b.js("document.querySelector('#names-state').textContent") == "up",
         "Names says up")
  facts = b.js("document.querySelector('#names-facts').textContent")
  c.that("Heartbeat" in facts and "ms ago" in facts,
         "with the heartbeat's age")
  zones = b.js("document.querySelector('#names-zones').textContent")
  c.that("tcp/443" in zones and "reset while f-l7 is gone" in zones,
         f"what lan holds and its fail mode ({zones.strip()[:120]})")
  rows = b.js("[...document.querySelectorAll('#names-flows tbody tr')]"
              ".map(r => r.textContent)")
  c.that(any("www.tiktok.com" in r and "denied" in r for r in rows),
         "the connection to the blocked name is listed, denied, by name")
  # Its rule by where it is in the policy, as the drop inspector says
  # it: rules.fw and the line, not f-l7's own numbering.
  rule = b.js("[...document.querySelectorAll('#names-flows tbody tr')]"
              ".filter(r => r.textContent.includes('www.tiktok.com'))"
              ".map(r => r.children[4].textContent)[0] || ''")
  line = 1 + policy(LAN_WITH_NAMES).splitlines().index(
      'drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"')
  c.that(rule == f"rules.fw:{line}",
         f"the rule is named by its file and line ({rule!r}, line {line})")
  names_page(b, url, "?name=*.facebook.com")
  rows = b.js("[...document.querySelectorAll('#names-flows tbody tr')]"
              ".map(r => r.textContent)")
  c.that(rows and all("facebook" in r for r in rows),
         f"a name pattern lists only its names ({len(rows)})")


def shots(b, c, url, out, e2e, stage):
  """The pages of `stage`, both themes, 1440 and 390."""
  for theme in ("dark", "light"):
    for width, (w, h) in (("1440", e2e.DESKTOP), ("390", e2e.PHONE)):
      b.size(w, h)
      e2e._set_pref(b, url, "theme", theme)  # pylint: disable=W0212
      if stage == "off":
        names_page(b, url)
        b.pump(0.6)
        b.shot(out / f"names-off-{theme}-{width}.png")
      elif stage == "form":
        b.goto(url + "/policy/rules?zone=lan")
        b.wait("!!document.querySelector('.c-l7-badge')", "the badge")
        b.pump(0.6)
        b.shot(out / f"rules-by-name-{theme}-{width}.png")
        audit = b.js(e2e.SHELL_AUDIT)
        c.that(not audit, f"Rules holds at {w}px in {theme}: {audit}")
        b.js("document.querySelector('.c-l7-badge').closest('tr')"
             ".querySelector('[data-edit]').click()")
        b.wait("document.querySelector('#rule-sheet').open", "the sheet")
        b.pump(0.8)
        b.shot(out / f"rule-form-by-name-{theme}-{width}.png")
        b.key("Escape")
      else:
        names_page(b, url)
        b.pump(0.6)
        b.shot(out / f"names-up-{theme}-{width}.png")
        audit = b.js(e2e.SHELL_AUDIT)
        c.that(not audit, f"Names holds at {w}px in {theme}: {audit}")
        b.goto(url + "/traffic/drops?q=tiktok")
        b.wait("!!document.querySelector('#drops-rows tr[data-row]')", "Drops")
        b.js("document.querySelector('#drops-rows tr[data-row]').click()")
        b.key("Enter")
        b.wait("(document.querySelector('[data-inspector-body]') || {})"
               ".textContent && document.querySelector('[data-inspector-"
               "body]').textContent.includes('Dropped by name')",
               "the inspector")
        # On a phone the inspector is under the list.
        b.js("document.querySelector('[data-inspector]').scrollIntoView()")
        b.pump(0.6)
        b.shot(out / f"drop-by-name-{theme}-{width}.png")
  e2e._set_pref(b, url, "theme", "dark")  # pylint: disable=W0212


def run(c, args, url, password, e2e):
  """`--only names`: everything above, as `--user`."""
  if not args.box:
    c.that(False, "names needs --box, the dev box's container")
    return
  out = pathlib.Path(args.shots)
  out.mkdir(parents=True, exist_ok=True)
  load(args.box, policy(LAN_BEFORE))
  box(args.box, "einheit-f set l7 off >/dev/null 2>&1 || true")
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    e2e._login_as(b, url, args.user, password)  # pylint: disable=W0212
    print("names: off")
    off_checks(b, c, url, args, e2e)
    shots(b, c, url, out, e2e, "off")
    print("names: a rule by name in the form")
    b.size(*e2e.DESKTOP)
    form_checks(b, c, url, args.box)
    b.shot(out / "rule-form-new-by-name-dark-1440.png")
    form_save(b, c, url)
    shots(b, c, url, out, e2e, "form")
    b.size(*e2e.DESKTOP)
    b.goto(url + "/policy/rules?zone=lan")
    post_confirmed(b, "#l7-off [data-post]", "turn filtering by name on")
    b.wait("!document.querySelector('#l7-off')", "the notice gone", 10)
    st = json.loads(box(args.box, "fctl l7"))
    c.that(st.get("enabled") is True, "filtering by name is on in fd")
    c.that("enabled: true" in box(args.box, "grep -A3 '^l7:' "
                                  "/etc/f/fd.yaml"),
           "and fd.yaml keeps it on")
    print("names: connections decided by name")
    live_checks(b, c, url, args.box)
    shots(b, c, url, out, e2e, "live")
    c.no_errors(b, "filtering by name")
  finally:
    b.close()
